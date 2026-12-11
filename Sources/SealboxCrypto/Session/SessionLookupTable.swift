import Foundation

/// Tabela de busca da sessão 1:1 (criptografia.md §19.4/§19.5b/§19.15/§19.16.5/§19.18.4). Em memória: por época, guarda as
/// **próximas `receiveWindow`** posições — no domínio CADEIA, pelo `CK` da cadeia; no de RODADA, pela `LK` da época — e as das aberturas
/// próprias não usadas. É o que torna a busca exata — e a janela à frente deixa de ser regra à parte: é o tamanho da tabela.
/// **Busca exata por `Data` de 8 B — dicionário, nunca laço de tentativa.** O anti-rollback é por (contato, modo) e só no
/// início, no espaço de séries de quem emitiu a abertura (§19.15).
///
/// **§19.18.4 — posições e rótulos-irmãos.** Toda mensagem de sessão é selada por fora para uma chave KEM estática minha, e o
/// rótulo leva o `idChave` dela. Uma POSIÇÃO guarda o estado (viva, consumida, substituída) e os metadados; os rótulos dela são um
/// por chave registrada do modo (`chavesRegistradas`). Toda operação vale para a posição inteira: consumida por um rótulo, ela
/// responde "já lida" por qualquer outro. O identificador da posição é só de memória.
struct SessionLookupTable: Sendable, Equatable {
    /// `SessionID = Data (16)`, `ContactID = UUID`. `keyID` = o `idChave` da chave estática do rótulo que acertou (§19.18.6).
    struct Hit: Sendable, Equatable {
        let session: Data
        let contact: UUID
        let form: SessionForm
        let mode: CryptoMode
        let round: UInt32
        let counter: UInt32
        let series: UInt32
        let keyID: Data
    }

    /// Saídas da busca (§19.5b-6): `achou(hit)`, `sessãoAnterior(série)` — início com série menor que a
    /// última consumida daquele (contato, modo), ou posição marcada como substituída —, `jáLida` — posição de sessão ou de
    /// abertura já consumida (§19.5b-4) —, `sessãoEncerrada` (§26.1) — posição de uma sessão que passou do prazo da janela de
    /// retenção, sem valor associado (como o `SessionLocation` do cifrador: nenhum consumidor usa mais que o caso) —,
    /// `aberturaNãoPareada(modo, série, contador, chave)` — abertura viva de um grupo ainda não
    /// pareado, sem contato e por isso sem anti-rollback (§19.14), que a tabela NÃO guarda: quem a produz é a busca derivada do estado
    /// (`SessionState.lookup`, §62) — e `nãoAchou`. **O acerto de forma INÍCIO tem dois sentidos, e o
    /// que os separa é o campo `session` do `Hit` (§19.17.3):** zerado, a abertura ainda não foi usada e o acerto é o PRIMEIRO início
    /// (decapsular, abrir, conferir a assinatura, comprometer); preenchido, a sessão já nasceu e o acerto é uma POSIÇÃO da cadeia
    /// A→B da rodada 0 (sem decapsular, sem reconferir).
    enum Lookup: Sendable, Equatable {
        case hit(Hit)
        case earlierSession(series: UInt32)
        case alreadyRead
        case closedSession
        case unpairedOpening(mode: CryptoMode, series: UInt32, counter: UInt32, keyID: Data)
        case miss
    }

    /// A sessão zerada de uma posição de início cuja abertura ainda não foi usada (§19.14, §19.17.3).
    static let noSession = Data(count: 16)

    /// O estado de uma posição (§19.14): viva; substituída — sessão substituída ou abertura aposentada, responde
    /// `sessãoAnterior` até expirar, 24 h depois da marca (§19.15); consumida — mensagem lida, responde `jáLida` até expirar,
    /// 24 h depois do consumo (§19.5b-4); encerrada (§26.1) — a sessão passou do prazo da janela de retenção, responde
    /// `sessãoEncerrada` até expirar, 24 h depois da marca. Por que não reusar `.superseded`: a copy dele diz "a conversa
    /// recomeçou depois desta mensagem", que não é o que aconteceu aqui.
    enum EntryState: UInt8, Sendable, Equatable {
        case live = 0x00
        case superseded = 0x01
        case consumed = 0x02
        case closed = 0x03
    }

    /// Erros da tabela — falha FECHADA, tipada.
    enum TableError: Error, Equatable {
        case labelCollision   // colisão dentro da própria tabela (§19.5b-5)
    }

    /// Chave do anti-rollback (§19.15): contato e modo.
    struct SeriesKey: Sendable, Hashable {
        let contact: UUID
        let mode: CryptoMode
    }

    /// Um rótulo-irmão: o rótulo e o `idChave` da chave com que foi derivado (§19.18.4).
    struct KeyedLabel: Sendable, Equatable {
        let label: Data     // 8 B
        let keyID: Data     // 32 B
    }

    /// Uma posição (§19.18.4): o estado e os metadados, e os rótulos, um por chave registrada do modo em que havia material.
    struct Position: Sendable, Equatable {
        /// 16 B; zerada na posição de início de uma abertura ainda não usada (§19.14); preenchida nas posições da rodada 0 de uma
        /// sessão que já nasceu daquela abertura (§19.17.3).
        let session: Data
        /// Toda posição tem contato (§62): a abertura de um grupo ainda não pareado não vive na tabela, é derivada na busca
        /// (`SessionState.lookup`), e o SBXT não tem posição com o contato zerado.
        let contact: UUID
        let form: SessionForm
        let mode: CryptoMode
        let state: EntryState
        /// A rodada da posição (§19.16.5): o contador recomeça a cada rodada; o início é sempre 0.
        let round: UInt32
        let counter: UInt32
        let series: UInt32
        let registeredAt: Date
        /// Os rótulos-irmãos, em ordem estritamente crescente de `idChave` (a forma canônica, §19.18.4).
        var labels: [KeyedLabel]

        init(session: Data, contact: UUID, form: SessionForm, mode: CryptoMode, state: EntryState,
             round: UInt32, counter: UInt32, series: UInt32, registeredAt: Date, labels: [KeyedLabel]) {
            self.session = session
            self.contact = contact
            self.form = form
            self.mode = mode
            self.state = state
            self.round = round
            self.counter = counter
            self.series = series
            self.registeredAt = registeredAt
            self.labels = labels.sorted { $0.keyID.lexicographicallyPrecedes($1.keyID) }
        }

        /// A mesma posição, marcada com `state` a partir de `now`: o TTL de 24 h conta daí (§19.16.6).
        func marked(_ state: EntryState, now: Date) -> Position {
            Position(session: session, contact: contact, form: form, mode: mode, state: state, round: round, counter: counter,
                     series: series, registeredAt: now, labels: labels)
        }

        /// O menor rótulo: a ordem canônica das posições no SBXT (§19.18.4).
        var smallestLabel: Data { labels.map(\.label).min { $0.lexicographicallyPrecedes($1) } ?? Data() }

        func label(for keyID: Data) -> Data? { labels.first { $0.keyID == keyID }?.label }
    }

    private typealias PositionID = Int
    private var positions: [PositionID: Position] = [:]
    private var byLabel: [Data: PositionID] = [:]
    private var nextID: PositionID = 0
    private var lastConsumedSeries: [SeriesKey: UInt32] = [:]
    /// `chavesRegistradas` (§19.18.4): por modo, os `idChave` para os quais a tabela tem rótulos, em ordem crescente.
    private(set) var registeredKeys: [CryptoMode: [Data]] = [:]

    init() {}

    /// Reconstrução a partir do estado persistido (§19.14, §19.18.9) — o codec é o único chamador.
    init(positions: [Position], registeredKeys: [CryptoMode: [Data]], lastConsumedSeries: [SeriesKey: UInt32]) {
        for p in positions { add(p) }
        self.registeredKeys = registeredKeys
        self.lastConsumedSeries = lastConsumedSeries
    }

    /// As posições em ordem crescente do menor rótulo de cada uma (canônica, para o codec). Os rótulos são chaves do índice, então
    /// nunca empatam; o decode recusa rótulo repetido ou posição fora de ordem.
    var allPositions: [Position] {
        positions.values.sorted { $0.smallestLabel.lexicographicallyPrecedes($1.smallestLabel) }
    }

    /// `últimaSérieConsumida` por (contato, modo) (§19.15), para o codec.
    var consumedSeries: [SeriesKey: UInt32] { lastConsumedSeries }

    /// As chaves registradas de um modo, em ordem.
    func keys(of mode: CryptoMode) -> [Data] { registeredKeys[mode] ?? [] }

    // MARK: - o índice por rótulo

    private mutating func add(_ p: Position) {
        let id = nextID
        nextID += 1
        positions[id] = p
        for l in p.labels { byLabel[l.label] = id }
    }

    private mutating func replace(_ id: PositionID, with p: Position) {
        if let old = positions[id] { for l in old.labels { byLabel[l.label] = nil } }
        positions[id] = p
        for l in p.labels { byLabel[l.label] = id }
    }

    private mutating func remove(_ id: PositionID) {
        if let old = positions[id] { for l in old.labels { byLabel[l.label] = nil } }
        positions[id] = nil
    }

    private mutating func removeAll(where predicate: (Position) -> Bool) {
        for (id, p) in positions where predicate(p) { remove(id) }
    }

    private mutating func markAll(where predicate: (Position) -> Bool, _ state: EntryState, now: Date) {
        for (id, p) in positions where predicate(p) { replace(id, with: p.marked(state, now: now)) }
    }

    /// Os rótulos de uma posição para as chaves de um modo, a partir de uma derivação por chave (§19.18.3).
    private func labels(mode: CryptoMode, _ derive: (Data) -> Data) -> [KeyedLabel] {
        keys(of: mode).map { KeyedLabel(label: derive($0), keyID: $0) }
    }

    private func occupied(_ labels: [KeyedLabel]) -> Bool { labels.contains { byLabel[$0.label] != nil } }

    /// A posição que tem algum dos rótulos dados, se existe.
    private func position(of labels: [KeyedLabel]) -> PositionID? {
        for l in labels { if let id = byLabel[l.label] { return id } }
        return nil
    }

    // MARK: - registro

    /// Registra a janela de CADEIA de uma época (§19.16.5): as `receiveWindow` posições a partir do contador atual da cadeia, só no domínio
    /// CADEIA — o de RODADA sai da `LK` da época, em `registerRoundWindow` (**colisão com rótulo existente = `throw`**,
    /// §19.5b-5).
    mutating func register(chain: SessionChain, session: Data, contact: UUID, mode: CryptoMode, series: UInt32,
                           now: Date) throws {
        // o `ck` de cada contador é o `ck` **daquele** contador: o rótulo é `HKDF(CKₙ, info ‖ contador ‖ idChave, 8)`.
        // AT6-NEW-01: a janela que passaria do `UInt32.max` não se registra (antes, o `&+` dava a volta ao 0).
        guard let window = SessionDerivation.window(from: chain.counter, count: SessionDerivation.receiveWindow) else { return }
        var ck = chain.ck
        defer { ck.secureScrub() }
        for counter in window {
            let current = ck
            let ls = labels(mode: mode) { SessionDerivation.label(ck: current, counter: counter, form: .chain, keyID: $0) }
            if occupied(ls) { throw TableError.labelCollision }
            // sem chave registrada no modo não há rótulo, e posição sem rótulo não existe: o primeiro registro de chave a cria
            if !ls.isEmpty { add(Position(session: session, contact: contact, form: .chain, mode: mode, state: .live, round: chain.round,
                                   counter: counter, series: series, registeredAt: now, labels: ls)) }
            let next = SessionDerivation.nextChainKey(ck: ck)
            ck.secureScrub()   // na 1ª volta é cópia do chain.ck: o COW preserva a cadeia
            ck = next
        }
    }

    /// Registra a janela de RODADA do passo que espero do outro (§19.16.5): as posições 0…`receiveWindow` − 1 da época `round`, pela `LK` dela.
    /// Quem publica uma `ek` registra antes de o passo existir, e a janela fica viva enquanto a época for a atual
    /// (**colisão com rótulo existente = `throw`**, §19.5b-5).
    mutating func registerRoundWindow(labelKey: Data, round: UInt32, session: Data, contact: UUID, mode: CryptoMode,
                                      series: UInt32, now: Date) throws {
        for counter in UInt32(0)..<SessionDerivation.receiveWindow {
            let ls = labels(mode: mode) { SessionDerivation.roundLabel(lk: labelKey, counter: counter, keyID: $0) }
            if occupied(ls) { throw TableError.labelCollision }
            guard !ls.isEmpty else { continue }   // sem chave no modo, sem posição: o primeiro registro de chave a cria
            add(Position(session: session, contact: contact, form: .round, mode: mode, state: .live, round: round,
                         counter: counter, series: series, registeredAt: now, labels: ls))
        }
    }

    // MARK: - busca

    /// Busca exata por rótulo (§19.4/§19.5b-6/§19.15). Posição consumida ⇒ `alreadyRead`; substituída ⇒ `earlierSession`; fechada ⇒ `closedSession`.
    /// Anti-rollback SÓ para posição de início viva, por (contato, modo): série menor que a última consumida ⇒ `earlierSession`.
    func find(_ label: Data) -> Lookup {
        guard let id = byLabel[label], let p = positions[id], let keyID = p.labels.first(where: { $0.label == label })?.keyID else {
            return .miss
        }
        switch p.state {
        case .consumed: return .alreadyRead
        case .superseded: return .earlierSession(series: p.series)
        case .closed: return .closedSession
        case .live: break
        }
        // anti-rollback só para o PRIMEIRO início de uma abertura (§19.17.3): a posição de uma sessão que já nasceu é roteada para ela
        if p.form == .opening, p.session == Self.noSession,
           let last = lastConsumedSeries[SeriesKey(contact: p.contact, mode: p.mode)], p.series < last {
            return .earlierSession(series: p.series)
        }
        return .hit(Hit(session: p.session, contact: p.contact, form: p.form, mode: p.mode, round: p.round, counter: p.counter,
                        series: p.series, keyID: keyID))
    }

    // MARK: - consumo

    /// Consome uma posição de INÍCIO de uma sessão que já nasceu (§19.17.3: na rodada 0 toda mensagem é INÍCIO): marca a posição
    /// como consumida e cobre sem buraco, só no domínio de INÍCIO, as posições até `counter + receiveWindow` — o rótulo é função direta do
    /// contador e da abertura pública que a sessão guarda, não anda cadeia nenhuma. Chamado **só depois** de o AEAD abrir
    /// (§19.5b-8). Não mexe na série (§19.15). O PRIMEIRO início de uma abertura não passa por aqui — é `acceptStart`; acerto de
    /// outra forma, ou de sessão zerada (o filtro por sessão pegaria todas as aberturas ainda não usadas), não muda nada.
    mutating func consumeStartPosition(hit: Hit, openingPublic: Data, now: Date) {
        guard hit.form == .opening, hit.session != Self.noSession else { return }
        markConsumed(session: hit.session, round: hit.round, counter: hit.counter, now: now)
        // AT6-NEW-01: o alvo para no `UInt32.max` e o laço sai na igualdade — com `hit.counter + receiveWindow == UInt32.max`, o `at <= alvo` era
        // sempre verdadeiro e o `&+=` dava a volta ao 0 (laço sem fim sob o lock da sessão).
        let target = min(UInt64(hit.counter) + UInt64(SessionDerivation.receiveWindow), UInt64(UInt32.max))
        guard let start = border(session: hit.session, round: hit.round, from: hit.counter), UInt64(start) <= target else { return }
        var at = start
        while true {
            let counter = at
            insert(labels(mode: hit.mode) { SessionDerivation.openingLabel(publicKey: openingPublic, counter: counter, keyID: $0) },
                   form: .opening, at: counter, for: hit, now: now)
            if UInt64(at) == target { break }
            at += 1
        }
    }

    /// A borda de uma época: a maior posição presente dela (ou a consumida) mais um; `nil` se essa posição já é o `UInt32.max` (não há borda).
    private func border(session: Data, round: UInt32, from counter: UInt32) -> UInt32? {
        let present = positions.values.filter { $0.session == session && $0.round == round }.map(\.counter)
        let m = max(present.max() ?? counter, counter)
        return m == UInt32.max ? nil : m + 1
    }

    /// Consome uma posição de CADEIA ou RODADA da época viva (§19.16.5): marca como consumidas as posições de (sessão, rodada,
    /// contador), nos dois domínios, e cobre sem buraco as posições até `counter + receiveWindow` nos dois domínios — CADEIA pelo `CK` da cadeia,
    /// RODADA pela `labelKey` da época. Chamado **só depois** de o AEAD abrir (§19.5b-8). Não mexe na série (§19.15). Acerto de forma
    /// INÍCIO não passa por aqui: o primeiro início de uma abertura é `acceptStart`, e a posição de INÍCIO de uma sessão que já
    /// nasceu é `consumeStartPosition`. A posição de uma skipped key usada da recepção anterior é `markConsumed`; a que não coube no
    /// orçamento e a época que sai são `removePosition` e `removeRound`.
    mutating func consume(hit: Hit, chain: inout SessionChain, labelKey: Data?, now: Date) {
        guard hit.form != .opening else { return }
        markConsumed(session: hit.session, round: hit.round, counter: hit.counter, now: now)
        // Deslizamento contíguo (§19.16.5, F6): a janela desta época passa a cobrir, sem buraco, todas as posições até
        // `hit.counter + receiveWindow`, a partir da borda atual (a maior posição presente da época, ou a consumida). `chain.ck` é o CK
        // do contador `chain.counter` — n+1 em ordem, mais à frente numa mensagem fora de ordem (§19.5): anda daí até a
        // borda. Cadeia de outra época, ou que já passou da borda: não há rótulo a inserir.
        let target = UInt32(min(UInt64(hit.counter) + UInt64(SessionDerivation.receiveWindow), UInt64(UInt32.max)))
        guard let edge = border(session: hit.session, round: hit.round, from: hit.counter),
              chain.round == hit.round, chain.counter <= edge, edge <= target else { return }
        var ck = chain.ck
        var at = chain.counter
        while at < edge {
            let next = SessionDerivation.nextChainKey(ck: ck)
            ck.secureScrub()   // CK intermediário; na 1ª volta é cópia do chain.ck e o COW preserva a cadeia
            ck = next
            at += 1
        }
        defer { ck.secureScrub() }
        while true {
            let counter = at, current = ck
            insert(labels(mode: hit.mode) { SessionDerivation.label(ck: current, counter: counter, form: .chain, keyID: $0) },
                   form: .chain, at: counter, for: hit, now: now)
            if let labelKey {
                insert(labels(mode: hit.mode) { SessionDerivation.roundLabel(lk: labelKey, counter: counter, keyID: $0) },
                       form: .round, at: counter, for: hit, now: now)
            }
            if at == target { break }
            let next = SessionDerivation.nextChainKey(ck: ck)
            ck.secureScrub()
            ck = next
            at += 1
        }
    }

    /// Uma posição deslizada, na época do `hit`; posição cujo rótulo já está presente fica como está.
    private mutating func insert(_ labels: [KeyedLabel], form: SessionForm, at counter: UInt32, for hit: Hit, now: Date) {
        guard !labels.isEmpty, !occupied(labels) else { return }
        add(Position(session: hit.session, contact: hit.contact, form: form, mode: hit.mode, state: .live, round: hit.round,
                     counter: counter, series: hit.series, registeredAt: now, labels: labels))
    }

    /// Marca como consumidas as posições vivas de (sessão, rodada, contador), nas duas formas (§19.5b-4): a mensagem foi lida — na
    /// época viva pelo `consume`, na recepção anterior pela skipped key. Não desliza nada.
    mutating func markConsumed(session: Data, round: UInt32, counter: UInt32, now: Date) {
        guard session != Self.noSession else { return }   // sessão zerada = aberturas ainda não usadas: não são posição de ninguém
        markAll(where: { $0.session == session && $0.round == round && $0.counter == counter && $0.state == .live },
                .consumed, now: now)
    }

    /// Tira as posições de (sessão, rodada, contador) (§19.16.6): não coube no orçamento quando a recepção virou anterior e
    /// nunca foi lida. Não desliza nada.
    mutating func removePosition(session: Data, round: UInt32, counter: UInt32) {
        guard session != Self.noSession else { return }
        removeAll { $0.session == session && $0.round == round && $0.counter == counter }
    }

    /// Tira uma época inteira de uma sessão (§19.16.6: a recepção anterior que existia sai inteira).
    mutating func removeRound(session: Data, round: UInt32) {
        guard session != Self.noSession else { return }
        removeAll { $0.session == session && $0.round == round }
    }

    /// A maior posição presente de uma época (a borda da janela), ou `nil` sem nenhuma.
    func maxCounter(session: Data, round: UInt32) -> UInt32? {
        positions.values.filter { $0.session == session && $0.round == round }.map(\.counter).max()
    }

    // MARK: - aberturas

    /// Aceita o PRIMEIRO início de uma abertura, no contador do acerto (§19.15, §19.17.3): a posição fica consumida (§19.5b-4);
    /// `últimaSérieConsumida[contato, modo]` sobe para a série dela; as aberturas do mesmo (contato, modo) de série menor viram
    /// anteriores, com a janela inteira — morrem junto (a privada é apagada pelo estado de sessão); e as demais posições da janela
    /// DESTA abertura passam a ser da sessão que nasceu, deslizando sem buraco até `contador + receiveWindow`. Devolve `false`, sem mudar nada,
    /// se o rótulo não é de uma abertura viva ainda não usada — ou se uma das posições novas do deslizamento já existe
    /// na tabela (§19.5b-5: a sessão não nasce sobre o rótulo de outra posição, e nada é sobrescrito nem pulado em silêncio).
    @discardableResult
    mutating func acceptStart(label: Data, publicKey: Data, session: Data, now: Date) -> Bool {
        guard let id = byLabel[label], let e = positions[id], e.form == .opening, e.state == .live, e.session == Self.noSession,
              session != Self.noSession else { return false }
        let contact = e.contact
        let slid = (SessionDerivation.openingWindow...(e.counter &+ SessionDerivation.receiveWindow)).map { counter in
            labels(mode: e.mode) { SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: $0) }
        }
        guard !slid.contains(where: { occupied($0) }) else { return false }
        let key = SeriesKey(contact: contact, mode: e.mode)
        lastConsumedSeries[key] = max(lastConsumedSeries[key] ?? 0, e.series)
        markAll(where: { $0.form == .opening && $0.state == .live && $0.session == Self.noSession && $0.contact == contact
                         && $0.mode == e.mode && $0.series < e.series }, .superseded, now: now)
        for counter in 0..<SessionDerivation.openingWindow {
            let ls = labels(mode: e.mode) { SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: $0) }
            guard let wid = position(of: ls), let w = positions[wid], w.form == .opening,
                  w.session == Self.noSession, w.state == .live else { continue }
            let state: EntryState = counter == e.counter ? .consumed : .live
            replace(wid, with: Position(session: session, contact: contact, form: .opening, mode: w.mode, state: state, round: 0,
                                        counter: w.counter, series: w.series,
                                        registeredAt: state == .live ? w.registeredAt : now, labels: w.labels))
        }
        for (offset, ls) in slid.enumerated() {
            add(Position(session: session, contact: contact, form: .opening, mode: e.mode, state: .live, round: 0,
                         counter: SessionDerivation.openingWindow &+ UInt32(offset), series: e.series, registeredAt: now, labels: ls))
        }
        return true
    }

    /// Substituição de sessão (§19.15): as posições vivas da sessão — de qualquer forma, inclusive as de INÍCIO da rodada 0
    /// dela — passam a responder `sessãoAnterior` até expirarem, 24 h a partir de `now`.
    mutating func supersede(session: Data, now: Date) {
        guard session != Self.noSession else { return }
        markAll(where: { $0.session == session && $0.state == .live }, .superseded, now: now)
    }

    /// Encerramento por prazo (§26.1): o `supersede` com outro estado — só as posições VIVAS da sessão passam a responder
    /// `sessãoEncerrada` até expirarem, 24 h a partir de `now`. Quem decide QUAIS sessões encerram é o `SessionState.expire`;
    /// aqui só a marca. A consumida ou já substituída não muda (a posição que já respondia "já lida" ou "sessão anterior"
    /// continua respondendo o que já respondia — o prazo não reescreve um desfecho anterior).
    mutating func close(session: Data, now: Date) {
        guard session != Self.noSession else { return }
        markAll(where: { $0.session == session && $0.state == .live }, .closed, now: now)
    }

    /// Os rótulos de INÍCIO de uma abertura para as chaves registradas do modo, contador a contador (a janela 0…`openingWindow` − 1, §19.17.3).
    private func openingWindowLabels(mode: CryptoMode, publicKey: Data) -> [[KeyedLabel]] {
        (0..<SessionDerivation.openingWindow).map { counter in
            labels(mode: mode) { SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: $0) }
        }
    }

    /// Registra uma abertura própria não usada (§19.15, §19.17.3): a janela `0…openingWindow − 1` de posições de início, cada uma com um rótulo
    /// `HKDF(abertura_pública, "Sealbox v1 opening" ‖ contador ‖ idChave, 8)` por chave registrada do modo — qualquer uma das
    /// `openingWindow` primeiras mensagens de um começo pode ser a primeira aberta. Posição já presente fica como está; sem chave registrada no modo
    /// não há rótulo, e o primeiro registro de chave cria a janela (`registerKey`, §19.18.5).
    mutating func registerOpening(contact: UUID, mode: CryptoMode, publicKey: Data, series: UInt32, now: Date) {
        for (counter, ls) in openingWindowLabels(mode: mode, publicKey: publicKey).enumerated() where !ls.isEmpty && !occupied(ls) {
            add(Position(session: Self.noSession, contact: contact, form: .opening, mode: mode, state: .live, round: 0,
                         counter: UInt32(counter), series: series, registeredAt: now, labels: ls))
        }
    }

    /// Tira a janela de uma abertura ainda não usada (o grupo do convite some do estado de sessão, §19.14). As posições que já são
    /// de uma sessão ficam: quem as tira é a sessão.
    mutating func removeOpening(publicKey: Data, mode: CryptoMode) {
        for ls in openingWindowLabels(mode: mode, publicKey: publicKey) {
            for l in ls {
                if let id = byLabel[l.label], let p = positions[id], p.form == .opening, p.session == Self.noSession { remove(id) }
            }
        }
    }

    /// Há posição com algum dos rótulos da janela de uma abertura? (colisão no registro, §19.5b-5)
    func collides(openingPublicKey publicKey: Data, mode: CryptoMode) -> Bool {
        openingWindowLabels(mode: mode, publicKey: publicKey).contains { occupied($0) }
    }

    /// Parear de novo (§19.13/§19.15): convite novo zera `últimaSérieConsumida` daquele contato nos três modos.
    mutating func resetSeries(contact: UUID) {
        lastConsumedSeries = lastConsumedSeries.filter { $0.key.contact != contact }
    }

    /// Remoção de um contato (§19.7): todas as posições com ele, de qualquer forma e estado, e a série consumida dele.
    mutating func removeEntries(contact: UUID) {
        removeAll { $0.contact == contact }
        lastConsumedSeries = lastConsumedSeries.filter { $0.key.contact != contact }
    }

    // MARK: - chaves (§19.18.4, §19.18.5)

    /// Acrescenta uma chave ao conjunto do modo. Os rótulos dela nas posições existentes vêm de quem tem o material (o estado de
    /// sessão, `attach`): a tabela só guarda o conjunto e os rótulos. Já presente: nada muda.
    mutating func addKey(_ keyID: Data, mode: CryptoMode) {
        var ks = keys(of: mode)
        guard !ks.contains(keyID) else { return }
        ks.append(keyID)
        registeredKeys[mode] = ks.sorted { $0.lexicographicallyPrecedes($1) }
    }

    /// Anexa o rótulo de uma chave registrada à posição que tem o rótulo `existing` (o localizador: um rótulo de outra chave da
    /// mesma posição). Colisão com outra posição = `throw` (§19.5b-5). Localizador ausente, ou a chave já presente: nada muda.
    mutating func attach(_ label: KeyedLabel, toPositionOf existing: Data) throws {
        guard let id = byLabel[existing], var p = positions[id], p.label(for: label.keyID) == nil else { return }
        if let other = byLabel[label.label], other != id { throw TableError.labelCollision }
        p.labels = (p.labels + [label]).sorted { $0.keyID.lexicographicallyPrecedes($1.keyID) }
        replace(id, with: p)
    }

    /// Cria uma posição viva de sessão com os rótulos dados (o registro de chave que acha a janela sem posição, §19.18.4). Colisão
    /// com outra posição = `throw` (§19.5b-5); sem rótulo, nada.
    mutating func createPosition(session: Data, contact: UUID, form: SessionForm, mode: CryptoMode, round: UInt32, counter: UInt32,
                                 series: UInt32, now: Date, labels ls: [KeyedLabel]) throws {
        guard !ls.isEmpty else { return }
        if occupied(ls) { throw TableError.labelCollision }
        add(Position(session: session, contact: contact, form: form, mode: mode, state: .live, round: round, counter: counter,
                     series: series, registeredAt: now, labels: ls))
    }

    /// Tira uma chave do conjunto do modo e os rótulos dela de todas as posições; a posição que fica sem rótulo nenhum sai (ninguém
    /// a acha mais, §19.18.4).
    mutating func removeKey(_ keyID: Data, mode: CryptoMode) {
        registeredKeys[mode] = keys(of: mode).filter { $0 != keyID }
        if registeredKeys[mode]?.isEmpty == true { registeredKeys[mode] = nil }
        for (id, p) in positions where p.mode == mode && p.label(for: keyID) != nil {
            var q = p
            q.labels.removeAll { $0.keyID == keyID }
            if q.labels.isEmpty { remove(id) } else { replace(id, with: q) }
        }
    }

    /// O localizador de uma posição da janela de INÍCIO de uma abertura (qualquer rótulo dela, de uma chave registrada), para o
    /// `attach` de uma chave nova; `nil` se a posição não existe.
    func openingLocator(mode: CryptoMode, publicKey: Data, counter: UInt32) -> Data? {
        for keyID in keys(of: mode) {
            let l = SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: keyID)
            if byLabel[l] != nil { return l }
        }
        return nil
    }

    /// Um rótulo qualquer da posição (sessão, rodada, contador, forma), para o `attach`; `nil` se não existe.
    func sessionLocator(session: Data, round: UInt32, counter: UInt32, form: SessionForm) -> Data? {
        positions.values.first { $0.session == session && $0.round == round && $0.counter == counter && $0.form == form }?
            .labels.first?.label
    }

    /// As posições vivas de (sessão, rodada) de uma forma, pelo contador: o que o registro de uma chave nova percorre.
    func counters(session: Data, round: UInt32, form: SessionForm) -> [UInt32] {
        positions.values.filter { $0.session == session && $0.round == round && $0.form == form }.map(\.counter).sorted()
    }

    /// Quantas sessões têm posição VIVA registrada numa chave (§19.18.8, o aviso do "Excluir agora"): lido, nunca gravado.
    func liveSessions(keyID: Data) -> Int {
        Set(positions.values.filter { $0.state == .live && $0.session != Self.noSession && $0.label(for: keyID) != nil }
            .map(\.session)).count
    }

    // MARK: - a migração das janelas (§60)

    /// Alarga uma janela gravada com uma regra menor (§60.2 item 3): a janela (sessão, rodada, forma) em `counters`. `labels(c)` dá os
    /// rótulos do contador `c`, um por chave registrada do modo, e é chamado uma vez por contador, em ordem crescente; todos se calculam
    /// antes de inserir, porque a borda só se sabe olhando o intervalo inteiro. A borda é a maior posição do intervalo que é DESTA janela
    /// (a mesma sessão, rodada e forma): a posição alheia achada por um rótulo não conta. Sem borda, ou com a borda marcada, nada muda;
    /// com a borda viva, cada contador acima dela ganha uma posição `.live` que herda da borda o contato, o modo, a série e o
    /// `registeredAt`, e o contador com algum rótulo já ocupado fica de fora, como no deslizamento (`insert`). A janela com algum rótulo em
    /// `excluding` (as posições que o decode descartou, §62.3) não se alarga: sem isto a vizinha viva viraria a borda e recriaria a
    /// descartada. Não lança: a migração que lança trancaria o estado inteiro.
    mutating func widen(session: Data, round: UInt32, form: SessionForm, counters: ClosedRange<UInt32>, excluding: Set<Data> = [], labels: (UInt32) -> [KeyedLabel]) {
        let window = counters.map { (counter: $0, labels: labels($0)) }
        // §62.3: a janela que perdeu uma posição no descarte (`excluding`: os rótulos das descartadas) não se alarga, e a descartada não volta
        if window.contains(where: { w in w.labels.contains { excluding.contains($0.label) } }) { return }
        var edge: (counter: UInt32, position: Position)?
        for c in window.reversed() {
            guard let id = position(of: c.labels), let p = positions[id],
                  p.session == session, p.round == round, p.form == form else { continue }
            edge = (c.counter, p)
            break
        }
        guard let edge, edge.position.state == .live else { return }
        for c in window where c.counter > edge.counter && !c.labels.isEmpty && !occupied(c.labels) {
            add(Position(session: session, contact: edge.position.contact, form: form, mode: edge.position.mode, state: .live,
                         round: round, counter: c.counter, series: edge.position.series, registeredAt: edge.position.registeredAt,
                         labels: c.labels))
        }
    }

    // MARK: - expiração

    /// Uma época de uma sessão: a chave do que está vivo no `expire` (§19.16.6).
    struct SessionRound: Sendable, Hashable {
        let session: Data
        let round: UInt32
    }

    /// O que está vivo numa época, para o `expire` (§19.16.6): a primeira posição ainda não lida — na recepção atual, o
    /// contador dela; na recepção anterior, nenhuma (`UInt32.max`); na janela do passo que espero, 0 — e os contadores das
    /// skipped keys da época.
    struct LiveReceive: Sendable, Equatable {
        let counter: UInt32
        let skipped: Set<UInt32>
    }

    /// Expira (§19.16.6, F8). Posição não substituída de uma época em `live` fica a partir da primeira posição não lida — não
    /// guarda segredo, e expirá-la mataria a sessão parada (medido em 15/09) — ou enquanto existir a skipped key da posição: a
    /// posição pulada vive o TTL da skipped key, contado do registro dela, não do registro da posição. Posição marcada como
    /// substituída, consumida ou encerrada (§26.1) expira 24 h depois da marca, mesmo com a época em `live`; a de época fora de
    /// `live`, 24 h depois do registro. Abertura viva NÃO expira aqui: sai por consumo, aposentadoria ou quando o grupo do convite
    /// some (§19.15).
    mutating func expire(now: Date, live: [SessionRound: LiveReceive]) {
        let cutoff = now.addingTimeInterval(-24 * 3600)
        removeAll { p in
            switch p.state {
            case .live:
                // abertura ainda não usada não expira (§19.5b-10); a posição de INÍCIO de uma sessão segue a regra das épocas, abaixo
                if p.form == .opening, p.session == Self.noSession { return false }
                if let r = live[SessionRound(session: p.session, round: p.round)] {
                    return !(p.counter >= r.counter || r.skipped.contains(p.counter))
                }
                return p.registeredAt < cutoff
            case .superseded, .consumed, .closed:
                return p.registeredAt < cutoff
            }
        }
    }
}

extension SessionLookupTable {
    /// Igualdade pela forma canônica (§19.18.4): as posições, o conjunto de chaves e as séries — nunca os identificadores de
    /// memória das posições, que mudam a cada decodificação.
    static func == (a: SessionLookupTable, b: SessionLookupTable) -> Bool {
        a.allPositions == b.allPositions && a.registeredKeys == b.registeredKeys && a.consumedSeries == b.consumedSeries
    }
}
