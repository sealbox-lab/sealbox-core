import Foundation

/// §19.18.4/§19.18.5 — as chaves estáticas minhas registradas na tabela. O estado é quem tem o material dos rótulos (as cadeias, as
/// `LK`, as aberturas públicas); a tabela só guarda o conjunto e os rótulos. Nenhuma operação aqui pede biometria: registrar é
/// derivar rótulos das públicas e do material de sessão.
extension SessionState {
    /// O teto de chaves registradas num modo (AT6-08): a posição leva um rótulo por chave do modo, e o SBXT grava essa contagem em
    /// `n(1)` (§19.18.12). O registro é o único lugar que faz o conjunto crescer, e recusa antes de passar daqui.
    static let maxKeysPerMode = Int(UInt8.max)

    /// Registra uma chave estática minha no modo (§19.18.4): o conjunto ganha a chave, e a tabela ganha o rótulo dela em toda
    /// posição do modo **cujo material o estado ainda guarda** — as janelas de INÍCIO das aberturas ainda não usadas dos grupos PAREADOS (criadas se
    /// não existem: a primeira chave de um modo, a migração do `0x03`), as posições de INÍCIO da rodada 0 de uma sessão nascida, a
    /// janela de CADEIA da recepção atual, a de RODADA da recepção atual e a do passo que espero. As puladas, as da recepção
    /// anterior, as consumidas e as substituídas não têm material e ficam com os rótulos que tinham: já foram enviadas em outra
    /// chave (§19.18.4). Já registrada: nada muda. Colisão (§19.5b-5) ⇒ `labelCollision`; o modo já com `maxKeysPerMode` chaves ⇒
    /// `keySetRule` (AT6-08); nos dois, nada muda.
    mutating func registerKey(_ keyID: Data, mode: CryptoMode, now: Date) throws {
        guard !table.keys(of: mode).contains(keyID) else { return }
        guard table.keys(of: mode).count < Self.maxKeysPerMode else { throw SessionStateError.keySetRule }
        var work = table
        work.addKey(keyID, mode: mode)
        typealias KeyedLabel = SessionLookupTable.KeyedLabel

        // aberturas ainda não usadas dos grupos PAREADOS: a janela 0…`openingWindow` − 1 de cada uma, pela abertura pública. O grupo
        // não pareado não tem posição na tabela (§62): a busca (`lookup`) deriva os rótulos dele com as chaves registradas
        for g in groups {
            guard let contact = g.pairedContact else { continue }
            for o in g.openings where o.key.publicKey.mode == mode {
                let pk = o.key.publicKey.rawRepresentation
                if (0..<SessionDerivation.openingWindow).contains(where: { work.openingLocator(mode: mode, publicKey: pk, counter: $0) != nil }) {
                    for c in 0..<SessionDerivation.openingWindow {
                        guard let loc = work.openingLocator(mode: mode, publicKey: pk, counter: c) else { continue }
                        try work.attach(KeyedLabel(label: SessionDerivation.openingLabel(publicKey: pk, counter: c, keyID: keyID),
                                                   keyID: keyID), toPositionOf: loc)
                    }
                } else {
                    guard !work.collides(openingPublicKey: pk, mode: mode) else { throw SessionLookupTable.TableError.labelCollision }
                    work.registerOpening(contact: contact, mode: mode, publicKey: pk, series: o.series, now: now)
                }
            }
        }

        for s in sessions where s.mode == mode {
            let keys = work.keys(of: mode)
            /// A janela (rodada, forma) a partir de `from`: anexa a chave nova às posições que existem; sem nenhuma, cria a janela
            /// canônica de `receiveWindow` com os rótulos de todas as chaves do modo. `derive(contador, idChave)` dá o rótulo, e é
            /// chamada com o contador em ordem crescente (a da cadeia só anda para a frente). A janela que não cabe num `UInt32` (o
            /// contador perto de 2³²) não se cria e fica como está, a mesma guarda do `widenWindows` (M3-01).
            func cover(round: UInt32, form: SessionForm, from: UInt32, _ derive: (UInt32, Data) -> Data) throws {
                let existing = work.counters(session: s.sessionID, round: round, form: form).filter { $0 >= from }
                if existing.isEmpty {
                    guard let window = SessionDerivation.window(from: from, count: SessionDerivation.receiveWindow) else { return }
                    for c in window {
                        try work.createPosition(session: s.sessionID, contact: s.contact, form: form, mode: mode, round: round,
                                                counter: c, series: s.series, now: now,
                                                labels: keys.map { KeyedLabel(label: derive(c, $0), keyID: $0) })
                    }
                } else {
                    for c in existing {
                        guard let loc = work.sessionLocator(session: s.sessionID, round: round, counter: c, form: form) else { continue }
                        try work.attach(KeyedLabel(label: derive(c, keyID), keyID: keyID), toPositionOf: loc)
                    }
                }
            }
            if let recv = s.recv {
                if recv.chain.round == 0 {
                    // INÍCIO da rodada 0 de uma sessão que o outro abriu: pela abertura pública que a sessão guarda. Na sessão que EU
                    // iniciei, a abertura é a do outro (o rótulo de saída), e a rodada 0 não tem posição de recepção
                    if !s.initiatedByMe, let pk = s.startOpening {
                        try cover(round: 0, form: .opening, from: recv.chain.counter) {
                            SessionDerivation.openingLabel(publicKey: pk, counter: $0, keyID: $1)
                        }
                    }
                } else {
                    // a recepção atual: a janela de CADEIA pelo CK de cada contador, a de RODADA pela LK da época
                    var ck = recv.chain.ck
                    var at = recv.chain.counter
                    defer { ck.secureScrub() }
                    try cover(round: recv.chain.round, form: .chain, from: recv.chain.counter) { c, k in
                        while at < c {
                            let next = SessionDerivation.nextChainKey(ck: ck)
                            ck.secureScrub()
                            ck = next
                            at &+= 1
                        }
                        return SessionDerivation.label(ck: ck, counter: c, form: .chain, keyID: k)
                    }
                    if let lk = recv.labelKey {
                        try cover(round: recv.chain.round, form: .round, from: recv.chain.counter) {
                            SessionDerivation.roundLabel(lk: lk, counter: $0, keyID: $1)
                        }
                    }
                }
            }
            // a janela do passo que espero (há `dk`): a LK sai da raiz, como no registro (§19.16.5)
            if s.dk != nil {
                var lk = s.root.nextRoundLabelKey()
                defer { lk.secureScrub() }
                try cover(round: s.root.round &+ 1, form: .round, from: 0) {
                    SessionDerivation.roundLabel(lk: lk, counter: $0, keyID: $1)
                }
            }
        }
        table = work
    }

    /// A migração do legado (§60.2 item 3): o estado gravado pela regra de 8 tem as janelas com 8 posições; cada janela que o
    /// `registerKey` cobre alarga até a de hoje, pelo `widen` da tabela, na ordem do `registerKey` (as aberturas de cada grupo, depois
    /// cada sessão, e nela a recepção antes do passo). A recepção com o contador perto de 2³² fica como está: o intervalo dela não
    /// cabe num `UInt32`. Só o decode do legado chama. `excluding` são os rótulos que o decode DESCARTOU (§62.3): a janela que perdeu uma posição assim não se alarga.
    /// Não lança; todo `CK` e `LK` derivado aqui se zera.
    mutating func widenWindows(excluding: Set<Data> = []) {
        typealias KeyedLabel = SessionLookupTable.KeyedLabel
        let o = SessionDerivation.openingWindow, w = SessionDerivation.receiveWindow
        // (a) as aberturas ainda não usadas: 0…O−1, pela abertura pública
        for g in groups {
            for op in g.openings {
                let keys = table.keys(of: op.key.publicKey.mode)
                let pk = op.key.publicKey.rawRepresentation
                table.widen(session: SessionLookupTable.noSession, round: 0, form: .opening, counters: 0...(o - 1), excluding: excluding) { c in
                    keys.map { KeyedLabel(label: SessionDerivation.openingLabel(publicKey: pk, counter: c, keyID: $0), keyID: $0) }
                }
            }
        }
        for s in sessions {
            let keys = table.keys(of: s.mode)
            if let recv = s.recv, let range = SessionDerivation.window(from: recv.chain.counter, count: w) {
                if recv.chain.round == 0 {
                    // (b) o INÍCIO da rodada 0 de uma sessão que o outro abriu, pela abertura pública que a sessão guarda
                    if !s.initiatedByMe, let pk = s.startOpening {
                        table.widen(session: s.sessionID, round: 0, form: .opening, counters: range, excluding: excluding) { c in
                            keys.map { KeyedLabel(label: SessionDerivation.openingLabel(publicKey: pk, counter: c, keyID: $0), keyID: $0) }
                        }
                    }
                } else {
                    // (c) a recepção da rodada 1 em diante: a CADEIA pelo CK de cada contador, a RODADA pela LK da época
                    var ck = recv.chain.ck
                    var at = recv.chain.counter
                    defer { ck.secureScrub() }
                    table.widen(session: s.sessionID, round: recv.chain.round, form: .chain, counters: range, excluding: excluding) { c in
                        while at < c {
                            let next = SessionDerivation.nextChainKey(ck: ck)
                            ck.secureScrub()
                            ck = next
                            at &+= 1
                        }
                        return keys.map { KeyedLabel(label: SessionDerivation.label(ck: ck, counter: c, form: .chain, keyID: $0), keyID: $0) }
                    }
                    if let lk = recv.labelKey {
                        table.widen(session: s.sessionID, round: recv.chain.round, form: .round, counters: range, excluding: excluding) { c in
                            keys.map { KeyedLabel(label: SessionDerivation.roundLabel(lk: lk, counter: c, keyID: $0), keyID: $0) }
                        }
                    }
                }
            }
            // (d) a janela do passo que espero (há `dk`): a LK sai da raiz, como no registro (§19.16.5)
            if s.dk != nil {
                var lk = s.root.nextRoundLabelKey()
                defer { lk.secureScrub() }
                table.widen(session: s.sessionID, round: s.root.round &+ 1, form: .round, counters: 0...(w - 1), excluding: excluding) { c in
                    keys.map { KeyedLabel(label: SessionDerivation.roundLabel(lk: lk, counter: c, keyID: $0), keyID: $0) }
                }
            }
        }
    }

    /// Tira uma chave do modo (§19.18.5, a purga): os rótulos dela saem; a posição sem rótulo nenhum sai.
    mutating func unregisterKey(_ keyID: Data, mode: CryptoMode) {
        table.removeKey(keyID, mode: mode)
    }

    /// Acerta `chavesRegistradas` contra as chaves vivas do chaveiro, nos dois sentidos (§19.18.5 pontos 4 e 5): registra as que
    /// faltam e tira as que saíram. `vivas` = as de TODOS os modos.
    @_spi(SealboxInternal) public mutating func reconcileKeys(vivas: [ChaveViva], now: Date) throws {
        var next = self   // tudo ou nada: o registro não pode ser parcial (§19.18.4)
        for mode in [CryptoMode.classic, .compact, .quantum] {
            let live = Set(vivas.filter { $0.modo == mode }.map(\.idChave))
            for keyID in next.table.keys(of: mode) where !live.contains(keyID) { next.unregisterKey(keyID, mode: mode) }
            for viva in vivas where viva.modo == mode { try next.registerKey(viva.idChave, mode: mode, now: now) }
        }
        self = next
    }

    /// As sessões com posição viva registrada numa chave (§19.18.8, o aviso do "Excluir agora"): só leitura.
    @_spi(SealboxInternal) public func sessoesVivas(naChave keyID: Data) -> Int { table.liveSessions(keyID: keyID) }
}

/// O token da emissão (§19.18.5, estrutural): o meu bundle, cujas chaves KEM estão registradas na tabela de sessão. O `init` é
/// interno ao módulo — só o `garantirEmissao` o cria —, e os produtores do que leva a minha identidade para fora
/// (`certObjectParaEmissao`, `bundleDoConvite`, `exportKeyUpdate`) só aceitam o token: a fachada, em outro módulo, não emite o meu
/// bundle sem antes registrar as chaves dele (nenhum objeto que leve uma chave estática minha sai antes de ela estar registrada).
@_spi(SealboxInternal) public struct ChavesEmitiveis: Sendable {
    @_spi(SealboxInternal) public let bundle: KeyBundle
    init(bundle: KeyBundle) { self.bundle = bundle }
}

/// O token do convite SEM o registro (§62.6): o meu bundle, cujas chaves KEM estão vivas no chaveiro mas NÃO registradas na tabela. Existe
/// porque o `ChavesEmitiveis` prova, pelo tipo, que as chaves estão registradas (é o que o `certObjectParaEmissao` e o `exportKeyUpdate`
/// exigem), e um segundo produtor dele que não registra faria dessa garantia uma convenção. O `init` é interno: só o
/// `SessionInvitesPart.inviteToken` o cria, e só a sobrecarga `bundleDoConvite(_: ChavesDoConvite, convite:)` o aceita.
@_spi(SealboxInternal) public struct ChavesDoConvite: Sendable {
    /// Interno: só o `CanonicalBundleSerializer`, no módulo, o lê (o `ChavesEmitiveis` o expõe por SPI porque outro módulo o lê; este não).
    let bundle: KeyBundle
    init(bundle: KeyBundle) { self.bundle = bundle }
}

extension SessionState {
    /// Garante que as chaves KEM do bundle a emitir estão registradas (§19.18.5 ponto 1), registrando as que faltam, e devolve o
    /// token. Chamado de dentro de um `withSessionState`. Uma chave do bundle que não está viva no chaveiro (`vivas`) ⇒
    /// `emissionKeyNotLive`, e nada sai.
    @_spi(SealboxInternal) public mutating func garantirEmissao(meuBundle: KeyBundle, chavesVivas vivas: [ChaveViva],
                                                                now: Date) throws -> ChavesEmitiveis {
        var next = self
        for (mode, keyID) in try Self.chavesKEMVivas(meuBundle: meuBundle, chavesVivas: vivas) {
            try next.registerKey(keyID, mode: mode, now: now)
        }
        self = next
        return ChavesEmitiveis(bundle: meuBundle)
    }

    /// O idChave da chave KEM do bundle em cada modo, conferido contra as vivas do chaveiro (§19.18.5 ponto 1): uma que não está viva (do
    /// mesmo modo e do mesmo idChave) ⇒ `emissionKeyNotLive`, e nada sai. A conferência única dos dois produtores: o `garantirEmissao`
    /// (que registra) e o `SessionInvitesPart.inviteToken` (que não).
    static func chavesKEMVivas(meuBundle: KeyBundle, chavesVivas vivas: [ChaveViva]) throws -> [(mode: CryptoMode, keyID: Data)] {
        try [CryptoMode.classic, .compact, .quantum].map { mode in
            let keyID = SessionDerivation.keyID(mode: mode, publicKey: meuBundle.kemPublicKey(mode: mode).rawRepresentation)
            guard vivas.contains(where: { $0.modo == mode && $0.idChave == keyID }) else { throw SessionStateError.emissionKeyNotLive }
            return (mode, keyID)
        }
    }
}
