import CryptoKit
import Foundation
import Security

/// Erros de ESTRUTURA do estado de sessão (§19.14) — falha fechada, tipada. O codec devolve estes; o
/// store mapeia para `corruptedState`.
enum SessionStateError: Error, Equatable {
    case badMagic
    case unsupportedVersion
    case short              // over-read (uma seção ou um campo aponta além do buffer)
    case trailingData       // sobra depois do último campo (no todo ou dentro de uma seção)
    case badMode            // modo fora de {0x01, 0x02, 0x03}
    case badForm            // forma fora de {0x01, 0x02, 0x03}
    case badFlag            // byte booleano fora de {0x00, 0x01}, ou estado de entrada da tabela fora de {0x00, 0x01, 0x02, 0x03 (`.closed`, §26.1)}
    case badIDLength        // conviteID / usedConviteID ≠ 16 B
    case tooManySkipped     // mais de `maxSkipped` skipped keys numa sessão, ou mais de `maxSkippedPerRound` numa rodada (§19.16.6, §60)
    case duplicateOpening   // duas aberturas com o mesmo (modo, série) num grupo
    case badPrivateLength   // privada ≠ 32 B
    case invalidKey         // o CryptoKit recusou a chave privada
    case unorderedEntries   // tabela por rótulo / séries por contato fora da ordem estritamente crescente (repetição inclusa)
    case timestampOutOfRange // instante do SBXT acima de 2^53 s: o Date perderia bits (N19) e a soma do prazo daria a volta (§26.1, §29)
    // ===== invariantes do estado por época (§19.16.2; recusas da §19.16.7) =====
    case previousReceive    // recepção anterior sem recepção, ou com rodada diferente da de recepção menos 2
    case roundParity        // rodada de envio ou de recepção com a paridade errada para quem iniciou
    case sessionRound       // rodada da sessão diferente da maior entre as de envio e recepção, ou sem nenhuma das duas
    case dkXorEkOwed        // não há exatamente um de `dk` e `ekDevida`
    case dkRule             // `dk` sem envio não reconhecido, ou envio não reconhecido sem `dk`
    case pendingRule        // passo pendente fora de "envio presente, não reconhecido e com rodada ≥ 1"
    case startPendingRule   // início pendente fora de "fui eu que iniciei, o envio é da rodada 0 e não foi reconhecido" (§19.17.5)
    case startOpeningRule   // abertura pública da rodada 0 fora de "início pendente, ou recepção na rodada 0" (§19.17.3)
    case modeMismatch       // `dk` de outro modo que o da sessão
    case badKeyLength       // `ekDevida`, `enc`, `ek_nova` ou `LK` fora do tamanho, ou `LK` da recepção contra a rodada dela
    case skippedOrder       // skipped keys fora da ordem estritamente crescente de (rodada, contador)
    case skippedRound       // skipped key de rodada que não é a da recepção nem a da recepção anterior
    case skippedAhead       // skipped key da rodada da recepção com contador que não é menor que o dela
    case openingEntryNotZero // entrada de INÍCIO fora da rodada 0, ou de abertura ainda não usada (sessão zerada) fora da janela 0…`openingWindow` − 1 (§19.17.3)
    case entryWithoutContact // entrada de CADEIA ou RODADA com o contato zerado; na 0x07 (§62.3, R3) também a de INÍCIO — a 0x06/0x05 aceitava a de INÍCIO sem contato (§19.14) e a descarta ao migrar
    case pairedInInvites     // §62.3 (R2): grupo PAREADO (contato não zerado) na 1ª parte da 0x07, a dos convites
    case unpairedInSessions  // §62.3 (R3): grupo NÃO pareado (contato zerado) na 2ª parte da 0x07, a das sessões
    case keySetRule          // §19.18.9: conjunto de chaves de um modo repetido, fora de ordem, vazio, ou chave de tamanho errado; no registro, o modo já no teto (`maxKeysPerMode`, AT6-08)
    case positionLabels      // §19.18.9: posição sem rótulo, com a mesma chave duas vezes, fora de ordem, ou com chave fora do conjunto do modo
    case emissionKeyNotLive  // §19.18.5: uma chave KEM do bundle a emitir não está viva no chaveiro — a emissão falha fechado
    case pairingRecordRule   // TASK-76 (76.6.1): registro de pareamento fora das invariantes — peerR sem vínculo (I-a), vínculo de outro contato (I-b), tamanho ou bits altos de R/peerR (I-c)
}

/// Chave PRIVADA de uma abertura minha (§19.14): tipada pelo CryptoKit; o segredo só vira bytes no
/// encode. `==` pela pública correspondente.
enum OpeningPrivateKey: Sendable {
    case classic(P256.KeyAgreement.PrivateKey)        // modo 0x01 — rawRepresentation 32 B
    case compact(Curve25519.KeyAgreement.PrivateKey)  // modo 0x02 — rawRepresentation 32 B (ALIASA o buffer da chave)
    case quantum(XWingMLKEM768X25519.PrivateKey)      // modo 0x03 — seedRepresentation 32 B (buffer próprio)

    var modeTag: UInt8 {
        switch self {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
    }

    /// A pública, no formato do convite (§19.13).
    var publicKey: InviteOpeningKey {
        switch self {
        case .classic(let k): .classic(k.publicKey)
        case .compact(let k): .compact(k.publicKey)
        case .quantum(let k): .quantum(k.publicKey)
        }
    }

    /// Os 32 B do segredo num buffer PRÓPRIO (o `rawRepresentation` da Curve25519 aliasa a chave viva —
    /// `Data+SecureScrub.swift`): quem chama zera depois de usar.
    func scrubbableSecret() -> Data {
        switch self {
        case .classic(let k): Data(scrubbableCopyOf: k.rawRepresentation)
        case .compact(let k): Data(scrubbableCopyOf: k.rawRepresentation)
        case .quantum(let k): k.seedRepresentation
        }
    }
}

extension OpeningPrivateKey: Equatable {
    static func == (a: OpeningPrivateKey, b: OpeningPrivateKey) -> Bool { a.publicKey == b.publicKey }
}

/// Uma abertura emitida: série e a privada (§19.14a).
struct IssuedOpening: Sendable, Equatable {
    let series: UInt32
    let key: OpeningPrivateKey

    init(series: UInt32, key: OpeningPrivateKey) {
        self.series = series
        self.key = key
    }
}

/// Uma abertura minha recém-gerada, ainda fora do estado (§19.2): a privada com a série, e o que sai dela para o convite, para a
/// reposição e para a tabela. Quem a grava é o `addInviteGroup` ou o `addReposition`.
@_spi(SealboxInternal) public struct PendingOpening: Sendable {
    let opening: IssuedOpening

    /// Uma abertura nova do modo, com a série: o mesmo par KEM do modo que o ratchet usa (§19.16.1).
    @_spi(SealboxInternal) public static func make(mode: CryptoMode, series: UInt32) throws -> PendingOpening {
        PendingOpening(opening: IssuedOpening(series: series, key: try SessionKEM.generateRatchetKey(mode: mode)))
    }

    /// As seis aberturas de um convite, na ordem fixa da §19.13: Clássico, Compacto e Quantum, séries 1 e 2 em cada.
    static func invite() throws -> [PendingOpening] {
        var out: [PendingOpening] = []
        for mode in [CryptoMode.classic, .compact, .quantum] {
            for series: UInt32 in [1, 2] { out.append(try make(mode: mode, series: series)) }
        }
        return out
    }

    /// A pública no formato do convite (§19.13).
    var inviteOpening: InviteOpening { InviteOpening(key: opening.key.publicKey, series: opening.series) }

    /// `abertura_reposta` (§19.3): `série(4 BE) ‖ chave pública do modo`, a pública como no convite.
    @_spi(SealboxInternal) public var reposted: Data { BE.u32(opening.series) + opening.key.publicKey.rawRepresentation }

    /// A série da abertura.
    @_spi(SealboxInternal) public var series: UInt32 { opening.series }

    /// A pública no formato do convite: dela saem os rótulos da janela de início da abertura (§19.17.3).
    var publicKeyBytes: Data { opening.key.publicKey.rawRepresentation }
}

/// Grupo de aberturas emitidas, por convite (§19.14a): as reposições entram no grupo do convite pareado.
/// `pairedContact == nil` = convite ainda não pareado (vence em `notAfter`).
struct IssuedInviteGroup: Sendable, Equatable {
    let id: Data
    /// Só baixa depois do `init`, pelo `clampExpiry` (§29).
    private(set) var notAfter: UInt64
    let usedInviteID: Data
    var pairedContact: UUID?
    var openings: [IssuedOpening]
    /// O registro do código curto (TASK-76, 76.6.1): `nil` = convite legado (0x03), ou registro já fechado. Com segredo: sai do estado só pelo `dropGroups` e
    /// pelo `closePairing`, que o zeram (76.6.5).
    var pairing: PairingRecord?
    /// O pacote da emissão (AT79-02, AT91-02; D1/D4): a época e a validade do certificado do `KeyBundle` que foi no wire.
    /// Só existe enquanto o grupo não está pareado (`pairedContact == nil`); o `pairGroup` o apaga no mesmo passo em que grava o contato.
    private(set) var package: SessionState.IssuedPackage?

    init(id: Data, notAfter: UInt64, usedInviteID: Data, pairedContact: UUID?, openings: [IssuedOpening], pairing: PairingRecord? = nil,
         package: SessionState.IssuedPackage? = nil) throws {
        self.id = id
        self.notAfter = notAfter
        self.usedInviteID = usedInviteID
        self.pairedContact = pairedContact
        self.openings = openings
        self.pairing = pairing
        self.package = package
        try validate()
    }

    /// O grupo NÃO pareado de um convite emitido (§19.14a): a construção única do `SessionState.addInviteGroup` e do
    /// `SessionInvitesPart.addInvite` (§62.5), que não repetem a montagem.
    init(unpairedID id: Data, notAfter: UInt64, usedInviteID: Data, openings: [PendingOpening], package: SessionState.IssuedPackage? = nil) throws {
        try self.init(id: id, notAfter: notAfter, usedInviteID: usedInviteID, pairedContact: nil, openings: openings.map(\.opening), package: package)
    }

    /// Apaga o pacote da emissão ao parear o grupo (D4): chamado exclusivamente pelo `SessionState.pairGroup`.
    mutating func clearPackageOnPair() {
        package = nil
    }

    /// As regras do grupo, num lugar só: o `init` as confere, e o encode do SBXT de novo, antes de gravar — `openings` é `var`.
    func validate() throws {
        guard id.count == 16, usedInviteID.count == 16 else { throw SessionStateError.badIDLength }
        var seen = Set<UInt64>()
        for o in openings {
            let key = (UInt64(o.key.modeTag) << 32) | UInt64(o.series)
            guard seen.insert(key).inserted else { throw SessionStateError.duplicateOpening }
        }
        if pairedContact != nil, package != nil { throw SessionStateError.pairedInInvites }
        try pairing?.validate(pairedContact: pairedContact)
    }

    /// §29: o grupo não pareado nunca vale mais que `validity` à frente do agora da passada — o convite emitido com o relógio
    /// adiantado vence contado da passada, não do relógio errado. Só baixa; o pareado não vence (§19.14) e não se toca. A
    /// subtração só roda com `notAfter > nowS`, e a soma só quando `nowS + validity < notAfter`: nenhuma das duas dá a volta.
    mutating func clampExpiry(now nowS: UInt64, validity: UInt64) {
        guard pairedContact == nil, notAfter > nowS, notAfter - nowS > validity else { return }
        notAfter = nowS + validity
    }
}

extension Array where Element == IssuedInviteGroup {
    /// A validade dos convites (§19.14, §29), numa regra só: o `SessionState.expire` e o `SessionInvitesPart.expire` a chamam. Primeiro o
    /// grampo (o convite emitido com o relógio adiantado nunca fica mais que a validade à frente da passada), depois sai o grupo vencido
    /// SEM parear; o pareado nunca vence. O grupo não pareado não tem posição na tabela (§62): sai sozinho, sem rótulo a retirar.
    mutating func expireInvites(now nowS: UInt64) {
        for g in indices { self[g].clampExpiry(now: nowS, validity: PreparedInvite.validity) }
        dropGroups(where: { $0.pairedContact == nil && nowS > $0.notAfter })
    }

    /// O ÚNICO lugar que remove um `IssuedInviteGroup` de um array (TASK-76, 76.6.5; P8: estrutural antes de convenção): zera o segredo do registro de cada
    /// grupo que casa e só então o solta. Só toca os grupos com registro: sem nenhum, nenhuma mutação e nenhum copy-on-write do array. O `scrub()` do
    /// `Data` zera no lugar SE o buffer for próprio; se outro dono o divide, o copy-on-write zera uma cópia (`Data+SecureScrub.swift`) — por isso cada
    /// dono zera o seu, e o último zera o original (SC-12).
    mutating func dropGroups(where shouldDrop: (IssuedInviteGroup) -> Bool) {
        for g in indices where self[g].pairing != nil && shouldDrop(self[g]) { self[g].pairing?.secret.scrub() }
        removeAll(where: shouldDrop)
    }
}

/// Skipped key (§19.16.6): a `MK` de uma posição pulada, por (rodada, contador) — o contador recomeça a cada rodada —, com
/// o instante do registro (TTL 24 h).
struct SkippedKey: Sendable, Equatable {
    let round: UInt32
    let counter: UInt32
    var mk: Data
    /// Só baixa depois do `init`, pelo `clampRegistration` (§29).
    private(set) var registeredAt: UInt64

    init(round: UInt32, counter: UInt32, mk: Data, registeredAt: UInt64) {
        self.round = round
        self.counter = counter
        self.mk = mk
        self.registeredAt = registeredAt
    }

    mutating func scrub() { mk.secureScrub() }

    /// §29: o registro no futuro (o relógio recuou depois de registrar) baixa para o agora da passada, e o TTL conta dali.
    /// Só baixa.
    mutating func clampRegistration(toNow nowS: UInt64) {
        if registeredAt > nowS { registeredAt = nowS }
    }
}

/// Uma sessão viva com um contato, por época (§19.14, §19.16.2). A rodada de cada cadeia diz a direção dela (par A→B,
/// ímpar B→A), e `initiatedByMe` diz qual das duas é a minha. O `validate` recusa estado que o protocolo nunca produz (as
/// invariantes da §19.16.2, recusas da §19.16.7): o `init` passa por ele — e o decode, pelo `init` —, e o encode, antes de gravar.
struct StoredSession: Sendable, Equatable {
    static let maxSkipped = 2 * maxSkippedPerRound
    static let maxSkippedPerRound = 10

    /// O envio da minha época atual e se o outro já o reconheceu (aplicou um passo depois dele).
    struct Send: Sendable, Equatable {
        var chain: SessionChain
        var acknowledged: Bool
    }

    /// A recepção da época atual do outro e a `LK` dela — só a partir da rodada 1: a rodada 0 não usa a forma RODADA.
    struct Receive: Sendable, Equatable {
        var chain: SessionChain
        var labelKey: Data?
    }

    /// O meu passo ainda não reconhecido (E2, §19.16.2): o `enc` e a `ek_nova` que toda mensagem RODADA da época repete,
    /// e a `LK` da época.
    struct Pending: Sendable, Equatable {
        let enc: Data
        let ekNew: Data
        var labelKey: Data
    }

    /// O início pendente (§19.17.5): o que TODA mensagem da rodada 0 repete enquanto o meu início não é reconhecido — a
    /// encapsulação contra a abertura, a `ek_inicial` e a assinatura ÚNICA do material do início, com o `h_corpo_assinado` quando o
    /// começo nasceu com `SBXS`. Reconhecido (chegou o passo 1 do outro), é zerado e some.
    struct StartPending: Sendable, Equatable {
        let enc: Data
        let ekInitial: Data
        var signature: Data
        let signedBodyHash: Data?
    }

    let contact: UUID
    let series: UInt32
    let mode: CryptoMode
    let initiatedByMe: Bool
    let sessionID: Data
    var root: SessionRoot
    var send: Send?
    var recv: Receive?
    var previousReceiveRound: UInt32?
    /// A privada da última `ek` que eu publiquei e o outro ainda não respondeu — a mesma forma de chave da abertura.
    var dk: OpeningPrivateKey?
    /// A `ek` do outro a que devo o próximo passo.
    var ekOwed: Data?
    var pending: Pending?
    var startPending: StartPending?
    /// A abertura pública de que saem os rótulos de INÍCIO da rodada 0 (§19.17.3), no formato do convite: em quem iniciou,
    /// enquanto o início está pendente; em quem recebeu, enquanto a recepção está na rodada 0 (é dela que a janela desliza).
    var startOpening: Data?
    var lastAccepted: UInt64
    /// O último instante em que EU enviei nesta sessão (§26.1) — o "último uso" da decisão é `max(lastAccepted, lastSent)`.
    /// A fundação por enviar (`commitStart`) grava o mesmo instante da `lastAccepted`; a fundação por receber
    /// (`commitFirstStart`) grava 0 (nada foi enviado ainda); todo `send` seguinte regrava com o `now` do envio.
    var lastSent: UInt64
    var skipped: [SkippedKey]

    init(contact: UUID, series: UInt32, mode: CryptoMode, initiatedByMe: Bool, sessionID: Data, root: SessionRoot,
         send: Send?, recv: Receive?, previousReceiveRound: UInt32?, dk: OpeningPrivateKey?, ekOwed: Data?,
         pending: Pending?, startPending: StartPending?, startOpening: Data?, lastAccepted: UInt64, lastSent: UInt64,
         skipped: [SkippedKey]) throws {
        self.contact = contact
        self.series = series
        self.mode = mode
        self.initiatedByMe = initiatedByMe
        self.sessionID = sessionID
        self.root = root
        self.send = send
        self.recv = recv
        self.previousReceiveRound = previousReceiveRound
        self.dk = dk
        self.ekOwed = ekOwed
        self.pending = pending
        self.startPending = startPending
        self.startOpening = startOpening
        self.lastAccepted = lastAccepted
        self.lastSent = lastSent
        self.skipped = skipped
        try validate()
    }

    /// As invariantes da §19.16.2 (recusas da §19.16.7) e a guarda dos instantes (§29), num lugar só: o `init` as confere, e o
    /// encode do SBXT de novo, antes de gravar (`SessionState.validate`) — os campos são `var`, e uma transição que quebre uma
    /// delas falha na porta da gravação, com o erro da regra, em vez de gravar o blob que o próximo carregamento recusaria inteiro.
    func validate() throws {
        guard sessionID.count == 16 else { throw SessionStateError.badIDLength }
        // §29 (b): os instantes cabem no `Date` sem perder bits, e o `registeredAt &+ skippedTTL` do `expire` não dá a volta
        let maxSeconds = SessionStateCodec.maxExactSeconds
        guard lastAccepted <= maxSeconds, lastSent <= maxSeconds, skipped.allSatisfy({ $0.registeredAt <= maxSeconds }) else {
            throw SessionStateError.timestampOutOfRange
        }
        if let previous = previousReceiveRound {
            guard let recv, recv.chain.round >= 2, previous == recv.chain.round - 2 else { throw SessionStateError.previousReceive }
        }
        // quem iniciou envia nas rodadas pares e recebe nas ímpares; o outro, ao contrário (§19.16.1)
        let mine: UInt32 = initiatedByMe ? 0 : 1
        if let send, send.chain.round % 2 != mine { throw SessionStateError.roundParity }
        if let recv, recv.chain.round % 2 == mine { throw SessionStateError.roundParity }
        guard send != nil || recv != nil,
              root.round == max(send?.chain.round ?? 0, recv?.chain.round ?? 0) else { throw SessionStateError.sessionRound }
        guard (dk == nil) != (ekOwed == nil) else { throw SessionStateError.dkXorEkOwed }
        let unacknowledged = send.map { !$0.acknowledged } ?? false
        guard (dk != nil) == unacknowledged else { throw SessionStateError.dkRule }
        guard (pending != nil) == (unacknowledged && (send?.chain.round ?? 0) >= 1) else { throw SessionStateError.pendingRule }
        let tag: UInt8 = switch mode {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
        if let dk, dk.modeTag != tag { throw SessionStateError.modeMismatch }
        let sizes = SessionEnvelopeCodec.sizes(mode: mode)
        if let ekOwed, ekOwed.count != sizes.ek { throw SessionStateError.badKeyLength }
        if let pending, pending.enc.count != sizes.enc || pending.ekNew.count != sizes.ek || pending.labelKey.count != 32 {
            throw SessionStateError.badKeyLength
        }
        if let recv, (recv.chain.round >= 1) != (recv.labelKey?.count == 32) { throw SessionStateError.badKeyLength }
        // §19.17.5: o início pendente existe se e só se fui eu que iniciei, o envio é da rodada 0 e não foi reconhecido
        let startIsPending = initiatedByMe && unacknowledged && send?.chain.round == 0
        guard (startPending != nil) == startIsPending else { throw SessionStateError.startPendingRule }
        if let startPending {
            guard startPending.enc.count == sizes.enc, startPending.ekInitial.count == sizes.ek,
                  startPending.signature.count == sizes.sig,
                  startPending.signedBodyHash.map({ $0.count == 32 }) ?? true else { throw SessionStateError.badKeyLength }
        }
        // §19.17.3: a abertura pública acompanha a rodada 0 viva — o meu início pendente, ou a minha recepção na rodada 0
        guard (startOpening != nil) == (startIsPending || (!initiatedByMe && recv?.chain.round == 0)) else {
            throw SessionStateError.startOpeningRule
        }
        if let startOpening, startOpening.count != Self.openingPublicSize(mode: mode) { throw SessionStateError.badKeyLength }
        guard skipped.count <= Self.maxSkipped else { throw SessionStateError.tooManySkipped }
        var perRound: [UInt32: Int] = [:]
        for (i, k) in skipped.enumerated() {
            if i > 0, !((skipped[i - 1].round, skipped[i - 1].counter) < (k.round, k.counter)) { throw SessionStateError.skippedOrder }
            guard k.round == recv?.chain.round || k.round == previousReceiveRound else { throw SessionStateError.skippedRound }
            let n = (perRound[k.round] ?? 0) + 1
            perRound[k.round] = n
            guard n <= Self.maxSkippedPerRound else { throw SessionStateError.tooManySkipped }
            if let recv, k.round == recv.chain.round, k.counter >= recv.chain.counter { throw SessionStateError.skippedAhead }
        }
    }

    /// O tamanho da abertura pública no formato do convite (§19.13): P-256 comprimida 33 B, X25519 32 B, X-Wing 1.216 B.
    static func openingPublicSize(mode: CryptoMode) -> Int {
        switch mode {
        case .classic: 33
        case .compact: 32
        case .quantum: 1216
        }
    }

    /// Zera in-place tudo o que é segredo em `Data` desta sessão (§19.14): a raiz, as cadeias, as `LK`, a assinatura do início
    /// pendente e as skipped keys; o `dk` é tipo do CryptoKit e aqui só é solto (a zeragem na liberação: `SessionState.scrub`).
    mutating func scrub() {
        root.scrub()
        send?.chain.scrub()
        recv?.chain.scrub()
        recv?.labelKey?.secureScrub()
        pending?.labelKey.secureScrub()
        startPending?.signature.secureScrub()
        dk = nil
        for i in skipped.indices { skipped[i].scrub() }
    }
}

/// O estado privado do regime de sessão (§19.14): grupos de aberturas emitidas, sessões vivas e a
/// tabela de busca. Vive num blob só; a fachada carrega, muta e grava (D2.3).
@_spi(SealboxInternal) public struct SessionState: Sendable, Equatable {
    static let skippedTTL: UInt64 = 24 * 3600

    var groups: [IssuedInviteGroup]
    var sessions: [StoredSession]
    var table: SessionLookupTable

    init(groups: [IssuedInviteGroup] = [], sessions: [StoredSession] = [], table: SessionLookupTable = SessionLookupTable()) {
        self.groups = groups
        self.sessions = sessions
        self.table = table
    }

    /// O estado vazio: nunca gravado (a fachada começa dele).
    @_spi(SealboxInternal) public init() {
        self.init(groups: [], sessions: [], table: SessionLookupTable())
    }

    /// A porta da gravação (§19.14): as regras de cada grupo e de cada sessão, as mesmas que o decode confere pelo `init` deles.
    /// Os campos são `var`; uma transição que quebre uma regra falha aqui, com o erro dela, e o blob que o próximo carregamento
    /// recusaria inteiro não chega ao disco. A tabela não entra: o armazenamento dela é privado, e só muda pelos métodos dela.
    func validate() throws {
        for g in groups { try g.validate() }
        for s in sessions { try s.validate() }
    }

    /// Ciclo (§19.14, §26.1): grupo vencido SEM parear some; skipped keys com mais de 24 h somem; com `sessionTTL` (a janela de
    /// retenção, §21.5 — `nil` = desligada, o perfil normal: nada abaixo roda), a sessão sem uso além do prazo sai do estado
    /// (o grampo do instante no futuro, quem encerra e o encerramento de cada uma, §26.1); a tabela expira as suas entradas
    /// (§19.16.6), sem tocar a janela à frente da recepção viva, a janela de RODADA do passo que espero, nem a posição cuja
    /// skipped key ainda vale — e recolhe `.closed` (§26.1) pela mesma regra das marcadas. Grupo pareado nunca vence aqui. Antes
    /// das comparações, sempre (os dois prazos valem em todos os perfis), o grampo da §29: o registro da chave pulada no futuro
    /// baixa para o agora, e o grupo não pareado nunca fica mais que a validade do convite à frente dele.
    @_spi(SealboxInternal) public mutating func expire(now: Date, sessionTTL: UInt64? = nil) {
        let nowS = UInt64(max(0, now.timeIntervalSince1970))
        // §29: o grampo do convite emitido com o relógio adiantado e o vencido que sai — a regra dos convites, que a parte também usa
        groups.expireInvites(now: nowS)
        for i in sessions.indices {
            // §29: o registro no futuro baixa para o agora antes do TTL (e a soma abaixo fica ≤ nowS + 24 h)
            for j in sessions[i].skipped.indices { sessions[i].skipped[j].clampRegistration(toNow: nowS) }
            for j in sessions[i].skipped.indices where sessions[i].skipped[j].registeredAt &+ Self.skippedTTL < nowS {
                sessions[i].skipped[j].scrub()
            }
            sessions[i].skipped.removeAll { $0.registeredAt &+ Self.skippedTTL < nowS }
        }
        // §26.1 — o prazo da sessão (a janela de retenção, §21.5). Três passos, nesta ordem, antes do mapa `live` abaixo:
        if let ttl = sessionTTL {
            // 1. o grampo: o instante gravado no futuro (o relógio recuou depois de gravá-lo) passa a nowS — vale o que
            // destrói antes; sem isto, um instante no futuro adiaria o encerramento pelo tamanho do recuo, sem limite.
            for i in sessions.indices {
                if sessions[i].lastAccepted > nowS { sessions[i].lastAccepted = nowS }
                if sessions[i].lastSent > nowS { sessions[i].lastSent = nowS }
            }
            // 2. quem encerra, decidido uma vez, antes de qualquer mudança — soma e comparação, nunca subtração (a forma do
            // skippedTTL acima): com o relógio para trás a condição é só falsa, nunca um `UInt64` negativo.
            let closing = Set(sessions.filter { max($0.lastAccepted, $0.lastSent) &+ ttl < nowS }.map(\.sessionID))
            // 3. o encerramento de cada uma, sem remover durante o laço (o molde do purge(contact:)): zera no laço por
            // índice, marca a tabela, e só depois `removeAll` — remover por índice dentro do laço pularia a seguinte.
            for i in sessions.indices where closing.contains(sessions[i].sessionID) {
                sessions[i].scrub()
                table.close(session: sessions[i].sessionID, now: now)
            }
            sessions.removeAll { closing.contains($0.sessionID) }
        }
        // F8 (§19.16.6): nada expira a partir da primeira posição não lida da recepção atual, nem na janela de RODADA do passo
        // que espero (há `dk`: o passo do outro será a rodada seguinte à minha); da recepção anterior só ficam as posições com
        // skipped key, que vivem com ela — as vencidas saíram no laço acima, e é por isso que `live` se monta depois dele.
        var live: [SessionLookupTable.SessionRound: SessionLookupTable.LiveReceive] = [:]
        for s in sessions {
            let skippedByRound = Dictionary(grouping: s.skipped, by: \.round).mapValues { Set($0.map(\.counter)) }
            if let r = s.recv {
                live[.init(session: s.sessionID, round: r.chain.round)] =
                    .init(counter: r.chain.counter, skipped: skippedByRound[r.chain.round] ?? [])
            }
            if let previous = s.previousReceiveRound {
                live[.init(session: s.sessionID, round: previous)] = .init(counter: .max, skipped: skippedByRound[previous] ?? [])
            }
            if s.dk != nil {
                live[.init(session: s.sessionID, round: s.root.round &+ 1)] = .init(counter: 0, skipped: [])
            }
        }
        table.expire(now: now, live: live)
    }

    /// Uso único (§19.2): devolve a privada de (convite, modo, série) e a REMOVE do grupo; `nil` se não há.
    mutating func consumeOpening(inviteID: Data, mode: UInt8, series: UInt32) -> OpeningPrivateKey? {
        guard let g = groups.firstIndex(where: { $0.id == inviteID }),
              let o = groups[g].openings.firstIndex(where: { $0.key.modeTag == mode && $0.series == series })
        else { return nil }
        return groups[g].openings.remove(at: o).key
    }

    /// Grava a sessão (§19.15): por (contato, modo) no máximo uma iniciada por cada lado. A anterior do mesmo
    /// lado, se houver, é zerada e sai; se era outra sessão, as entradas dela na tabela passam a responder
    /// `sessãoAnterior` até expirar. Gravar de novo a mesma sessão (atualização da cadeia) só a substitui.
    mutating func upsertSession(_ s: StoredSession, now: Date) {
        if let i = sessions.firstIndex(where: { $0.contact == s.contact && $0.mode == s.mode && $0.initiatedByMe == s.initiatedByMe }) {
            let old = sessions[i].sessionID
            sessions[i].scrub()
            sessions.remove(at: i)
            if old != s.sessionID { table.supersede(session: old, now: now) }
        }
        sessions.append(s)
    }

    /// Aposentadoria (§19.15): ao consumir um início de série `series`, as aberturas minhas daquele (contato,
    /// modo) de série menor morrem junto — saem do grupo pareado com o contato (as privadas são soltas; a zeragem na
    /// liberação: `SessionState.scrub`). A tabela marca os rótulos delas no `acceptStart`.
    mutating func retireOpenings(contact: UUID, mode: UInt8, below series: UInt32) {
        for g in groups.indices where groups[g].pairedContact == contact {
            groups[g].openings.removeAll { $0.key.modeTag == mode && $0.series < series }
        }
    }

    /// O resultado de parear um grupo meu com um contato (§19.13).
    @_spi(SealboxInternal) public enum PairOutcome: Sendable, Equatable {
        case paired
        case alreadyPaired(with: UUID)
        case notFound
    }

    /// O cruzamento (§19.15, §19.17.6): entre as sessões do (contato, modo) — no máximo uma iniciada por cada lado —, **primeiro as
    /// COMPROVADAS**, as que o outro demonstrou ter: a iniciada por ele, ou a minha em que já recebi passo dele (a recepção existe).
    /// Entre as que sobram, a de série maior; no empate, a iniciada pela raiz de menor `Encode(IK)`. Sem nenhuma comprovada, a mesma
    /// regra entre todas. `myRootPrecedes` diz se a minha raiz vem antes da do contato nessa ordem (quem a calcula é a fachada, que tem
    /// as duas). `nil` se não há sessão. Medido em 17/09: sem a preferência pela comprovada, com 10 mensagens não abertas e a resposta
    /// cruzada, o desempate mantinha quem enviou na própria sessão — que o outro não tinha — em metade dos pares, e ele não lia.
    @_spi(SealboxInternal) public func sendableSession(contact: UUID, mode: CryptoMode, myRootPrecedes: Bool) -> Data? {
        let candidates = sessions.filter { $0.contact == contact && $0.mode == mode }
        let proven = candidates.filter { !$0.initiatedByMe || $0.recv != nil }
        var best: (series: UInt32, id: Data)?
        for s in proven.isEmpty ? candidates : proven {
            if let b = best, s.series < b.series || (s.series == b.series && s.initiatedByMe != myRootPrecedes) { continue }
            best = (s.series, s.sessionID)
        }
        return best?.id
    }

    /// A abertura do contato a que o meu INÍCIO pendente da sessão `session` foi selada (a `startOpening`), ou `nil` se a sessão não é minha em INÍCIO pendente — a regra do §19.17.5, `startPending ⇔ minha ∧ não reconhecida ∧ rodada 0` — ou não existe. Só leitura:
    /// o `StoredSession` é interno ao núcleo, e quem decide se a abertura ainda serve (o envio, SPEC-172) só precisa dos bytes públicos.
    @_spi(SealboxInternal) public func pendingStartOpening(session: Data) -> Data? {
        guard let s = sessions.first(where: { $0.sessionID == session }), s.initiatedByMe, s.startPending != nil else { return nil }
        return s.startOpening
    }

    /// Há sessão com o contato, no modo, iniciada pelo lado pedido (§19.15: no máximo uma por lado). A fachada pergunta pelo lado do
    /// contato antes de abrir um INÍCIO dele: se havia, o INÍCIO a substitui — "sessão reiniciada" (§19.7; decisão §12.1 item 6).
    @_spi(SealboxInternal) public func hasSession(contact: UUID, mode: CryptoMode, initiatedByMe: Bool) -> Bool {
        sessions.contains { $0.contact == contact && $0.mode == mode && $0.initiatedByMe == initiatedByMe }
    }

    /// Os ids dos grupos meus pareados com o contato (§19.13): a fachada compara antes e depois de abrir um INÍCIO para saber se ele
    /// pareou um grupo agora (L-D23-1).
    @_spi(SealboxInternal) public func pairedGroupIDs(contact: UUID) -> Set<Data> {
        Set(groups.filter { $0.pairedContact == contact }.map(\.id))
    }

    /// A série da próxima reposição para o contato no modo (§19.2, §19.14, §19.15), ou `nil` se não repõe. Repõe enquanto a reserva do
    /// modo — as aberturas minhas ainda não usadas por ele, no grupo pareado — está abaixo de duas, e só depois de o contato ter recebido
    /// convite meu (`issuedHighWater >= 2`: a marca d'água do grafo chega a 2 no pareamento). A série cresce a partir da maior já emitida:
    /// a marca d'água ou a maior do grupo, a que for maior.
    @_spi(SealboxInternal) public func repositionSeries(contact: UUID, mode: CryptoMode, issuedHighWater: UInt32) -> UInt32? {
        guard issuedHighWater >= 2 else { return nil }
        let reserve = groups.filter { $0.pairedContact == contact }.flatMap(\.openings).filter { $0.key.publicKey.mode == mode }
        guard reserve.count < 2 else { return nil }
        let top = reserve.reduce(issuedHighWater) { max($0, $1.series) }
        return top < .max ? top + 1 : nil
    }

    /// Grava um convite emitido (§19.13, §19.14): o grupo com as aberturas, SEM posição na tabela — a busca de um INÍCIO a um grupo
    /// não pareado deriva os rótulos na hora (`lookup`, §62). Pareado já na emissão (o QR mútuo), vale o `pairGroup`. Estrutura
    /// inválida ⇒ o erro do grupo; rótulo que já existe na tabela ⇒ `labelCollision` (§19.5b-5); nos dois, nada muda. O grupo novo
    /// entra no fim: a ordem canônica dos `groups` tem os pareados primeiro e os não pareados depois (62.5).
    mutating func addInviteGroup(id: Data, notAfter: UInt64, usedInviteID: Data, openings: [PendingOpening], secret: PairingSecret? = nil,
                                 package: IssuedPackage? = nil, pairedWith contact: UUID?, peer: PairingBond? = nil,
                                 buffers: PlaintextReader.Buffers = PlaintextReader.heap, now: Date) throws {
        var group = try IssuedInviteGroup(unpairedID: id, notAfter: notAfter, usedInviteID: usedInviteID, openings: openings, package: package)
        guard !openings.contains(where: { table.collides(openingPublicKey: $0.publicKeyBytes, mode: $0.opening.key.publicKey.mode) }) else {
            throw SessionLookupTable.TableError.labelCollision
        }
        // TASK-76 (76.6.5, portador 1b): a cópia do segredo nasce DEPOIS do último `throw` (o `guard` acima) e logo antes do `append`, sem `throw` entre os dois: uma
        // cópia feita junto do grupo seria solta sem zerar na colisão de rótulo. O vínculo (`peer`) só entra se o convite responde a esse contato.
        if let secret {
            let bound = contact.flatMap { contact in peer.flatMap { $0.contact == contact ? $0 : nil } }
            group.pairing = PairingRecord(secret: secret.copied(from: buffers), bound: bound)
        }
        groups.append(group)
        // O único `throw` do `pairGroup` é a colisão, e não dispara aqui: o `guard` acima conferiu as MESMAS aberturas contra a MESMA
        // tabela, o `append` não toca a tabela, e o grupo acabou de nascer (nem `.notFound` nem `.alreadyPaired`). Por isso o
        // `pairGroup` roda sem cópia do estado: não há `throw` a desfazer.
        if let contact { _ = try pairGroup(inviteID: id, contact: contact, now: now) }
    }

    /// Grava um convite preparado fora do lock (§19.13, §19.14): o `addInviteGroup` com o id, a validade, o convite respondido, as
    /// aberturas do preparado, o pacote emitido (D1/D4) e o segredo do código curto, que o grupo recebe em CÓPIA (TASK-76). `peer` é o vínculo do respondedor (76.6.1), um valor sem segredo.
    @_spi(SealboxInternal) public mutating func addInvite(_ prepared: PreparedInvite, pairedWith contact: UUID?, peer: PairingBond? = nil,
                                                          now: Date) throws {
        try addInviteGroup(id: prepared.invite.id, notAfter: prepared.invite.notAfter, usedInviteID: prepared.invite.usedInviteID,
                           openings: prepared.openings, secret: prepared.pairingSecret, package: prepared.package,
                           pairedWith: contact, peer: peer, now: now)
    }

    /// O pacote da emissão (época e validade do certificado) de um convite ainda aberto (AT79-02, AT91-02; §6.1).
    /// Leitor único: devolve `nil` para grupo ausente, já pareado ou lido de formato legado (0x08 e anteriores).
    @_spi(SealboxInternal) public func issuedPackage(inviteID: Data) -> IssuedPackage? {
        groups.first(where: { $0.id == inviteID && $0.pairedContact == nil })?.package
    }

    /// O pacote da emissão de um convite ainda aberto (AT79-02, AT91-02; §6.1): a época e a validade do certificado
    /// do mesmo `KeyBundle` que foi no wire, guardadas só enquanto o grupo não está pareado.
    @_spi(SealboxInternal) public struct IssuedPackage: Sendable, Equatable {
        @_spi(SealboxInternal) public let certEpoch: UInt32
        @_spi(SealboxInternal) public let notAfter: UInt64

        @_spi(SealboxInternal) public init(certEpoch: UInt32, notAfter: UInt64) {
            self.certEpoch = certEpoch
            self.notAfter = notAfter
        }
    }

    /// Pareia um grupo meu com o contato (§19.13, §19.15), ATÔMICO: o único `throw` é o da colisão, antes de qualquer mutação, e o passo
    /// 3 não lança (`registerOpening`, `removeOpening`, `resetSeries` e `removeAll` não são `throws`) — lançou, o estado é o de antes.
    /// Em ordem: (1) grupo que não existe ⇒ `.notFound`, já pareado ⇒ `.alreadyPaired`, sem mudar nada; (2) rótulo de alguma janela
    /// das aberturas do grupo já ocupado na tabela ⇒ `labelCollision` (contra a tabela de ANTES, inclusive as posições dos outros
    /// grupos do contato que o passo 3 tiraria: mais conservador); (3) o contato entra no grupo; os outros grupos pareados com esse
    /// contato saem, com as privadas e as posições vivas (o convite novo substitui as aberturas); as aberturas do grupo entram na
    /// tabela COM o contato (a busca as derivava até aqui, 62.4); o grupo vai para a fronteira da ordem canônica (`insertPaired`);
    /// e a série consumida do contato zera, porque as minhas aberturas começam época nova.
    @_spi(SealboxInternal) public mutating func pairGroup(inviteID: Data, contact: UUID, now: Date) throws -> PairOutcome {
        guard let g = groups.firstIndex(where: { $0.id == inviteID }) else { return .notFound }
        if let other = groups[g].pairedContact { return .alreadyPaired(with: other) }
        guard !groups[g].openings.contains(where: { table.collides(openingPublicKey: $0.key.publicKey.rawRepresentation, mode: $0.key.publicKey.mode) }) else {
            throw SessionLookupTable.TableError.labelCollision
        }
        var paired = groups.remove(at: g)
        paired.pairedContact = contact
        paired.clearPackageOnPair()
        for old in groups where old.pairedContact == contact {
            for o in old.openings { table.removeOpening(publicKey: o.key.publicKey.rawRepresentation, mode: o.key.publicKey.mode) }
        }
        groups.dropGroups(where: { $0.pairedContact == contact })
        for o in paired.openings {
            table.registerOpening(contact: contact, mode: o.key.publicKey.mode, publicKey: o.key.publicKey.rawRepresentation,
                                  series: o.series, now: now)
        }
        insertPaired(paired)
        table.resetSeries(contact: contact)
        return .paired
    }

    /// A ordem canônica dos `groups` (62.5): os pareados primeiro, depois os não pareados, cada lado na ordem em que entrou. O grupo
    /// pareado entra na fronteira, logo depois do último pareado; tirar um grupo preserva a ordem.
    private mutating func insertPaired(_ group: IssuedInviteGroup) {
        let boundary = groups.lastIndex { $0.pairedContact != nil }.map { $0 + 1 } ?? 0
        groups.insert(group, at: boundary)
    }

    /// Busca o rótulo de um INÍCIO no estado (62.4): a tabela primeiro (`find`); no `.miss`, as aberturas dos grupos NÃO pareados, cujos
    /// rótulos não vivem na tabela (§62) e se derivam aqui — cada abertura, cada contador da janela `0…openingWindow − 1` e cada chave
    /// registrada do modo, a mesma derivação do `registerOpening` e do `startOpening`. Exatamente um acerto ⇒ `.unpairedOpening`, a resposta
    /// que a tabela dava a essa posição (viva, sem sessão, sem contato e sem anti-rollback); nenhum, ou mais de um (a colisão não escolhe
    /// um grupo), ⇒ `.miss`.
    func lookup(_ label: Data) -> SessionLookupTable.Lookup {
        let found = table.find(label)
        guard found == .miss else { return found }
        var match: SessionLookupTable.Lookup?
        for g in groups where g.pairedContact == nil {
            for o in g.openings {
                // a pública sai da privada a cada acesso: uma vez por abertura, fora dos laços do contador e da chave
                let publicKey = o.key.publicKey.rawRepresentation
                let mode = o.key.publicKey.mode
                for counter in 0..<SessionDerivation.openingWindow {
                    for keyID in table.keys(of: mode)
                    where SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: keyID) == label {
                        guard match == nil else { return .miss }
                        match = .unpairedOpening(mode: mode, series: o.series, counter: counter, keyID: keyID)
                    }
                }
            }
        }
        return match ?? .miss
    }

    /// Guarda uma reposição (§19.12, §19.14): a privada entra no grupo pareado com o contato, e o rótulo entra na tabela com o contato.
    /// Sem grupo pareado — o restore começa sem grupos (§19.7) —, cria um, pareado, com id aleatório e sem convite (`notAfter` 0: grupo
    /// pareado não vence). Série repetida no grupo, naquele modo ⇒ `duplicateOpening`; rótulo que já existe ⇒ `labelCollision`; sem
    /// entropia para o id ⇒ `SecureRandomError.entropyUnavailable` (`random` entra só para o teste desse caminho, G4 r23 KC1); em todos,
    /// nada muda.
    @_spi(SealboxInternal) public mutating func addReposition(_ p: PendingOpening, contact: UUID, now: Date,
                                                               random: SecureRandom = .system) throws {
        guard !table.collides(openingPublicKey: p.publicKeyBytes, mode: p.opening.key.publicKey.mode) else { throw SessionLookupTable.TableError.labelCollision }
        if let g = groups.firstIndex(where: { $0.pairedContact == contact }) {
            guard !groups[g].openings.contains(where: { $0.key.modeTag == p.opening.key.modeTag && $0.series == p.opening.series }) else {
                throw SessionStateError.duplicateOpening
            }
            groups[g].openings.append(p.opening)
        } else {
            let id = try random.bytes(16)
            insertPaired(try IssuedInviteGroup(id: id, notAfter: 0, usedInviteID: Invite.noUsedInviteID, pairedContact: contact,
                                               openings: [p.opening]))
        }
        table.registerOpening(contact: contact, mode: p.opening.key.publicKey.mode, publicKey: p.opening.key.publicKey.rawRepresentation,
                              series: p.opening.series, now: now)
    }

    /// Destrói o que é do contato (§19.7, destruição deliberada): as sessões dele, zeradas; os grupos pareados com ele, com as privadas;
    /// e as entradas da tabela com o contato, com a série consumida dele.
    @_spi(SealboxInternal) public mutating func purge(contact: UUID) {
        for i in sessions.indices where sessions[i].contact == contact { sessions[i].scrub() }
        sessions.removeAll { $0.contact == contact }
        groups.dropGroups(where: { $0.pairedContact == contact })
        table.removeEntries(contact: contact)
    }

    /// Zera in-place todo segredo em `Data` (raízes, cadeias, `LK`, skipped keys e o segredo do registro de pareamento de cada grupo, pelo `dropGroups`) e
    /// solta os grupos. As privadas (as das
    /// aberturas e o `dk`) são tipos do CryptoKit: aqui só se soltam. O `ZeroingAllocator` (28/09) zera todo bloco do `malloc` liberado; que estas privadas morem nesses blocos (e não em cópia de pilha
    /// ou cache interno do CryptoKit) NÃO foi medido (G4 r40, K-2; a medição de 27/09 não separava o CryptoKit do alocador). Zerá-las pelo
    /// `rawRepresentation` que aliasa a chave (a Curve25519, `Data+SecureScrub`) não serve: o estado carregado e o de trabalho
    /// dividem a mesma chave, e zerar a de um corromperia a do outro.
    @_spi(SealboxInternal) public mutating func scrub() {
        for i in sessions.indices { sessions[i].scrub() }
        groups.dropGroups(where: { _ in true })
    }

    /// O fecho do pareamento (TASK-76, 76.6.2 e 76.6.5, ponto 6 — `.match` depois do `markVerified`, e `.mismatch`): zera o segredo do registro do grupo e
    /// o solta, com o vínculo e o `peerR`; o grupo segue pareado ao contato. Idempotente, e grupo que não existe (venceu, saiu) não é erro: não há o que fechar.
    @_spi(SealboxInternal) public mutating func closePairing(groupID: Data) {
        guard let g = groups.firstIndex(where: { $0.id == groupID }), groups[g].pairing != nil else { return }
        groups[g].pairing?.secret.scrub()
        groups[g].pairing = nil
    }
}
