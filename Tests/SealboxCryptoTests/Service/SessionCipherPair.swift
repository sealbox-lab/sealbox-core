import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A Ana e a Bia pareadas, para os testes do cifrador de sessão (C7c e C7d): identidades do `InMemoryKeyStore` e um grupo da Bia
/// pareado com a Ana — seis aberturas, séries 1 e 2 por modo —, registrado na tabela. O relógio é fixo; quem precisa de outro
/// instante monta o seu `SessionCipher`.
struct SessionPair {
    static let clock: @Sendable () -> Date = { Date(timeIntervalSince1970: 1_800_000_000) }
    static let now = Date(timeIntervalSince1970: 1_800_000_000)

    struct Party {
        let store: InMemoryKeyStore
        let bundle: KeyBundle
        let cipher: SessionCipher
        var state: SessionState
        /// O bundle da outra ponta: o destinatário do envio (§19.18.7).
        var peer: KeyBundle? = nil
    }

    var ana: Party
    var bia: Party
    let anaOnBia: UUID
    let biaOnAna: UUID
    let openings: [IssuedOpening]

    /// A abertura pública da Bia que a Ana conhece.
    func opening(_ mode: CryptoMode, series: UInt32) -> InviteOpening {
        let o = openings.first { $0.key.publicKey.mode == mode && $0.series == series }!
        return InviteOpening(key: o.key.publicKey, series: o.series)
    }

    /// O resolvedor da fachada, no lado da Bia: o contato da Ana dá o bundle e a raiz fixada dela.
    func resolver() -> (UUID) -> SessionSender? {
        let bundle = ana.bundle, contact = anaOnBia
        return { $0 == contact ? SessionSender(bundle: bundle, fixedRoot: bundle.identityRoot) : nil }
    }

    static func make() throws -> SessionPair {
        let anaStore = InMemoryKeyStore(), biaStore = InMemoryKeyStore()
        let anaBundle = try anaStore.generateIdentity(name: "Ana", hardwareMode: .software)
        let biaBundle = try biaStore.generateIdentity(name: "Bia", hardwareMode: .software)
        let anaOnBia = UUID(), biaOnAna = UUID()
        let openings = [
            IssuedOpening(series: 1, key: .classic(P256.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 2, key: .classic(P256.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 1, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 2, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 1, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
            IssuedOpening(series: 2, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
        ]
        let group = try IssuedInviteGroup(id: Data(repeating: 0x1A, count: 16), notAfter: 1_800_000_000 + 30 * 86_400,
                                          usedInviteID: Data(count: 16), pairedContact: anaOnBia, openings: openings)
        // §19.18.5: cada ponta registra as chaves estáticas do próprio bundle — as janelas das aberturas da Bia nascem daqui
        var anaState = SessionState(), biaState = SessionState(groups: [group])   // TASK-119: o `sessions` e o `table` omitidos valem o padrão de produção
        try anaState.reconcileKeys(vivas: vivas(of: anaBundle), now: now)
        try biaState.reconcileKeys(vivas: vivas(of: biaBundle), now: now)
        let ana = Party(store: anaStore, bundle: anaBundle,
                        cipher: SessionCipher(keyStore: anaStore, myBundle: anaBundle, clock: clock), state: anaState, peer: biaBundle)
        let bia = Party(store: biaStore, bundle: biaBundle,
                        cipher: SessionCipher(keyStore: biaStore, myBundle: biaBundle, clock: clock), state: biaState,
                        peer: anaBundle)
        return SessionPair(ana: ana, bia: bia, anaOnBia: anaOnBia, biaOnAna: biaOnAna, openings: openings)
    }

    /// As chaves estáticas vivas de um bundle dos dublês (uma por modo, a corrente, desde a época 1).
    static func vivas(of bundle: KeyBundle) -> [ChaveViva] {
        [CryptoMode.classic, .compact, .quantum].map { mode in
            let pub = bundle.kemPublicKey(mode: mode).rawRepresentation
            return ChaveViva(modo: mode, publica: pub, idChave: SessionDerivation.keyID(mode: mode, publicKey: pub), introduzidaEm: 1)
        }
    }

    /// Uma tabela vazia com as chaves estáticas da ponta já registradas (§19.18.4): sem elas, registrar abertura não cria posição.
    static func keyedTable(_ party: Party) -> SessionLookupTable {
        var table = SessionLookupTable()
        for v in vivas(of: party.bundle) { table.addKey(v.idChave, mode: v.modo) }
        return table
    }

    /// O `idChave` da chave estática de uma ponta no modo (§19.18.2): o que o rótulo leva.
    static func keyID(_ party: Party, _ mode: CryptoMode) -> Data {
        SessionDerivation.keyID(mode: mode, publicKey: party.bundle.kemPublicKey(mode: mode).rawRepresentation)
    }
}

/// Os passos dos testes de CADEIA e RODADA (C7d, C7e): o corpo de anexo e o início das duas.
extension SessionPair {
    struct NotOpened: Error {}

    static func body(_ text: String, kind: SessionBodyKind = .attachment) -> SessionBody {
        SessionBody(kind: kind, copy: .blocked, text: Data(text.utf8), repostedOpening: nil, certObject: nil)
    }

    /// A Ana inicia no modo, contra a abertura de série 1 da Bia, e a Bia abre: o id da sessão das duas.
    mutating func start(_ mode: CryptoMode) throws -> Data {
        let payload = try ana.cipher.start(Self.body("início"), to: bia.bundle, contact: biaOnAna, opening: opening(mode, series: 1),
                                           state: &ana.state)
        let resolve = resolver()
        return try bia.open(payload, sender: resolve).sessionID
    }
}

/// O envio, a abertura e a busca de uma ponta.
extension SessionPair.Party {
    mutating func send(_ text: String, _ sid: Data) throws -> EncryptedPayload {
        try cipher.send(SessionPair.body(text), session: sid, recipient: peer!, state: &state)
    }

    /// Abre como sessão e devolve a mensagem; `.notSession` é falha do teste.
    mutating func open(_ payload: EncryptedPayload, sender: (UUID) -> SessionSender? = { _ in nil }) throws -> SessionMessage {
        guard case .message(let m) = try cipher.open(payload, state: &state, sender: sender) else { throw SessionPair.NotOpened() }
        return m
    }

    mutating func text(_ payload: EncryptedPayload) throws -> String {
        try open(payload).text.withText { $0 }
    }

    /// O acerto do rótulo do wire no estado desta ponta (a tabela e a busca derivada dos convites não pareados, §62).
    func lookup(_ payload: EncryptedPayload) throws -> SessionLookupTable.Lookup {
        let wire = try #require(Data(base64URLEncoded: payload.text))
        return state.lookup(Data(wire.dropFirst(4).prefix(8)))
    }
}

/// Posições plantadas pelos testes (§19.18.4).
extension SessionLookupTable {
    /// A tabela com a posição acrescentada; uma posição que já tinha algum dos rótulos dela sai antes (o teste REPÕE a posição
    /// daquele rótulo, sem mexer no fio — mexer no rótulo do fio quebraria a AAD da camada de fora, §19.18.1).
    func planting(_ p: Position) -> SessionLookupTable {
        let taken = Set(p.labels.map(\.label))
        let kept = allPositions.filter { !$0.labels.contains { taken.contains($0.label) } }
        return SessionLookupTable(positions: kept + [p], registeredKeys: registeredKeys, lastConsumedSeries: consumedSeries)
    }

    /// Uma posição viva com um rótulo só, da chave dada.
    static func plantedPosition(label: Data, keyID: Data, session: Data, contact: UUID, form: SessionForm, mode: CryptoMode,
                                state: EntryState = .live, round: UInt32, counter: UInt32, series: UInt32) -> Position {
        Position(session: session, contact: contact, form: form, mode: mode, state: state, round: round, counter: counter,
                 series: series, registeredAt: SessionPair.now, labels: [KeyedLabel(label: label, keyID: keyID)])
    }
}

/// TASK-134: a forma dos testes de abrir a camada de fora com um decifrador pronto. A produção não recebe mais decifrador (quem lê a
/// chave abre com ela); o pedido é o de produção (`openRequest`).
extension SessionOuterLayer {
    static func open(encE: Data, ctE: Data, header: Data, mode: CryptoMode, with decryptor: HPKEDecrypting) throws -> Data {
        try decryptor.open(openRequest(encE: encE, ctE: ctE, header: header, mode: mode))
    }
}

extension SessionPair.Party {
    /// O corpo interno de uma mensagem para esta ponta, decodificado pela forma — a camada de fora aberta com a chave estática
    /// dela (§19.18.1): o que os testes que recalculam rótulos a partir do `enc` precisam ler.
    func innerEnvelope(_ payload: EncryptedPayload, as form: SessionForm, mode: CryptoMode) throws -> SessionEnvelope {
        let wire = try #require(Data(base64URLEncoded: payload.text))
        let outer = try SessionOuterCodec().decode(wire, mode: mode)
        let body = try SessionOuterLayer.open(encE: outer.encE, ctE: outer.ctE,
                                              header: SessionOuterLayer.header(label: outer.label, filler: outer.filler),
                                              mode: mode, with: try store.hpkeOperations(forMode: mode))
        return try SessionEnvelopeCodec().decodeBody(body, label: outer.label, filler: outer.filler, as: form, mode: mode)
    }

    /// A mesma mensagem com o CORPO INTERNO editado e a camada de fora selada de novo para esta ponta (§19.18.1): a adulteração
    /// que atravessa a camada de fora e chega à de dentro. Adulterar o wire direto derruba a camada de fora, e isso é o regime de época.
    func resealed(_ payload: EncryptedPayload, mode: CryptoMode, _ edit: (inout Data) -> Void) throws -> EncryptedPayload {
        let wire = try #require(Data(base64URLEncoded: payload.text))
        let outer = try SessionOuterCodec().decode(wire, mode: mode)
        let header = SessionOuterLayer.header(label: outer.label, filler: outer.filler)
        var body = try SessionOuterLayer.open(encE: outer.encE, ctE: outer.ctE, header: header, mode: mode,
                                              with: try store.hpkeOperations(forMode: mode))
        edit(&body)
        let sealed = try SessionOuterLayer.seal(body: body, header: header, recipient: bundle, mode: mode)
        let out = try SessionOuterCodec().encode(SessionOuterWire(label: outer.label, filler: outer.filler, encE: sealed.encE,
                                                                  ctE: sealed.ctE), mode: mode)
        return EncryptedPayload(text: out.base64URLEncodedString())
    }

    /// O rótulo (os 8 B do cabeçalho) de uma mensagem.
    func label(of payload: EncryptedPayload) throws -> Data {
        Data(try #require(Data(base64URLEncoded: payload.text)).dropFirst(4).prefix(8))
    }
}
