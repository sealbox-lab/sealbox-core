import CryptoKit
import Foundation
import LocalAuthentication
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Um INÍCIO montado à mão (criptografia.md §19.17.1, §19.17.2), pelas referências — o KEM, a derivação, o TBS, o plaintext do início
/// e o codec —, nunca pelo `SessionCipher`: quem assina, contra qual abertura, em que contador, com que corpo e com que
/// `h_corpo_assinado` é o teste que escolhe. Serve para o que o cifrador nunca emitiria.
enum StartForge {
    /// O `h_corpo_assinado` do início montado: o que a spec manda (SHA3-256 do corpo se for `SBXS`, ausente nos demais), ausente à
    /// força, ou um valor escolhido.
    enum Hash {
        case bySpec
        case absent
        case value(Data)

        func resolve(kind: SessionBodyKind, encodedBody: Data) -> Data? {
            switch self {
            case .bySpec: kind == .keyShare ? Data(SHA3_256.hash(data: encodedBody)) : nil
            case .absent: nil
            case .value(let h): h
            }
        }
    }

    private static func modeTag(_ mode: CryptoMode) -> UInt8 {
        switch mode {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
    }

    /// A assinatura do início (§19.17.2) por `store`, em nome de `claimed`, para `recipient`.
    static func signature(from claimed: KeyBundle, store: InMemoryKeyStore, to recipient: KeyBundle, mode: CryptoMode, openingPublic: Data,
                          enc: Data, ekInitial: Data, signedBodyHash: Data?) throws -> Data {
        let tbs = TBSBuilder(), serializer = CanonicalBundleSerializer()
        let content = tbs.sessionStartContent(initiatorIdentity: serializer.encodeIdentity(claimed.identityRoot),
                                              responderIdentity: serializer.encodeIdentity(recipient.identityRoot),
                                              mode: modeTag(mode), openingPublic: openingPublic, enc: enc, ekInitial: ekInitial,
                                              signedBodyHash: signedBodyHash)
        let signOps = try store.messageSigningOperations(forMode: mode)
        return try signOps.sign(tbs.constructTBS(algorithm: signOps.algorithm, content: content))
    }

    /// O wire de um INÍCIO: rótulo de início do contador, `enc` e `ek_inicial` no fio e na AAD, e o plaintext do início cifrado com a `MK`.
    static func wire(mode: CryptoMode, openingPublic: Data, counter: UInt32, enc: Data, ekInitial: Data, signature: Data,
                     signedBodyHash: Data?, encodedBody: Data, mk: Data, recipient: KeyBundle) throws -> EncryptedPayload {
        let label = SessionDerivation.openingLabel(publicKey: openingPublic, counter: counter,
                                                   keyID: SessionCipher.keyID(of: recipient, mode: mode))
        let filler = Data([0x00, 0x00])
        let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: enc,
                                                           ekInitial: ekInitial, ciphertext: Data()))
        var plaintext = SessionStartPlaintext.encode(signature: signature, signedBodyHash: signedBodyHash, body: encodedBody)
        if mode == .quantum { LengthPadding.pad(&plaintext) }
        let ct = try #require(try AES.GCM.seal(plaintext, using: SymmetricKey(data: mk), authenticating: aad).combined)
        let wire = try sealed(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: enc,
                                              ekInitial: ekInitial, ciphertext: ct), mode: mode, recipient: recipient)
        return EncryptedPayload(text: wire.base64URLEncodedString())
    }

    /// Um começo novo no contador pedido: encapsula contra a abertura, deriva a cadeia A→B até o contador e assina o material do início.
    static func start(from claimed: KeyBundle, store: InMemoryKeyStore, to recipient: KeyBundle, opening: InviteOpening, ekInitial: Data,
                      body: SessionBody, counter: UInt32 = 0, hash: Hash = .bySpec) throws -> EncryptedPayload {
        let mode = opening.key.mode
        let kem = try SessionKEM.encapsulate(to: opening.key)
        var begun = SessionRoot.begin(sharedSecret: kem.ss)
        let sessionID = begun.root.sessionID
        while begun.aToB.counter < counter { _ = begun.aToB.advance(sessionID: sessionID) }
        let mk = begun.aToB.advance(sessionID: sessionID)
        let encoded = SessionBodyCodec.encode(body)
        let signedBodyHash = hash.resolve(kind: body.kind, encodedBody: encoded)
        let openingPublic = opening.key.rawRepresentation
        let signature = try signature(from: claimed, store: store, to: recipient, mode: mode, openingPublic: openingPublic, enc: kem.enc,
                                      ekInitial: ekInitial, signedBodyHash: signedBodyHash)
        return try wire(mode: mode, openingPublic: openingPublic, counter: counter, enc: kem.enc, ekInitial: ekInitial,
                        signature: signature, signedBodyHash: signedBodyHash, encodedBody: encoded, mk: mk, recipient: recipient)
    }

    /// Um INÍCIO repetido na posição seguinte do envio de uma sessão de quem iniciou, montado do ESTADO dela — quem tem a `MK` é um
    /// dos dois da sessão. O corpo, o hash e o `enc` do fio são do teste. Não avança o estado de ninguém.
    static func repeated(of session: StoredSession, body: SessionBody, recipient: KeyBundle, hash: Hash = .bySpec,
                         encOnWire: Data? = nil) throws -> EncryptedPayload {
        let start = try #require(session.startPending), openingPublic = try #require(session.startOpening)
        var chain = try #require(session.send).chain
        let counter = chain.counter
        let mk = chain.advance(sessionID: session.sessionID)
        let encoded = SessionBodyCodec.encode(body)
        return try wire(mode: session.mode, openingPublic: openingPublic, counter: counter, enc: encOnWire ?? start.enc,
                        ekInitial: start.ekInitial, signature: start.signature,
                        signedBodyHash: hash.resolve(kind: body.kind, encodedBody: encoded), encodedBody: encoded, mk: mk,
                        recipient: recipient)
    }

    /// A posição `c ≥ openingWindow` do domínio de início como o cifrador a emite desde 18/09 (§19.17.1): só o cifrado, a forma CADEIA com o
    /// rótulo de início do contador da cadeia — sem `enc`, sem `ek_inicial` e sem os dois `LP` da frente. Serve para o corpo que o
    /// cifrador nunca emitiria aí (o `SBXS`) e para provar que é essa a forma que o receptor aceita.
    static func bare(of session: StoredSession, body: SessionBody, recipient: KeyBundle) throws -> EncryptedPayload {
        let openingPublic = try #require(session.startOpening)
        var chain = try #require(session.send).chain
        let label = SessionDerivation.openingLabel(publicKey: openingPublic, counter: chain.counter,
                                                   keyID: SessionCipher.keyID(of: recipient, mode: session.mode))
        let mk = chain.advance(sessionID: session.sessionID)
        let filler = Data([0x00, 0x00])
        let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                                           ekInitial: nil, ciphertext: Data()))
        var plaintext = SessionBodyCodec.encode(body)
        if session.mode == .quantum { LengthPadding.pad(&plaintext) }
        let ct = try #require(try AES.GCM.seal(plaintext, using: SymmetricKey(data: mk), authenticating: aad).combined)
        let wire = try sealed(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                              ekInitial: nil, ciphertext: ct), mode: session.mode, recipient: recipient)
        return EncryptedPayload(text: wire.base64URLEncodedString())
    }

    /// A camada de fora como o cifrador a põe (§19.18.1): o corpo interno selado para a KEM estática do destinatário.
    static func sealed(_ e: SessionEnvelope, mode: CryptoMode, recipient: KeyBundle) throws -> Data {
        let body = try SessionEnvelopeCodec().encodeBody(e, mode: mode)
        let s = try SessionOuterLayer.seal(body: body, header: SessionOuterLayer.header(label: e.label, filler: e.filler),
                                           recipient: recipient, mode: mode)
        return try SessionOuterCodec().encode(SessionOuterWire(label: e.label, filler: e.filler, encE: s.encE, ctE: s.ctE), mode: mode)
    }
}

/// Um `KeyStore` que conta os pedidos da assinatura de mensagem e as assinaturas feitas: o começo de sessão assina UMA vez, e as
/// mensagens seguintes nenhuma (§19.17.2).
final class SigningCounterKeyStore: KeyStore {
    private final class CountingSigner: Signing {
        let inner: Signing
        let onSign: () -> Void
        init(_ inner: Signing, onSign: @escaping () -> Void) { self.inner = inner; self.onSign = onSign }
        var algorithm: SignatureAlgorithm { inner.algorithm }
        func sign(_ tbs: Data) throws -> Data {
            onSign()
            return try inner.sign(tbs)
        }
    }

    let inner: InMemoryKeyStore
    private(set) var requests = 0
    private(set) var signatures = 0

    init(_ inner: InMemoryKeyStore) { self.inner = inner }

    func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
        try inner.generateIdentity(name: name, hardwareMode: hardwareMode)
    }
    func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        try inner.hpkeOpen(forMode: mode, request, context: context)
    }
    func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing {
        requests += 1
        return CountingSigner(try inner.messageSigningOperations(forMode: mode)) { [unowned self] in signatures += 1 }
    }
    func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning { try inner.identityCertifier(context: context) }
    func operationCertificate() throws -> Data { try inner.operationCertificate() }
    func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial { try inner.exportableForBackup(context: context) }
}
