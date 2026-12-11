import Foundation

/// O remetente que a assinatura de dentro provou, com o anexo da mensagem (TASK-130, spec §7.1). Só o `OpenedEpochMessage.authenticate`
/// o cria (o `init` é `fileprivate`): a gravação do anexo de época só compila com o valor que ele devolveu.
@_spi(SealboxInternal) public struct ProvenEpochSender {
    /// DERIVADO da raiz fixada no `authenticate`, nunca o que o chamador disse.
    @_spi(SealboxInternal) public let contactID: UUID
    /// O anexo (cert-object) que veio dentro do cifrado; nunca sai do módulo SealboxCrypto.
    let attached: Data?

    fileprivate init(contactID: UUID, attached: Data?) {
        self.contactID = contactID
        self.attached = attached
    }
}

/// A mensagem de época aberta com a MINHA chave e ainda SEM remetente provado (TASK-130, spec §6): o `MessageCipher.open` a cria depois
/// de uma leitura da KEM privada, do AEAD e do decode estrito do interno, sem decodificar o corpo. Nada do interno sai daqui em `public`:
/// as saídas são o `authenticate` (que confere quem assinou, sem chave privada nenhuma) e a avaliação do anexo (que lê o `inner`
/// `internal`). O corpo é segredo: quem a tem a zera (`scrub`).
@_spi(SealboxInternal) public struct OpenedEpochMessage {
    let version: UInt8
    let mode: CryptoMode
    /// O cabeçalho de 10 B (`SBX1Codec.aad`), o `enc` e o `enc_sep` (0x04) como vieram no fio: o que o conteúdo assinado amarra.
    let aad: Data
    let encapsulated: Data
    let hardwareEnvelope: Data?
    let recipientEpoch: UInt32
    /// `Encode(IK)` da MINHA raiz (o `IK_recipient` do conteúdo assinado).
    let recipientIdentity: Data
    /// A assinatura, a época do remetente, o anexo e o corpo (sem o preenchimento).
    private(set) var inner: EpochInner
    private let clock: @Sendable () -> Date

    init(version: UInt8, mode: CryptoMode, aad: Data, encapsulated: Data, hardwareEnvelope: Data?, recipientEpoch: UInt32,
         recipientIdentity: Data, inner: EpochInner, clock: @escaping @Sendable () -> Date) {
        self.version = version
        self.mode = mode
        self.aad = aad
        self.encapsulated = encapsulated
        self.hardwareEnvelope = hardwareEnvelope
        self.recipientEpoch = recipientEpoch
        self.recipientIdentity = recipientIdentity
        self.inner = inner
        self.clock = clock
    }

    /// A época do remetente que veio no interno, ANTES de qualquer remetente provado: ninguém a conferiu. Só a heurística da fachada
    /// (`possiblyFromEarlierEpoch`, spec §6 passo 4) a lê, e nenhuma decisão de cripto ou de estado se toma com ela.
    @_spi(SealboxInternal) public var senderEpoch: UInt32 { inner.senderEpoch }

    /// Zera o corpo no buffer em que ele mora (§8.1).
    @_spi(SealboxInternal) public mutating func scrub() { inner.scrub() }

    /// Confere se `bundle`, com a raiz `fixedRoot` (a do TOFU), assinou esta mensagem; nenhuma chave privada. A ordem (spec §7.1):
    /// (1) `Encode(bundle.identityRoot) == Encode(fixedRoot)` e (2) `Contact.deterministicID(Encode(fixedRoot)) == expected` — senão
    /// `senderBundleMismatch`, antes de qualquer conta (erro do chamador, nunca do fio); (3) a cadeia contra `fixedRoot`; (4) a assinatura
    /// de dentro sobre o conteúdo assinado (§3.4), com o `IK_sender` da raiz fixada. O vencido sobe depois da assinatura (só ela diz que
    /// a mensagem é DESTE contato); o `kind` do corpo só se decodifica aqui, depois de provado o remetente (§5.5). O ID devolvido, no
    /// `ProvenEpochSender` e no `DecryptedMessage.sender`, é o da raiz fixada; o `DecryptedMessage.certObject` é sempre `nil` (o anexo
    /// só existe no `ProvenEpochSender`).
    @_spi(SealboxInternal) public func authenticate(expecting expected: UUID, bundle: KeyBundle,
                                                    fixedRoot: IdentityRootPublicKey) throws -> (ProvenEpochSender, DecryptedMessage) {
        let serializer = CanonicalBundleSerializer()
        let root = serializer.encodeIdentity(fixedRoot)   // calculada UMA vez: a regra (2), o `IK_sender` do TBS e o `sender.id`
        guard serializer.encodeIdentity(bundle.identityRoot) == root else { throw MessageCipherError.senderBundleMismatch }
        let id = Contact.deterministicID(forEncodedRoot: root)
        guard id == expected else { throw MessageCipherError.senderBundleMismatch }

        // (3) CADEIA: a op key do remetente certificada pela raiz FIXADA.
        let expired: Bool
        switch CertificateChain().validate(bundle, fixedRoot: fixedRoot, now: clock()) {
        case .valid, .expiringSoon:
            expired = false
        case .expired:
            // O caso VIVO (§11): o cert venceu DEPOIS de armazenado — "peça atualização ao contato". O veredito espera a assinatura
            // (G4 r23, I2): a de outro, conferida contra este, é `invalidSignature`, e o laço da fachada segue para o próximo.
            expired = true
        case .uncertified, .validityTooLong:
            // validityTooLong pode ocorrer se a cópia armazenada veio de relógio adiantado > 7 d e o relógio voltou ao normal (AT114-01);
            // cai em `uncertifiedKey` para não entregar nada antes da correção por anexo/reemissão.
            throw MessageCipherError.uncertifiedKey
        }

        // (4) A ASSINATURA de dentro. O conteúdo assinado carrega o corpo (segredo): zerado na saída, como o TBS que o contém.
        let tbs = TBSBuilder()
        var content = tbs.enclosedContent(aad: aad, senderIdentity: root, recipientIdentity: recipientIdentity, enc: encapsulated,
                                          encSEP: hardwareEnvelope, senderEpoch: inner.senderEpoch,
                                          certObject: inner.certObject ?? Data(), body: inner.body)
        defer { content.secureScrub() }
        var tbsData = tbs.constructTBS(algorithm: OperationSignature.algorithm(for: mode), content: content)
        defer { tbsData.secureScrub() }
        guard OperationSignature.verifier(for: bundle, mode: mode).isValidSignature(inner.signature, for: tbsData) else {
            throw MessageCipherError.invalidSignature
        }
        if expired { throw MessageCipherError.expiredSenderCertificate }   // o remetente provado, com o cert vencido

        // §7 kind (10/07): o tipo do corpo é ESTRUTURAL — decode estrito; desconhecido = fail-closed. Só do remetente provado.
        var decoded: MessageBody
        do { decoded = try MessageBodyCodec.decode(inner.body) }
        catch MessageBodyError.unknownKind(let k) { throw MessageCipherError.unsupportedPayloadKind(k) }
        catch { throw MessageCipherError.malformedPayload }
        defer { decoded.scrub() }           // §8.1: o dono zera o buffer em que o corpo mora; o SecureText já copiou
        // Contato mínimo: o ID da raiz fixada; do bundle, só os campos de exibição (`.unverified`; a fachada resolve o guardado).
        let sender = Contact(id: id, name: bundle.name, verificationState: .unverified, hardwareMode: bundle.hardwareMode,
                             theirCertEpoch: bundle.certEpoch, myEpochKnownToThem: 0, isStaleOnMyKeys: false)
        let message = DecryptedMessage(text: SecureText(decoded.body), audio: try MessageAudio(opening: decoded.audio, discarded: decoded.audioDiscarded != nil), kind: decoded.kind,
                                       sender: sender, modeUsed: mode,
                                       regime: .durable, copy: decoded.copy,
                                       senderEpoch: inner.senderEpoch, recipientEpoch: recipientEpoch, certObject: nil)
        return (ProvenEpochSender(contactID: id, attached: inner.certObject), message)
    }
}
