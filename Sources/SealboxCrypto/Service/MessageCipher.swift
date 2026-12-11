import CryptoKit
import Foundation

@_spi(SealboxInternal) public enum MessageCipherError: Error, Equatable {
    case unsupportedVersion(UInt8)     // fora de 0x01–0x04 (defesa em profundidade; o codec barra antes)
    case uncertifiedKey                // op key do remetente não certificada pela raiz FIXADA (§5.7-3)
    case expiredSenderCertificate      // a assinatura provou o remetente e o cert dele VENCEU (§11, §5.7 passo 3): a UI pede atualização ao contato — distinto de "não confiável" (Ajuste 2, conferência F4.4)
    case recipientEpochAhead           // §63 T2: a `recipientEpoch` do CABEÇALHO (não autenticado: ninguém o confere) é maior que a do meu bundle — o open falharia de qualquer jeito (`kemAccount` recusa `atEpoch` > bundleEpoch); aqui ganha nome, no `open`, ANTES de qualquer chave (TASK-130, D4: qualquer um o dispara; não nomeia contato nenhum)
    case invalidSignature              // a assinatura de dentro não confere com o bundle e a raiz pedidos (`authenticate`, depois de abrir: TASK-130)
    case malformedPayload              // base64url ou wire SBX1 inválido; ou, no `authenticate`, o corpo do remetente provado sem decode
    case plaintextTooLarge             // E4 simétrico: acima do teto o decode de lá recusaria (revisão 04/07)
    case downgradeRejected             // identidade .hardware recebeu 0x03 — strip da camada SEP rejeitado (§7, F3.4)
    case hardwareUnavailable           // payload 0x04 mas o KeyStore não conforma QuantumHardwareKeyStore (api-superficie)
    case decryptionFailed              // open falhou (HPKE/envelope/store; ex.: bundle stale), ou o interno aberto não decodifica — tipado, sem vazar erro cru
    case unsupportedPayloadKind(UInt8) // kind do corpo (§7) desconhecido — futuro/forjado; fail-closed (padrão unsupportedVersion)
    case senderBundleMismatch          // `authenticate`: o bundle não é o da raiz fixada, ou o ID que a raiz deriva não é o pedido — erro do chamador, nunca do fio (TASK-130, spec §7.1)
}

/// Orquestra a mensagem: sign-then-encrypt amarrado ao destinatário e ao `enc` (TASK-130, spec §3.4: a assinatura vai DENTRO do
/// cifrado). **Fiação** — costura o HPKE (`HPKEEncrypting`/`HPKEDecrypting`, 8b), o TBS (`TBSBuilder`, 5), o interno
/// (`EpochInnerCodec`), a `CertificateChain` (6b, no `OpenedEpochMessage.authenticate`) e os signings (6); NÃO tem cripto própria (as
/// 2 nossas — Argon2id e composite — ficam fora daqui).
@_spi(SealboxInternal) public struct MessageCipher: MessageCiphering {
    @_spi(SealboxInternal) public let keyStore: KeyStore
    /// A minha identidade pública (`Encode(IK)` + epochs). **Congela no init**: quem usa o cifrador o monta a cada
    /// operação com o bundle vigente, e é assim que a rotação não o deixa velho.
    @_spi(SealboxInternal) public let myBundle: KeyBundle
    /// Relógio injetável (a dívida do F3.4 L87, paga no F4.4c): a LÓGICA usa `clock()`; o `Date()`
    /// real fica na BORDA (default de produção). Testes de expiração/N23 injetam tempo fixo.
    private let clock: @Sendable () -> Date

    @_spi(SealboxInternal) public init(keyStore: KeyStore, myBundle: KeyBundle, clock: @escaping @Sendable () -> Date = { Date() }) {
        self.keyStore = keyStore
        self.myBundle = myBundle
        self.clock = clock
    }

    private let codec = SBX1Codec()
    private let tbs = TBSBuilder()
    private let serializer = CanonicalBundleSerializer()
    private let envelope = QuantumHardwareEnvelope()   // a camada externa do 0x04 (lado sender; F3.4)
    private static let info = HPKEParameters.info   // dono único (N3 falha se diferir; 2º consumidor = KeyStore 0x04)

    /// `attaching` = cert-object (kind 0x02) p/ a sinc IMPLÍCITA (§11, F4.4d): a FACADE decide
    /// quando (contato atrás das MINHAS chaves); aqui só o transporte — vai DENTRO do cifrado, no interno, e a assinatura o cobre
    /// (TASK-130, spec §3.3/§3.4); o anexo em si é um cert, auto-autenticado pela raiz na ADOÇÃO.
    /// `body` = os bytes UTF-8 do texto (ou do key-share), num buffer de quem chama, que o zera: o texto nunca passa por `String`
    /// aqui dentro (§8.1; a `String` não se zera, G4 28/09).
    /// `copy` = a política de cópia do texto que quem envia escolhe (§61), SEM valor padrão: entra no byte de kind
    /// (`MessageBodyCodec.wireKind`), DENTRO do plaintext AEAD.
    /// `audio` (spec-audio-compor §3): o áudio, num buffer de quem chama, que o zera; o teto passa a ser o `AudioClip.fits` da soma.
    /// A ordem (spec §3.4.2): o `enc_sep` (0x04) e o `enc` ANTES de assinar — a assinatura os cobre; depois assina; depois sela o interno
    /// com o MESMO `HPKESealing` do `enc` assinado (consumido), e envelopa com o MESMO `enc_sep`.
    @_spi(SealboxInternal) public func encrypt(_ body: Data, audio: Data?, kind: MessagePayloadKind, copy: CopyPolicy, to recipient: KeyBundle,
                                               mode: CryptoMode, attaching: Data?) throws -> EncryptedPayload {
        // E4 SIMÉTRICO (revisão 04/07): o que cifra AQUI tem de caber no teto do decrypt de lá —
        // sem o guard, um texto gigante viraria mensagem legítima indecifrável (fail-open→closed).
        // O teto mede o TEXTO do usuário; o byte de kind é overhead interno, como header/sig. Com áudio, a SOMA (o `fits`, o mesmo do decode).
        guard AudioClip.sendable(textCount: body.count, audioCount: audio?.count) else { throw MessageCipherError.plaintextTooLarge }
        let message = try MessageBody(kind: kind, copy: copy, body: body, audio: audio)   // o áudio só com `.text` (achado 4); os buffers são de quem chama
        let version = Self.version(for: mode, recipient: recipient)
        let aad = SBX1Codec.aad(version: version, flags: 0, recipientEpoch: recipient.certEpoch)

        var corpo = MessageBodyCodec.encode(message)   // §7: kind(1) ‖ body; com áudio, kind ‖ LP(texto) ‖ LP(áudio)
        defer { corpo.secureScrub() }   // §8.1: o corpo é NOSSO — zerar depois de assinado e selado

        // (2) 0x04: o `enc_sep` PRIMEIRO (encapsula na kemQuantumHW pública); não depende do `ct_hpke`, que só entra no envelope.
        var encap: (encapsulated: Data, sharedSecret: SymmetricKey)?
        if version == 0x04 {
            // Inatingível por construção (KeyBundle.init valida kemQuantumHW ⇔ .hardware) — anti-regressão.
            guard let kemHW = recipient.kemQuantumHW else { throw MessageCipherError.hardwareUnavailable }
            let e = try kemHW.encapsulate()
            encap = (e.encapsulated, e.sharedSecret)
        }
        // (3) O remetente HPKE desta mensagem: o `enc` existe antes de cifrar, e é o que se assina. Ele é dono do próprio buffer, fora do
        // `sealing` que o `seal` consome (TASK-109: a cópia do campo do valor consumido ficava apontando para o bloco solto no Release).
        var enc = Data()
        let sealing = try recipient.kemEncryptor(mode: mode).begin(ciphersuite: HPKEParameters.ciphersuite(for: mode), info: Self.info,
                                                                   encapsulatedKey: &enc)

        // (4) Assina o conteúdo da §3.4 (o interno SEM a assinatura e SEM o preenchimento). Ele carrega o corpo: zerado na saída.
        var content = tbs.enclosedContent(aad: aad,
                                          senderIdentity: serializer.encodeIdentity(myBundle.identityRoot),
                                          recipientIdentity: serializer.encodeIdentity(recipient.identityRoot),
                                          enc: enc, encSEP: encap?.encapsulated,
                                          senderEpoch: myBundle.certEpoch, certObject: attaching ?? Data(), body: corpo)
        defer { content.secureScrub() }
        let signOps = try keyStore.messageSigningOperations(forMode: mode)
        var tbsData = tbs.constructTBS(algorithm: signOps.algorithm, content: content)
        defer { tbsData.secureScrub() }
        let sig = try signOps.sign(tbsData)

        // (5) O interno, preenchido no Quantum (H10: só o corpo), selado com o MESMO `sealing` (consumido).
        var inner = try EpochInner(version: version, signature: sig, senderEpoch: myBundle.certEpoch, certObject: attaching,
                                   body: Data(scrubbableCopyOf: corpo))
        defer { inner.scrub() }
        var plaintext = EpochInnerCodec.encode(inner)
        defer { plaintext.secureScrub() }
        let ctHPKE = try sealing.seal(plaintext, authenticating: aad)

        // (6) Camada externa (0x04, §7 "Cifrar"): envelopa o ct_hpke com o `enc_sep` do passo 2.
        let ct: Data
        if let encap {
            ct = try envelope.seal(ctHPKE, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        } else {
            ct = ctHPKE
        }

        let payload = try Payload(version: version, flags: 0, recipientEpoch: recipient.certEpoch,
                                  encapsulated: enc, ciphertext: ct, hardwareEnvelope: encap?.encapsulated)
        return EncryptedPayload(text: codec.encode(payload).base64URLEncodedString())
    }

    /// O açúcar da cópia BLOQUEADA (§61), a forma de antes do `copy:`: as chamadas de teste que não decidem a política. Não é estrutural —
    /// vale pela §50 R5 (nenhum outro lugar de produção tem o cifrador) e pelo K3: o `encryptBody` passa o `copy` explícito.
    @_spi(SealboxInternal) public func encrypt(_ body: Data, kind: MessagePayloadKind = .text, to recipient: KeyBundle, mode: CryptoMode, attaching: Data? = nil) throws -> EncryptedPayload {
        try encrypt(body, audio: nil, kind: kind, copy: .blocked, to: recipient, mode: mode, attaching: attaching)
    }

    /// A forma só de texto (a de antes do áudio): os chamadores de antes, inclusive o `encryptBody` da fachada sem áudio.
    @_spi(SealboxInternal) public func encrypt(_ body: Data, kind: MessagePayloadKind, copy: CopyPolicy, to recipient: KeyBundle, mode: CryptoMode, attaching: Data?) throws -> EncryptedPayload {
        try encrypt(body, audio: nil, kind: kind, copy: copy, to: recipient, mode: mode, attaching: attaching)
    }

    /// Abre com a MINHA chave, sem conferir o remetente (TASK-130, spec §6 passo 1): o decode estrito do fio, o downgrade e a
    /// `recipientEpoch` acima da minha fecham ANTES de qualquer chave (zero leituras); depois, UMA leitura da KEM privada, o AEAD (as
    /// duas camadas no 0x04), o `unpad` e o decode estrito do interno — sem decodificar o corpo. Toda falha depois da chave é
    /// `decryptionFailed` (um desfecho só, sem oráculo de qual camada falhou), menos a recusa da biometria na leitura da chave, que sai como veio
    /// (TASK-146: a exceção da §5.7 item 2); o plaintext do AEAD é zerado em todo caminho.
    @_spi(SealboxInternal) public func open(_ payload: EncryptedPayload) throws -> OpenedEpochMessage {
        try open(payload, context: .absent)
    }

    /// TASK-136: `context` = o passe do ato que já abriu a SUK (a KEM privada lida sob ele, sem outro pedido) ou o ausente, o de sempre.
    @_spi(SealboxInternal) public func open(_ payload: EncryptedPayload, context: borrowing AuthGrant) throws -> OpenedEpochMessage {
        // E4: teto antes de alocar (payload colado — o decode é proporcional ao input hostil).
        guard PastedWireLimit.withinLimit(payload.text),
              let wire = Data(base64URLEncoded: payload.text) else { throw MessageCipherError.malformedPayload }
        let p: Payload
        do { p = try codec.decode(wire) } catch { throw MessageCipherError.malformedPayload }
        let mode = try Self.mode(for: p.version)

        // §7 anti-downgrade (F3.4, o lado decrypt da Imposição de versão): a MINHA identidade é
        // .hardware ⇒ Quantum chega como 0x04; um 0x03 — mesmo perfeito — é strip da camada SEP e é
        // rejeitado ANTES de qualquer outra coisa (regra de versão, falha rápida).
        if myBundle.hardwareMode == .hardware && p.version == 0x03 {
            throw MessageCipherError.downgradeRejected
        }
        // §63 T2: o cabeçalho diz uma época MINHA que este aparelho não tem — antes da chave (D4: não autenticado, não nomeia ninguém).
        if p.recipientEpoch > myBundle.certEpoch { throw MessageCipherError.recipientEpochAhead }

        // Só agora a chave. 0x04 = ATÔMICO no QuantumHardwareKeyStore (cast barra o dublê core, api-superficie; 1 LAContext p/ as 2
        // chaves DENTRO do boundary). Erro do open TIPADO: a fronteira não vaza o cru do CryptoKit/HPKE/envelope (ex. real: bundle stale).
        let aad = SBX1Codec.aad(version: p.version, flags: p.flags, recipientEpoch: p.recipientEpoch)
        var plaintext: Data
        do {
            if p.version == 0x04 {
                guard let hwStore = keyStore as? QuantumHardwareKeyStore else {
                    throw MessageCipherError.hardwareUnavailable
                }
                // O codec garante enc_sep no 0x04 (decode estrito) — guard anti-regressão.
                guard let encSEP = p.hardwareEnvelope else { throw MessageCipherError.malformedPayload }
                plaintext = try hwStore.openQuantumHardware(encXWing: p.encapsulated, encSEP: encSEP,
                                                            outerCT: p.ciphertext, aad: aad, atEpoch: p.recipientEpoch, context: context)
            } else {
                // §11 (padrão prekey-index): o recipientEpoch diz QUAL KEM privada abre — a
                // corrente OU uma retida (mensagem em trânsito durante rotação). O cast espelha
                // o do 0x04: o dublê core (não-Rotatable) segue no caminho corrente (ISP).
                // TASK-134: a leitura da chave e a abertura numa chamada, em duas etapas (a leitura lança; a abertura volta no `outcome`); as
                // duas caem no mesmo conjunto de `catch`, como antes. O `outcome` mora SÓ neste bloco: morre antes do `defer` que zera o plaintext.
                let request = HPKEOpenRequest(ciphersuite: HPKEParameters.ciphersuite(for: mode), encapsulatedKey: p.encapsulated,
                                              ciphertext: p.ciphertext, info: Self.info, aad: aad)
                let outcome: Result<Data, any Error>
                if let rotatable = keyStore as? RotatableKeyStore {
                    outcome = try rotatable.hpkeOpen(forMode: mode, atEpoch: p.recipientEpoch, request, context: context)
                } else {
                    outcome = try keyStore.hpkeOpen(forMode: mode, request, context: context)
                }
                plaintext = try outcome.get()
            }
        } catch let e as MessageCipherError {
            throw e                                      // os nossos (hardwareUnavailable/malformed) passam
        } catch let refusal where BiometryRefusal.classify(refusal) != .other {
            throw refusal   // TASK-146 (causa 2): a recusa da biometria na leitura da KEM (cancelada, bloqueada) sai como veio, antes do AEAD (§5.7 item 2, a exceção)
        } catch {
            throw MessageCipherError.decryptionFailed    // cru (HPKE/envelope/store) → tipado
        }
        defer { plaintext.secureScrub() }   // §8.1: o interno tirou as cópias dele; zerar o plaintext do AEAD
        // O interno (§3.3): decode estrito e o `unpad` do Quantum (H10); o corpo fica opaco até o `authenticate` (§5.5). Falhar aqui é
        // o mesmo desfecho do AEAD que não abre: nada distingue as causas depois da chave.
        let inner: EpochInner
        do { inner = try EpochInnerCodec.decode(plaintext, version: p.version) } catch { throw MessageCipherError.decryptionFailed }
        return OpenedEpochMessage(version: p.version, mode: mode, aad: aad, encapsulated: p.encapsulated,
                                  hardwareEnvelope: p.hardwareEnvelope, recipientEpoch: p.recipientEpoch,
                                  recipientIdentity: serializer.encodeIdentity(myBundle.identityRoot), inner: inner, clock: clock)
    }

    // --- mapeamentos por modo/version (a tabela §1/§7) ---
    /// §7 "Imposição de versão" (anti-downgrade, MANDATÓRIO): a versão é função do DESTINATÁRIO,
    /// não escolha livre do remetente. O SELETOR (F3.4 — o guard falha-fechado do fix #4 virou
    /// isto, como previsto): Quantum p/ recipiente `.hardware` ⇒ **0x04** (envelope SEP); 0x03 só
    /// p/ `.software`. Clássico/compacto não têm camada SEP prometida no wire — fora da regra.
    private static func version(for mode: CryptoMode, recipient: KeyBundle) -> UInt8 {
        switch mode {
        case .classic: return 0x01
        case .compact: return 0x02
        case .quantum: return recipient.hardwareMode == .hardware ? 0x04 : 0x03
        }
    }
    private static func mode(for version: UInt8) throws -> CryptoMode {
        switch version {
        case 0x01: return .classic
        case 0x02: return .compact
        case 0x03, 0x04: return .quantum   // 0x04 = Quantum-Hardware (2 camadas; o ramo do decrypt decide)
        default: throw MessageCipherError.unsupportedVersion(version)   // defesa em profundidade (codec barra antes)
        }
    }
    // (mode→ciphersuite mora no dono único HPKEParameters — extraído na varredura DRY F3.5; mode→assinatura, no
    // OperationSignature — extraído no 2º consumidor, o início de sessão.)
}
