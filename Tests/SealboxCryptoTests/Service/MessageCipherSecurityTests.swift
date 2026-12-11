import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 7.2b — segurança da mensagem (§5.7/§5.8), na forma da TASK-130: a assinatura vai DENTRO do cifrado; a AEAD amarra o fio e a
/// assinatura amarra o `enc` (spec §3.5). N10 re-targeting, N11 impersonation, N13 Encode(IK) consistência, N4 nonce-único,
/// N2-completo downgrade/AAD-binding, N5 memory-hygiene; e os da spec §9.2 que são do cifrador: T-reencap, T-kci-conteudo, T-encsep,
/// T-encsep-ordem, T-certObject-nil, T-tamanho e T-autentica-id. (N3 info-binding vive no 8b — `HPKEKeyDecryptionTests` — onde o `info`
/// é PARÂMETRO; aqui ele é constante fixa, não testável sem hook artificial.)
@Suite("MessageCipher — segurança da mensagem (§5.8, TASK-130)")
struct MessageCipherSecurityTests {
    private let serializer = CanonicalBundleSerializer()
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func identity(_ name: String) throws -> (store: InMemoryKeyStore, bundle: KeyBundle) {
        let store = InMemoryKeyStore()
        return (store, try store.generateIdentity(name: name, hardwareMode: .software))
    }
    private func cipher(_ id: (store: InMemoryKeyStore, bundle: KeyBundle)) -> MessageCipher {
        MessageCipher(keyStore: id.store, myBundle: id.bundle, clock: { Self.now })
    }
    private func wire(_ p: EncryptedPayload) throws -> Data { try #require(Data(base64URLEncoded: p.text)) }
    private func repack(_ w: Data) -> EncryptedPayload { EncryptedPayload(text: w.base64URLEncodedString()) }
    /// O ID que a raiz deriva (`Contact.deterministicID`, o mesmo do `AppGroupContactStore.insert`).
    private func id(_ root: IdentityRootPublicKey) -> UUID {
        Contact.deterministicID(forEncodedRoot: serializer.encodeIdentity(root))
    }

    /// Abre e autentica contra um contato guardado (o bundle e a raiz dele, como a fachada passa), e zera o aberto.
    private func decrypt(_ c: MessageCipher, _ payload: EncryptedPayload, from sender: KeyBundle) throws -> DecryptedMessage {
        var opened = try c.open(payload)
        defer { opened.scrub() }
        return try opened.authenticate(expecting: id(sender.identityRoot), bundle: sender, fixedRoot: sender.identityRoot).1
    }

    /// A mensagem de época 0x01–0x03 montada À MÃO, peça a peça, com o `HPKESealing` de produção: quem assina (`signer`), a identidade do
    /// remetente no conteúdo assinado (`senderIdentity`) e o corpo assinado (`signedText`, por padrão o mesmo que vai cifrado) são
    /// escolhidos pelo teste. É o que um atacante monta quando tem o que o caso diz que ele tem (a chave de outro, ou a KEM de quem recebe,
    /// que dá o mesmo AEAD sob o mesmo `enc`). `audio`/`signedAudio`: o mesmo para o áudio (o corpo `kind ‖ LP(texto) ‖ LP(áudio)`);
    /// sem áudio, o corpo é o de antes, byte a byte.
    private func handmade(signer: InMemoryKeyStore, senderIdentity: Data, senderEpoch: UInt32, to recipient: KeyBundle, mode: CryptoMode,
                          text: String, signedText: String? = nil, audio: Data? = nil, signedAudio: Data? = nil) throws -> EncryptedPayload {
        let version: UInt8 = switch mode { case .classic: 0x01; case .compact: 0x02; case .quantum: 0x03 }
        let aad = SBX1Codec.aad(version: version, flags: 0, recipientEpoch: recipient.certEpoch)
        var enc = Data()
        let sealing = try recipient.kemEncryptor(mode: mode).begin(ciphersuite: HPKEParameters.ciphersuite(for: mode), info: HPKEParameters.info,
                                                                   encapsulatedKey: &enc)
        func corpo(_ t: String, _ a: Data?) throws -> Data {
            MessageBodyCodec.encode(try MessageBody(kind: .text, copy: .blocked, body: Data(t.utf8), audio: a))
        }
        let tbs = TBSBuilder()
        let content = tbs.enclosedContent(aad: aad, senderIdentity: senderIdentity,
                                          recipientIdentity: serializer.encodeIdentity(recipient.identityRoot), enc: enc,
                                          senderEpoch: senderEpoch, certObject: Data(), body: try corpo(signedText ?? text, signedAudio ?? audio))
        let signOps = try signer.messageSigningOperations(forMode: mode)
        let sig = try signOps.sign(tbs.constructTBS(algorithm: signOps.algorithm, content: content))
        let inner = try EpochInner(version: version, signature: sig, senderEpoch: senderEpoch, certObject: nil, body: try corpo(text, audio))
        let ct = try sealing.seal(EpochInnerCodec.encode(inner), authenticating: aad)
        let p = try Payload(version: version, flags: 0, recipientEpoch: recipient.certEpoch, encapsulated: enc, ciphertext: ct,
                            hardwareEnvelope: nil)
        return repack(SBX1Codec().encode(p))
    }

    /// Um bundle com as peças trocadas: as chaves de operação e o certificado de `keys`, a raiz declarada `root` (o `KeyBundle.init` não
    /// confere a cadeia: quem confere é o `CertificateChain`, contra a raiz FIXADA).
    private func bundle(keys k: KeyBundle, declaring root: IdentityRootPublicKey) throws -> KeyBundle {
        try KeyBundle(kemClassic: k.kemClassic, kemCompact: k.kemCompact, kemQuantum: k.kemQuantum, signClassic: k.signClassic,
                      signQuantum: k.signQuantum, kemQuantumHW: k.kemQuantumHW, identityRoot: root, certificate: k.certificate,
                      name: k.name, hardwareMode: k.hardwareMode, certEpoch: k.certEpoch, notAfter: k.notAfter, invite: k.invite)
    }

    /// A identidade no cofre REAL (rotacionável, e conforme `QuantumHardwareKeyStore`, que abre o 0x04 com o dublê de software do SEP):
    /// o `hpkeOperations(atEpoch:)` dele recusa a época maior que a do bundle (PM5); o dublê `InMemoryKeyStore` não é nenhum dos dois.
    private func keychainIdentity(_ name: String, _ mode: HardwareMode = .software) throws -> (store: KeychainEnclaveKeyStore, bundle: KeyBundle) {
        let store = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                            lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        return (store, try store.generateIdentity(name: name, hardwareMode: mode))
    }

    @Test("N23 no cipher — cert do remetente com validade > 12mo é RECUSADO no authenticate (clock injetado)")
    func n23OverlongSenderCert() throws {
        let bobStore = InMemoryKeyStore(certEpoch: 1, notAfter: UInt64(1_800_000_000 + 373 * 24 * 3600))
        let bob = (store: bobStore, bundle: try bobStore.generateIdentity(name: "Bob", hardwareMode: .software))
        let alice = try identity("Alice")
        let payload = try cipher(bob).encrypt("freeze?", to: alice.bundle, mode: .quantum)
        #expect(throws: MessageCipherError.uncertifiedKey) { _ = try decrypt(cipher(alice), payload, from: bob.bundle) }
    }

    @Test("Ajuste 2 (F4.4) — cert do contato VENCIDO → .expiredSenderCertificate (UI: 'peça atualização'), distinto de .uncertifiedKey")
    func expiredSenderCertDistinct() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let payload = try cipher(bob).encrypt("tarde demais", to: alice.bundle, mode: .quantum)
        // O relógio passa do notAfter (1_820_000_000) — o caso VIVO do §11: venceu DEPOIS de armazenado.
        let lateCipher = MessageCipher(keyStore: alice.store, myBundle: alice.bundle,
                                       clock: { Date(timeIntervalSince1970: 1_821_000_000) })
        #expect(throws: MessageCipherError.expiredSenderCertificate) { _ = try decrypt(lateCipher, payload, from: bob.bundle) }
    }

    @Test("G4 r23 (I2) — o cert vencido de OUTRO contato não identifica o remetente: a assinatura que não confere dá .invalidSignature (o laço da fachada segue); só a que confere dá .expiredSenderCertificate")
    func expiredCertOfAnotherContactIsNotTheSender() throws {
        let bob = try identity("Bob"), carol = try identity("Carol"), alice = try identity("Alice")
        let fromCarol = try cipher(carol).encrypt("sou a Carol", to: alice.bundle, mode: .quantum)
        let lateCipher = MessageCipher(keyStore: alice.store, myBundle: alice.bundle,
                                       clock: { Date(timeIntervalSince1970: 1_821_000_000) })
        #expect(throws: MessageCipherError.invalidSignature) { _ = try decrypt(lateCipher, fromCarol, from: bob.bundle) }
        #expect(throws: MessageCipherError.expiredSenderCertificate) { _ = try decrypt(lateCipher, fromCarol, from: carol.bundle) }
    }

    @Test("N10 — re-targeting (T-dest no cifrador): E declara a sua raiz sobre as chaves KEM da Alice; o Bob sela para «E»; a Alice abre (a KEM é dela) e recusa: Encode(IK_r) no TBS")
    func n10Retargeting() throws {
        let bob = try identity("Bob"), alice = try identity("Alice"), eve = try identity("Eve")
        let eveOverAlice = try bundle(keys: alice.bundle, declaring: eve.bundle.identityRoot)
        let payload = try cipher(bob).encrypt("p/ a Eve", to: eveOverAlice, mode: .quantum)
        var opened = try cipher(alice).open(payload)   // o AEAD abre: a recusa é da assinatura, não da cláusula vizinha
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        }
    }

    @Test("N11 — impersonation: Mallory finge ser Bob; conferida contra o Bob guardado, a assinatura não confere; contra o próprio Mallory abre, com o ID da raiz DELE")
    func n11Impersonation() throws {
        let bob = try identity("Bob"), alice = try identity("Alice"), mallory = try identity("Bob")  // mesmo nome, raiz outra
        let payload = try cipher(mallory).encrypt("sou o Bob", to: alice.bundle, mode: .quantum)
        #expect(throws: MessageCipherError.invalidSignature) { _ = try decrypt(cipher(alice), payload, from: bob.bundle) }
        // sanidade: com a raiz do PRÓPRIO Mallory a cadeia passa — prova que é a RAIZ que decide, não o nome.
        let ok = try decrypt(cipher(alice), payload, from: mallory.bundle)
        ok.text.withText { #expect($0 == "sou o Bob") }
        #expect(ok.sender.id == id(mallory.bundle.identityRoot))
        #expect(ok.sender.id != id(bob.bundle.identityRoot))
    }

    @Test("N13 — Encode(IK) determinístico e idêntico entre instâncias (senão verify falha em msg legítima)")
    func n13EncodeIKConsistency() throws {
        let bob = try identity("Bob")
        let a = serializer.encodeIdentity(bob.bundle.identityRoot)
        let b = CanonicalBundleSerializer().encodeIdentity(bob.bundle.identityRoot)
        #expect(a == b)
        #expect(a.count == 1997)   // LP(gen)=5 + LP(mldsa 1952)=1956 + LP(ed 32)=36 — composite ESTÁVEL (§5.4), não o hash do bundle
    }

    @Test("N4 — nonce/ephemeral único: 2 encrypts da MESMA msg → encapsulated + ciphertext diferentes")
    func n4NonceUnique() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let c = cipher(bob); let dec = SBX1Codec()
        let w1 = try dec.decode(try wire(try c.encrypt("oi", to: alice.bundle, mode: .quantum)))
        let w2 = try dec.decode(try wire(try c.encrypt("oi", to: alice.bundle, mode: .quantum)))
        #expect(w1.encapsulated != w2.encapsulated)   // ephemeral aleatório por mensagem (RFC 9180 §5.2)
        #expect(w1.ciphertext != w2.ciphertext)
    }

    @Test("N2-completo — downgrade do version e tamper na AAD falham FECHADO (a AEAD amarra o fio)")
    func n2Downgrade() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let payload = try cipher(bob).encrypt("oi", to: alice.bundle, mode: .quantum)  // version 0x03
        let aliceC = cipher(alice)
        // (1) downgrade do version (0x03→0x01): o codec desalinha (Nenc 1120≠65) → malformedPayload.
        var dw = try wire(payload); dw[4] = 0x01
        #expect(throws: MessageCipherError.malformedPayload) { _ = try aliceC.open(repack(dw)) }
        // (2) tamper na AAD (a recipientEpoch para baixo, que não é a época maior): a tag do AEAD não confere → decryptionFailed.
        try #require(alice.bundle.certEpoch == 1)
        var tw = try wire(payload); tw[9] ^= 0x01   // o último byte da recipientEpoch: 1 → 0
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try aliceC.open(repack(tw)) }
    }

    @Test("§7 imposição de versão — o SELETOR (F3.4): Quantum p/ .hardware ⇒ 0x04; p/ .software ⇒ 0x03")
    func versionSelector() throws {
        let bob = try identity("Bob")
        let hwStore = InMemoryKeyStore()
        let aliceHW = try hwStore.generateIdentity(name: "Alice", hardwareMode: .hardware)
        // O guard falha-fechado do fix #4 (auditoria 09/06) virou o seletor, como previsto: a versão
        // é função do DESTINATÁRIO — .hardware NUNCA recebe 0x03 (downgrade), recebe a camada SEP.
        #expect(try wire(try cipher(bob).encrypt("oi", to: aliceHW, mode: .quantum))[4] == 0x04)
        // A regra é do Quantum (§7): clássico/compacto não têm camada SEP prometida no wire — seguem 1-camada.
        #expect(try wire(try cipher(bob).encrypt("oi", to: aliceHW, mode: .classic))[4] == 0x01)
        #expect(try wire(try cipher(bob).encrypt("oi", to: aliceHW, mode: .compact))[4] == 0x02)
        let aliceSW = try identity("Alice")
        #expect(try wire(try cipher(bob).encrypt("oi", to: aliceSW.bundle, mode: .quantum))[4] == 0x03)
    }

    @Test("§7 downgrade — identidade .hardware recebe 0x03 bem formado (o HPKE de verdade para a X-Wing dela): REJEITA antes de qualquer chave")
    func downgradeRejected() throws {
        let aliceStore = InMemoryKeyStore()
        let aliceHW = try aliceStore.generateIdentity(name: "Alice", hardwareMode: .hardware)
        // Payload 0x03 bem formado — nem assim entra: a regra é de VERSÃO (o atacante/bundle-stale não tira a camada SEP rebaixando, §5.8).
        let aad = SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: aliceHW.certEpoch)
        let (enc, ct) = try HPKEKEMEncryption(publicKey: aliceHW.kemQuantum).seal(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, plaintext: Data("oi".utf8),
            info: HPKEParameters.info, authenticating: aad)
        let p = try Payload(version: 0x03, flags: 0, recipientEpoch: aliceHW.certEpoch, encapsulated: enc, ciphertext: ct,
                            hardwareEnvelope: nil)
        let aliceCipher = MessageCipher(keyStore: aliceStore, myBundle: aliceHW, clock: { Self.now })
        #expect(throws: MessageCipherError.downgradeRejected) { _ = try aliceCipher.open(repack(SBX1Codec().encode(p))) }
    }

    @Test("open 0x04 num KeyStore SEM hardware → .hardwareUnavailable (o cast barra o dublê core)")
    func hardwareUnavailable() throws {
        let bob = try identity("Bob")
        let aliceStore = InMemoryKeyStore()
        let aliceHW = try aliceStore.generateIdentity(name: "Alice", hardwareMode: .hardware)
        let payload = try cipher(bob).encrypt("oi", to: aliceHW, mode: .quantum)   // 0x04
        // O InMemoryKeyStore NÃO conforma QuantumHardwareKeyStore (barrado por tipo) — o ramo 0x04 falha fechado no cast (api-superficie).
        #expect(throws: MessageCipherError.hardwareUnavailable) {
            _ = try MessageCipher(keyStore: aliceStore, myBundle: aliceHW, clock: { Self.now }).open(payload)
        }
    }

    @Test("matriz F3.5 — 0x04 espúrio p/ identidade .SOFTWARE (store conformante): falha FECHADO em .decryptionFailed")
    func spurious0x04ToSoftwareIdentity() throws {
        // Alice .software num KeychainEnclaveKeyStore — o store CONFORMA QuantumHardwareKeyStore
        // (o cast passa!), mas a identidade não tem kemQuantumHW persistida.
        let (aliceStore, aliceSW) = try keychainIdentity("Alice")
        // 0x04 FORJADO: enc_sep encapsulado numa ML-KEM do ATACANTE (alice nem tem kemQuantumHW pública); HPKE real p/ a X-Wing de
        // alice. Tudo passa até o open atômico — que não acha o blob da kemQuantumHW (.noIdentity do store, erro CRU fora do
        // MessageCipherError) → o catch-pattern colapsa em .decryptionFailed.
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: aliceSW.certEpoch)
        let (encXW, ctHPKE) = try HPKEKEMEncryption(publicKey: aliceSW.kemQuantum).seal(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, plaintext: Data("oi".utf8),
            info: HPKEParameters.info, authenticating: aad)
        let attacker = try MLKEM768.PrivateKey.generate()
        let encap = try attacker.publicKey.encapsulate()
        let outer = try QuantumHardwareEnvelope().seal(ctHPKE, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        let p = try Payload(version: 0x04, flags: 0, recipientEpoch: aliceSW.certEpoch, encapsulated: encXW, ciphertext: outer,
                            hardwareEnvelope: encap.encapsulated)
        let aliceCipher = MessageCipher(keyStore: aliceStore, myBundle: aliceSW, clock: { Self.now })
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try aliceCipher.open(repack(SBX1Codec().encode(p))) }
    }

    @Test("§3.5 binding 0x04 — tamper em enc_sep (o HKDF do envelope) OU no nonce do outer (a tag) → .decryptionFailed: a AEAD amarra o fio")
    func bindingCoversBothLayers() throws {
        let bob = try identity("Bob")
        let (aliceStore, aliceBundle) = try keychainIdentity("Alice", .hardware)
        let aliceCipher = MessageCipher(keyStore: aliceStore, myBundle: aliceBundle, clock: { Self.now })
        let payload = try cipher(bob).encrypt("oi", to: aliceBundle, mode: .quantum)

        var w1 = try wire(payload); w1[10 + 1120 + 7] ^= 0xFF                // dentro do enc_sep
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try aliceCipher.open(repack(w1)) }
        var w2 = try wire(payload); w2[10 + 1120 + 1088 + 4 + 2] ^= 0xFF     // dentro do NONCE do outer
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try aliceCipher.open(repack(w2)) }
        // o par: o fio intacto abre e autentica (a recusa acima não é de outra coisa)
        let ok = try decrypt(aliceCipher, payload, from: bob.bundle)
        ok.text.withText { #expect($0 == "oi") }
    }

    @Test("HPKE.open falha → erro TIPADO .decryptionFailed, não o cru do CryptoKit (ex.: bundle stale)")
    func hpkeOpenFailureIsTyped() throws {
        let alice = try identity("Alice"), carol = try identity("Carol")
        // O fio diz "p/ Alice" mas o enc/ct foi ENCAPSULADO p/ a KEM de Carol (emula o caso real: remetente com bundle stale da
        // Fase 4): o open falha — e o erro na fronteira tem de ser o do MessageCipher, não o do HPKE.
        let aad = SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch)
        let (enc, ct) = try HPKEKEMEncryption(publicKey: carol.bundle.kemQuantum).seal(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, plaintext: Data("oi".utf8),
            info: Data("Sealbox-v1".utf8), authenticating: aad)
        let payload = try Payload(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch, encapsulated: enc, ciphertext: ct,
                                  hardwareEnvelope: nil)
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try cipher(alice).open(repack(SBX1Codec().encode(payload))) }
    }

    @Test("N5 — memory hygiene: plaintext sai em SecureText (não String/Data residente); LIMITAÇÃO HPKE documentada")
    func n5MemoryHygiene() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let payload = try cipher(bob).encrypt("segredo", to: alice.bundle, mode: .quantum)
        let msg = try decrypt(cipher(alice), payload, from: bob.bundle)
        msg.text.withText { #expect($0 == "segredo") }   // egress só na closure; .text é SecureText (auto-zerado)
        // LIMITAÇÃO CONHECIDA, não escondida (briefing N5): os segredos INTERNOS do HPKE (DEK, shared
        // secret) vivem em tipos OPACOS do CryptoKit — fora do nosso controle de zeragem; dependemos da
        // Apple. Nós zeramos o que é NOSSO (o plaintext, o interno e o conteúdo assinado, §8.1).
    }

    // MARK: - §63 T2 — a mensagem cifrada para uma época que este aparelho não tem é NOMEADA, ANTES de qualquer chave (TASK-130, D4)

    /// O bundle de `b` como o remetente o conhece depois de a pessoa subir de época em OUTRO aparelho: as mesmas chaves, a época maior
    /// (o `recipientEpoch` do wire é `recipient.certEpoch`; o cifrador do remetente não valida o certificado do destinatário).
    private func ahead(_ b: KeyBundle, epoch: UInt32) throws -> KeyBundle {
        try KeyBundle(kemClassic: b.kemClassic, kemCompact: b.kemCompact, kemQuantum: b.kemQuantum, signClassic: b.signClassic,
                      signQuantum: b.signQuantum, kemQuantumHW: b.kemQuantumHW, identityRoot: b.identityRoot, certificate: b.certificate,
                      name: b.name, hardwareMode: b.hardwareMode, certEpoch: epoch, notAfter: b.notAfter, invite: b.invite)
    }
    /// A mesma mensagem com a `recipientEpoch` do cabeçalho trocada (o forjador sem chave nenhuma).
    private func withRecipientEpoch(_ payload: EncryptedPayload, _ epoch: UInt32) throws -> EncryptedPayload {
        let p = try SBX1Codec().decode(try wire(payload))
        let forged = try Payload(version: p.version, flags: p.flags, recipientEpoch: epoch, encapsulated: p.encapsulated,
                                 ciphertext: p.ciphertext, hardwareEnvelope: p.hardwareEnvelope)
        return repack(SBX1Codec().encode(forged))
    }

    @Test("T2 (Q7 a) — recipientEpoch > a minha época → recipientEpochAhead no open, antes de qualquer chave, nos três modos",
          arguments: [CryptoMode.compact, .classic, .quantum])
    func recipientEpochAheadIsNamed(mode: CryptoMode) throws {
        let bob = try identity("Bob"), alice = try keychainIdentity("Alice")
        let payload = try cipher(bob).encrypt("cifrada para a época 2", to: try ahead(alice.bundle, epoch: 2), mode: mode)
        #expect(throws: MessageCipherError.recipientEpochAhead) {
            _ = try MessageCipher(keyStore: alice.store, myBundle: alice.bundle, clock: { Self.now }).open(payload)
        }
    }

    @Test("T2 (Q7 b) — época igual abre; época menor abre pela KEM retida; menor sem a retida segue decryptionFailed (nada do que abria mudou)")
    func equalAndLowerEpochBehaveAsBefore() throws {
        let bob = try identity("Bob"), alice = try keychainIdentity("Alice")
        let clock: @Sendable () -> Date = { Self.now }
        let atOne = try cipher(bob).encrypt("época 1", to: alice.bundle, mode: .quantum)
        let equal = try decrypt(MessageCipher(keyStore: alice.store, myBundle: alice.bundle, clock: clock), atOne, from: bob.bundle)
        equal.text.withText { #expect($0 == "época 1") }

        let rotated = try alice.store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        let lowerCipher = MessageCipher(keyStore: alice.store, myBundle: rotated, clock: clock)
        let lower = try decrypt(lowerCipher, atOne, from: bob.bundle)
        lower.text.withText { #expect($0 == "época 1") }   // a retida abre: a época menor não é a T2

        for kept in try alice.store.retainedOldKEMKeys() { try alice.store.deleteOldKEMKey(kept.id) }
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try lowerCipher.open(atOne) }   // a chave que falta segue o genérico
    }

    @Test("T2 (Q7 c) — o cabeçalho forjado sem chave nenhuma: a recipientEpoch para CIMA dá o aviso (D4: qualquer um o dispara, nada se abre); para BAIXO, a AEAD não confere (decryptionFailed)")
    func forgedRecipientEpoch() throws {
        let bob = try identity("Bob"), alice = try keychainIdentity("Alice")
        let aliceCipher = MessageCipher(keyStore: alice.store, myBundle: alice.bundle, clock: { Self.now })
        let genuine = try cipher(bob).encrypt("verdadeira", to: alice.bundle, mode: .quantum)
        #expect(throws: MessageCipherError.recipientEpochAhead) { _ = try aliceCipher.open(try withRecipientEpoch(genuine, 2)) }
        let rotated = try alice.store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        let rotatedCipher = MessageCipher(keyStore: alice.store, myBundle: rotated, clock: { Self.now })
        let aheadGenuine = try cipher(bob).encrypt("verdadeira", to: rotated, mode: .quantum)
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try rotatedCipher.open(try withRecipientEpoch(aheadGenuine, 1)) }
    }

    @Test("T2 (Q7 d) — o cert do remetente vencido e a época maior juntos → recipientEpochAhead: a época se vê no open, antes da chave e do authenticate")
    func epochAheadComesBeforeExpired() throws {
        let bob = try identity("Bob"), alice = try keychainIdentity("Alice")
        let payload = try cipher(bob).encrypt("tarde e adiantada", to: try ahead(alice.bundle, epoch: 2), mode: .quantum)
        let late = MessageCipher(keyStore: alice.store, myBundle: alice.bundle, clock: { Date(timeIntervalSince1970: 1_821_000_000) })
        #expect(throws: MessageCipherError.recipientEpochAhead) { _ = try late.open(payload) }
    }

    @Test("T2 (Q7 e) — o controle negativo: época IGUAL e o open falha (encapsulada para outra KEM) → decryptionFailed, não o aviso")
    func openFailureAtEqualEpochIsNotTheWarning() throws {
        let alice = try keychainIdentity("Alice"), carol = try identity("Carol")
        let aad = SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch)
        let (enc, ct) = try HPKEKEMEncryption(publicKey: carol.bundle.kemQuantum).seal(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, plaintext: Data("oi".utf8),
            info: Data("Sealbox-v1".utf8), authenticating: aad)
        let p = try Payload(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch, encapsulated: enc, ciphertext: ct,
                            hardwareEnvelope: nil)
        let aliceCipher = MessageCipher(keyStore: alice.store, myBundle: alice.bundle, clock: { Self.now })
        #expect(throws: MessageCipherError.decryptionFailed) { _ = try aliceCipher.open(repack(SBX1Codec().encode(p))) }
    }

    // MARK: - TASK-130 §9.2 — o que a assinatura de dentro amarra (o `enc`, o `enc_sep`, o conteúdo), medido com o AEAD aberto

    @Test("T-reencap — o interno legítimo do Bob para a Alice, recifrado para a própria Alice num enc' novo (quem tem a privada dela): o AEAD abre e a assinatura recusa (LP(enc) no TBS)")
    func reencapsulatedInnerIsRefused() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let legit = try cipher(bob).encrypt("do Bob", to: alice.bundle, mode: .quantum)
        var opened = try cipher(alice).open(legit)
        defer { opened.scrub() }
        let aad = SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch)
        var encPrime = Data()
        let sealing = try alice.bundle.kemEncryptor(mode: .quantum).begin(ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                                                                            info: HPKEParameters.info, encapsulatedKey: &encPrime)
        let ct = try sealing.seal(EpochInnerCodec.encode(opened.inner), authenticating: aad)
        #expect(encPrime != (try SBX1Codec().decode(try wire(legit))).encapsulated)
        let p = try Payload(version: 0x03, flags: 0, recipientEpoch: alice.bundle.certEpoch, encapsulated: encPrime, ciphertext: ct,
                            hardwareEnvelope: nil)
        var reopened = try cipher(alice).open(repack(SBX1Codec().encode(p)))   // não é a cláusula vizinha: o AEAD abre
        defer { reopened.scrub() }
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try reopened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        }
    }

    @Test("T-kci-conteudo — com a KEM da Alice, outro corpo sob o MESMO enc e a MESMA assinatura do Bob: o AEAD abre e a assinatura recusa (o corpo no TBS); o par sem troca autentica")
    func kciSwappedBodyIsRefused() throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let ikBob = serializer.encodeIdentity(bob.bundle.identityRoot)
        let swapped = try handmade(signer: bob.store, senderIdentity: ikBob, senderEpoch: bob.bundle.certEpoch, to: alice.bundle,
                                   mode: .quantum, text: "pague 1000", signedText: "pague 10")
        var opened = try cipher(alice).open(swapped)
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        }
        let same = try handmade(signer: bob.store, senderIdentity: ikBob, senderEpoch: bob.bundle.certEpoch, to: alice.bundle,
                                mode: .quantum, text: "pague 10")
        let ok = try decrypt(cipher(alice), same, from: bob.bundle)
        ok.text.withText { #expect($0 == "pague 10") }
    }

    @Test("T-kci-audio — com a KEM da Alice, a mensagem do Bob COM ÁUDIO refeita sob o MESMO enc e a MESMA assinatura do Bob, com o ÁUDIO trocado (e, à parte, o texto trocado): o AEAD abre e a assinatura recusa (o áudio está no corpo assinado), sem DecryptedMessage nem ProvenEpochSender; o par sem troca autentica com o áudio, nos três modos",
          arguments: [CryptoMode.classic, .compact, .quantum])
    func kciSwappedAudioIsRefused(mode: CryptoMode) throws {
        let bob = try identity("Bob"), alice = try identity("Alice")
        let ikBob = serializer.encodeIdentity(bob.bundle.identityRoot)
        // o áudio selado válido (§16.3.2, K9b), dois de 64 B que só diferem nos pacotes
        let audio = SealedAudioFixture.clip(byteCount: 64, fill: 0x5A), otherAudio = SealedAudioFixture.clip(byteCount: 64, fill: 0xA5)
        func forge(text: String, signedText: String? = nil, audio a: Data, signedAudio: Data? = nil) throws -> EncryptedPayload {
            try handmade(signer: bob.store, senderIdentity: ikBob, senderEpoch: bob.bundle.certEpoch, to: alice.bundle, mode: mode,
                         text: text, signedText: signedText, audio: a, signedAudio: signedAudio)
        }
        let swappedAudio = try forge(text: "oi", audio: otherAudio, signedAudio: audio)
        let swappedText = try forge(text: "tchau", signedText: "oi", audio: audio)
        for (label, forged) in [("áudio trocado", swappedAudio), ("texto trocado", swappedText)] {
            var opened = try cipher(alice).open(forged)   // o AEAD abre (a KEM é da Alice): a recusa tem de ser da assinatura
            defer { opened.scrub() }
            // O `authenticate` é a única saída do aberto: lançando, nada é entregue (o `DecryptedMessage`) e o anexo não tem como ser
            // gravado (a gravação só aceita o `ProvenEpochSender`, que só o retorno dele cria).
            #expect(throws: MessageCipherError.invalidSignature, "\(mode), \(label)") {
                _ = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
            }
        }
        let ok = try decrypt(cipher(alice), try forge(text: "oi", audio: audio), from: bob.bundle)
        ok.text.withText { #expect($0 == "oi", "\(mode): o par sem troca") }
        #expect(ok.audio.clip?.copyBytes() == audio, "\(mode): o par sem troca traz o áudio")
    }

    /// O 0x04 montado à mão (o remetente Bob, a Alice Hardware no cofre real): assina com o `enc_sep` de `signed` e envelopa com o de
    /// `wired` — iguais, é a mensagem honesta; diferentes, é o `outer` reenvelopado (T-encsep) ou o `enc_sep` reencapsulado depois de
    /// assinar (o mutante do T-encsep-ordem), com o AEAD das duas camadas válido.
    private func handmade04(bob: (store: InMemoryKeyStore, bundle: KeyBundle), to alice: KeyBundle, text: String,
                            reencapsulateAfterSigning: Bool) throws -> EncryptedPayload {
        let kemHW = try #require(alice.kemQuantumHW)
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: alice.certEpoch)
        let signed = try kemHW.encapsulate()
        var enc = Data()
        let sealing = try alice.kemEncryptor(mode: .quantum).begin(ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                                                                     info: HPKEParameters.info, encapsulatedKey: &enc)
        let corpo = MessageBodyCodec.encode(kind: .text, copy: .blocked, body: Data(text.utf8))
        let tbs = TBSBuilder()
        let content = tbs.enclosedContent(aad: aad, senderIdentity: serializer.encodeIdentity(bob.bundle.identityRoot),
                                          recipientIdentity: serializer.encodeIdentity(alice.identityRoot), enc: enc,
                                          encSEP: signed.encapsulated, senderEpoch: bob.bundle.certEpoch, certObject: Data(), body: corpo)
        let signOps = try bob.store.messageSigningOperations(forMode: .quantum)
        let sig = try signOps.sign(tbs.constructTBS(algorithm: signOps.algorithm, content: content))
        let inner = try EpochInner(version: 0x04, signature: sig, senderEpoch: bob.bundle.certEpoch, certObject: nil, body: corpo)
        let ctHPKE = try sealing.seal(EpochInnerCodec.encode(inner), authenticating: aad)
        let wired = reencapsulateAfterSigning ? try kemHW.encapsulate() : signed
        let outer = try QuantumHardwareEnvelope().seal(ctHPKE, ss: wired.sharedSecret, enc: wired.encapsulated, aad: aad)
        let p = try Payload(version: 0x04, flags: 0, recipientEpoch: alice.certEpoch, encapsulated: enc, ciphertext: outer,
                            hardwareEnvelope: wired.encapsulated)
        return repack(SBX1Codec().encode(p))
    }

    @Test("T-encsep (0x04) — o outer reenvelopado com um enc_sep' de outro encapsulamento (as duas camadas abrem): a assinatura recusa (LP(enc_sep) no TBS); o par honesto autentica")
    func reenvelopedEncSEPIsRefused() throws {
        let bob = try identity("Bob")
        let (aliceStore, aliceHW) = try keychainIdentity("Alice", .hardware)
        let aliceCipher = MessageCipher(keyStore: aliceStore, myBundle: aliceHW, clock: { Self.now })
        let forged = try handmade04(bob: bob, to: aliceHW, text: "oi", reencapsulateAfterSigning: true)
        var opened = try aliceCipher.open(forged)   // o envelope abre com o enc_sep' do fio: a recusa é da assinatura
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        }
        let honest = try handmade04(bob: bob, to: aliceHW, text: "oi", reencapsulateAfterSigning: false)
        let ok = try decrypt(aliceCipher, honest, from: bob.bundle)
        ok.text.withText { #expect($0 == "oi") }
    }

    @Test("T-encsep-ordem (0x04) — o enc_sep que o encrypt assina é o do fio: o enclosedContent recalculado com o enc e o enc_sep LIDOS DO FIO confere com o verificador de produção; com o enc_sep de outro encapsulamento, não; e o envelope abre")
    func encryptSignsTheWiredEncSEP() throws {
        let bob = try identity("Bob")
        let (aliceStore, aliceHW) = try keychainIdentity("Alice", .hardware)
        let payload = try cipher(bob).encrypt("a ordem", to: aliceHW, mode: .quantum)
        let p = try SBX1Codec().decode(try wire(payload))
        #expect(p.version == 0x04)
        var opened = try MessageCipher(keyStore: aliceStore, myBundle: aliceHW, clock: { Self.now }).open(payload)   // o envelope abre
        defer { opened.scrub() }
        let inner = opened.inner
        let tbs = TBSBuilder()
        let algorithm = OperationSignature.algorithm(for: .quantum)
        let verifier = OperationSignature.verifier(for: bob.bundle, mode: .quantum)
        func content(encSEP: Data?) -> Data {
            tbs.enclosedContent(aad: SBX1Codec.aad(version: p.version, flags: p.flags, recipientEpoch: p.recipientEpoch),
                                senderIdentity: serializer.encodeIdentity(bob.bundle.identityRoot),
                                recipientIdentity: serializer.encodeIdentity(aliceHW.identityRoot), enc: p.encapsulated,
                                encSEP: encSEP, senderEpoch: inner.senderEpoch, certObject: inner.certObject ?? Data(), body: inner.body)
        }
        #expect(verifier.isValidSignature(inner.signature, for: tbs.constructTBS(algorithm: algorithm, content: content(encSEP: p.hardwareEnvelope))))
        let other = try #require(aliceHW.kemQuantumHW).encapsulate().encapsulated
        #expect(!verifier.isValidSignature(inner.signature, for: tbs.constructTBS(algorithm: algorithm, content: content(encSEP: other))))
        let (_, message) = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        message.text.withText { #expect($0 == "a ordem") }
    }

    @Test("T-certObject-nil — a mensagem de época com anexo, nas quatro versões: o anexo vai DENTRO (o ProvenEpochSender o leva) e o DecryptedMessage.certObject é nil",
          arguments: [UInt8(0x01), 0x02, 0x03, 0x04])
    func attachedTravelsOnlyInTheProvenSender(version: UInt8) throws {
        let bob = try identity("Bob")
        let (aliceStore, alice) = try keychainIdentity("Alice", version == 0x04 ? .hardware : .software)
        let mode: CryptoMode = switch version { case 0x01: .classic; case 0x02: .compact; default: .quantum }
        let cert = serializer.certObject(bob.bundle)
        let payload = try cipher(bob).encrypt("com anexo", to: alice, mode: mode, attaching: cert)
        #expect(try wire(payload)[4] == version)
        var opened = try MessageCipher(keyStore: aliceStore, myBundle: alice, clock: { Self.now }).open(payload)
        defer { opened.scrub() }
        let (proven, message) = try opened.authenticate(expecting: id(bob.bundle.identityRoot), bundle: bob.bundle,
                                                        fixedRoot: bob.bundle.identityRoot)
        message.text.withText { #expect($0 == "com anexo") }
        #expect(message.certObject == nil)
        #expect(proven.attached == cert)
        #expect(message.senderEpoch == bob.bundle.certEpoch)
        #expect(message.recipientEpoch == alice.certEpoch)
    }

    /// A tabela da spec §3.6 (D3 fechada em (a)), coluna «só o corpo preenchido» da sonda `spec/tamanhos/saida-v2.txt` (TASK-130), extraída
    /// por `awk` do arquivo (`u3/tamanho-linhas.txt`), nunca redigitada: (version, bytes do texto, com anexo, bytes do fio).
    static let sizeTable: [(UInt8, Int, Bool, Int)] = [
        (0x01, 1, false, 169),
        (0x01, 1, true, 6843),
        (0x01, 50, false, 218),
        (0x01, 50, true, 6892),
        (0x01, 1000, false, 1168),
        (0x01, 1000, true, 7842),
        (0x02, 1, false, 136),
        (0x02, 1, true, 6810),
        (0x02, 50, false, 185),
        (0x02, 50, true, 6859),
        (0x02, 1000, false, 1135),
        (0x02, 1000, true, 7809),
        (0x03, 1, false, 4723),
        (0x03, 1, true, 11397),
        (0x03, 50, false, 4723),
        (0x03, 50, true, 11397),
        (0x03, 1000, false, 5491),
        (0x03, 1000, true, 12165),
        (0x04, 1, false, 5839),
        (0x04, 1, true, 13700),
        (0x04, 50, false, 5839),
        (0x04, 50, true, 13700),
        (0x04, 1000, false, 6607),
        (0x04, 1000, true, 14468),
    ]

    @Test("T-tamanho — o fio por versão, texto de 1/50/1000 B, com e sem anexo = a tabela da spec §3.6 (D3 (a)): só o corpo é preenchido",
          arguments: MessageCipherSecurityTests.sizeTable)
    func wireSizeMatchesTheSpecTable(_ row: (UInt8, Int, Bool, Int)) throws {
        let (version, textBytes, withCert, expected) = row
        // o anexo do 0x04 é o de um remetente Hardware (7.861 B), o dos outros o de um Software (6.674 B) — como a sonda os soma
        let senderMode: HardwareMode = version == 0x04 ? .hardware : .software
        let bobStore = InMemoryKeyStore()
        let bob = (store: bobStore, bundle: try bobStore.generateIdentity(name: "Bob", hardwareMode: senderMode))
        let recipient = try InMemoryKeyStore().generateIdentity(name: "Alice", hardwareMode: version == 0x04 ? .hardware : .software)
        let mode: CryptoMode = switch version { case 0x01: .classic; case 0x02: .compact; default: .quantum }
        let cert = withCert ? serializer.certObject(bob.bundle) : nil
        if let cert { #expect(cert.count == (senderMode == .hardware ? 7861 : 6674)) }   // `saida-v2.txt:2`
        let payload = try cipher(bob).encrypt(Data(repeating: 0x61, count: textBytes), kind: .text, copy: .blocked, to: recipient,
                                              mode: mode, attaching: cert)
        let w = try wire(payload)
        #expect(w[4] == version)
        #expect(w.count == expected)
    }

    // MARK: - T-autentica-id (spec §7.1, §9.2, v3.1) — um caso por regra: (1) raiz do bundle = raiz fixada; (2) ID da raiz fixada =
    // o pedido; (3) a cadeia contra a raiz fixada; (4) a assinatura de dentro, com o TBS montado da raiz fixada.

    @Test("T-autentica-id (i) — a mensagem de Y, o bundle de Y, a raiz de Y, expecting o ID de X: senderBundleMismatch (só a regra 2 barra)")
    func authenticateCaseIWrongExpectedID() throws {
        let x = try identity("X"), y = try identity("Y"), alice = try identity("Alice")
        var opened = try cipher(alice).open(try cipher(y).encrypt("de Y", to: alice.bundle, mode: .quantum))
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.senderBundleMismatch) {
            _ = try opened.authenticate(expecting: id(x.bundle.identityRoot), bundle: y.bundle, fixedRoot: y.bundle.identityRoot)
        }
    }

    @Test("T-autentica-id (ii) — o bundle que declara a raiz de Y com o certificado e as chaves de X, a mensagem de X, a raiz de X, expecting X: senderBundleMismatch (só a regra 1 barra)")
    func authenticateCaseIIBundleDeclaresAnotherRoot() throws {
        let x = try identity("X"), y = try identity("Y"), alice = try identity("Alice")
        let declaresY = try bundle(keys: x.bundle, declaring: y.bundle.identityRoot)
        var opened = try cipher(alice).open(try cipher(x).encrypt("de X", to: alice.bundle, mode: .quantum))
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.senderBundleMismatch) {
            _ = try opened.authenticate(expecting: id(x.bundle.identityRoot), bundle: declaresY, fixedRoot: x.bundle.identityRoot)
        }
    }

    @Test("T-autentica-id (iii) — o bundle que declara a raiz de X com o certificado e as chaves de Y, a mensagem assinada por Y com o TBS da raiz de X, a raiz de X, expecting X: uncertifiedKey (só a cadeia barra)")
    func authenticateCaseIIIChainNotFromFixedRoot() throws {
        let x = try identity("X"), y = try identity("Y"), alice = try identity("Alice")
        let declaresX = try bundle(keys: y.bundle, declaring: x.bundle.identityRoot)
        let forged = try handmade(signer: y.store, senderIdentity: serializer.encodeIdentity(x.bundle.identityRoot),
                                  senderEpoch: y.bundle.certEpoch, to: alice.bundle, mode: .quantum, text: "sou o X")
        var opened = try cipher(alice).open(forged)
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.uncertifiedKey) {
            _ = try opened.authenticate(expecting: id(x.bundle.identityRoot), bundle: declaresX, fixedRoot: x.bundle.identityRoot)
        }
    }

    @Test("T-autentica-id (iv) — o bundle de X, a raiz de X, expecting X, o TBS certo assinado com a chave de operação de Y: invalidSignature (só a assinatura barra)")
    func authenticateCaseIVSignedByAnother() throws {
        let x = try identity("X"), y = try identity("Y"), alice = try identity("Alice")
        let forged = try handmade(signer: y.store, senderIdentity: serializer.encodeIdentity(x.bundle.identityRoot),
                                  senderEpoch: x.bundle.certEpoch, to: alice.bundle, mode: .quantum, text: "sou o X")
        var opened = try cipher(alice).open(forged)
        defer { opened.scrub() }
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try opened.authenticate(expecting: id(x.bundle.identityRoot), bundle: x.bundle, fixedRoot: x.bundle.identityRoot)
        }
    }

    @Test("T-autentica-id (v) — o bundle de X, a raiz de X, expecting X, a mensagem de X: sucesso; o contactID e o DecryptedMessage.sender.id são o ID da raiz fixada")
    func authenticateCaseVSuccessIDFromRoot() throws {
        let x = try identity("X"), alice = try identity("Alice")
        var opened = try cipher(alice).open(try cipher(x).encrypt("de X", to: alice.bundle, mode: .quantum))
        defer { opened.scrub() }
        let (proven, message) = try opened.authenticate(expecting: id(x.bundle.identityRoot), bundle: x.bundle,
                                                        fixedRoot: x.bundle.identityRoot)
        let fromRoot = Contact.deterministicID(forEncodedRoot: serializer.encodeIdentity(x.bundle.identityRoot))
        #expect(proven.contactID == fromRoot)
        #expect(message.sender.id == fromRoot)
        #expect(proven.attached == nil)
        message.text.withText { #expect($0 == "de X") }
    }
}
