import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 8 — `InMemoryKeyStore` (dublê): geração (gera-seed-primeiro) + handles (assinatura/cert/HPKE)
/// + backup com a regra de exclusão.
///
/// **Barragem por tipo (compromisso):** os protocolos `QuantumHardwareKeyStore` (Fase 3) e
/// `RotatableKeyStore` (Fase 4) ainda NÃO existem — a barragem hoje é ESTRUTURAL (o dublê conforma só
/// `KeyStore` core). Quando a Fase 3/4 os criar, o `InMemoryKeyStore` deve CONTINUAR conformando só o
/// core, e aí o `#expect((store as? QuantumHardwareKeyStore) == nil)` se materializa — a
/// segurança-por-tipo deixa de ser intenção e vira compilador.
@Suite("InMemoryKeyStore — geração + handles + backup (bloco 8a)")
struct InMemoryKeyStoreTests {

    @Test("generateIdentity — KeyBundle bem-formado + cert válido (CertificateChain); SW e HW")
    func generatesValidIdentity() throws {
        for mode in [HardwareMode.software, .hardware] {
            let store = InMemoryKeyStore()
            let bundle = try store.generateIdentity(name: "Eu", hardwareMode: mode)
            #expect(bundle.name == "Eu")
            #expect(bundle.hardwareMode == mode)
            #expect((bundle.kemQuantumHW != nil) == (mode == .hardware))
            #expect(bundle.certificate.count == 3373)
            let now = Date(timeIntervalSince1970: 1_800_000_000)
            #expect(CertificateChain().validate(bundle, fixedRoot: bundle.identityRoot, now: now) == .valid)
        }
    }

    @Test("messageSigningOperations — Ed25519 (clássico/compacto), ML-DSA-65 (quantum); assinam o que verifica")
    func signingHandlesPerMode() throws {
        let store = InMemoryKeyStore()
        let bundle = try store.generateIdentity(name: "Eu", hardwareMode: .software)
        let tbs = Data("tbs".utf8)

        let ed = try store.messageSigningOperations(forMode: .classic)
        #expect(ed.algorithm == .ed25519)
        #expect(Ed25519SignatureVerifying(publicKey: bundle.signClassic).isValidSignature(try ed.sign(tbs), for: tbs))
        #expect(try store.messageSigningOperations(forMode: .compact).algorithm == .ed25519)  // compartilhado §5.2

        let ml = try store.messageSigningOperations(forMode: .quantum)
        #expect(ml.algorithm == .mldsa65)
        #expect(MLDSA65SignatureVerifying(publicKey: bundle.signQuantum).isValidSignature(try ml.sign(tbs), for: tbs))
    }

    @Test("identityCertifier + operationCertificate — a raiz guardada bate a do bundle; cert vigente")
    func certifierAndCertificate() throws {
        let store = InMemoryKeyStore()
        let bundle = try store.generateIdentity(name: "Eu", hardwareMode: .software)
        let certifier = try store.identityCertifier(context: .absent)
        #expect(certifier.publicKey == bundle.identityRoot.mldsa.rawRepresentation + bundle.identityRoot.ed25519.rawRepresentation)
        #expect(try store.operationCertificate() == bundle.certificate)
    }

    @Test("exportableForBackup — raiz 64B SEMPRE; ML-DSA-op só se .software; P-256/SEP excluídos por construção")
    func backupRespectsExclusion() throws {
        let sw = InMemoryKeyStore()
        _ = try sw.generateIdentity(name: "Eu", hardwareMode: .software)
        let bSW = try sw.exportableForBackup(context: .absent)
        #expect(bSW.identityRootPriv.bitCount == 64 * 8)        // mldsaSeed 32 || edSeed 32
        #expect(bSW.signQuantumPriv != nil)                     // .software exporta a ML-DSA-op
        #expect(bSW.retainedOldKEMKeys.isEmpty && bSW.contacts.isEmpty)

        let hw = InMemoryKeyStore()
        _ = try hw.generateIdentity(name: "Eu", hardwareMode: .hardware)
        #expect(try hw.exportableForBackup(context: .absent).signQuantumPriv == nil)   // .hardware: ML-DSA-op seria Enclave
    }

    @Test("hpkeOperations — round-trip por modo: cifra p/ a pubkey do bundle, decifra com o handle")
    func hpkeRoundtripPerMode() throws {
        let store = InMemoryKeyStore()
        let bundle = try store.generateIdentity(name: "Eu", hardwareMode: .software)
        let info = Data("Sealbox-v1".utf8), aad = Data("h".utf8), pt = Data("oi".utf8)
        var s1 = try HPKE.Sender(recipientKey: bundle.kemClassic, ciphersuite: .P256_SHA256_AES_GCM_256, info: info)
        let ct1 = try s1.seal(pt, authenticating: aad)
        #expect(try store.hpkeOperations(forMode: .classic).open(
            ciphersuite: .P256_SHA256_AES_GCM_256, encapsulatedKey: s1.encapsulatedKey,
            ciphertext: ct1, info: info, authenticating: aad) == pt)
        var s2 = try HPKE.Sender(recipientKey: bundle.kemQuantum,
                                 ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
        let ct2 = try s2.seal(pt, authenticating: aad)
        #expect(try store.hpkeOperations(forMode: .quantum).open(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, encapsulatedKey: s2.encapsulatedKey,
            ciphertext: ct2, info: info, authenticating: aad) == pt)
    }

    @Test("handles antes de generateIdentity → throw .notGenerated")
    func handlesRequireGeneration() {
        let store = InMemoryKeyStore()
        #expect(throws: InMemoryKeyStore.Failure.notGenerated) { _ = try store.identityCertifier(context: .absent) }
        #expect(throws: InMemoryKeyStore.Failure.notGenerated) { _ = try store.operationCertificate() }
    }
}
