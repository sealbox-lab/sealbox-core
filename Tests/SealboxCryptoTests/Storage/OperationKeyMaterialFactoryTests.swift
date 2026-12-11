import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.3c — meta-teste do contrato da fábrica via o DUBLÊ (que é quem roda no sim): make → blob →
/// reconstrói handle → OPERA de verdade (ECDH/HPKE, sign+verify, encapsulate/decapsulate). A
/// `EnclaveOperationKeyFactory` real é 1:1 com o CryptoKit, conferível por leitura — não roda no
/// runner (LA -1020, probe F3.0); device na Fase 7 (§8.2).
@Suite("OperationKeyMaterialFactory — contrato make→blob→handle (dublê)")
struct OperationKeyMaterialFactoryTests {

    @Test("kemClassic: make → blob → a chave reconstruída ABRE um seal real P-256")
    func kemClassicRoundTrip() throws {
        let factory = SoftwareOperationKeyFactory()
        let made = try factory.makeKemClassic()
        let aad = Data("aad".utf8), info = Data("Sealbox-v1".utf8)
        let (enc, ct) = try HPKEDHEncryption(publicKey: made.publicKey).seal(
            ciphersuite: .P256_SHA256_AES_GCM_256, plaintext: Data("oi".utf8), info: info, authenticating: aad)
        let opened = try factory.kemClassicOpen(
            blob: made.blob,
            HPKEOpenRequest(ciphersuite: .P256_SHA256_AES_GCM_256, encapsulatedKey: enc, ciphertext: ct, info: info, aad: aad),
            context: .absent).get()
        #expect(opened == Data("oi".utf8))
    }

    @Test("signQuantumHardware: make → blob → Signing reconstruído assina; a pública verifica")
    func signQuantumRoundTrip() throws {
        let factory = SoftwareOperationKeyFactory()
        let made = try factory.makeSignQuantumHardware()
        let tbs = Data("tbs-de-teste".utf8)
        let sig = try factory.signQuantumHardware(blob: made.blob).sign(tbs)
        // verify com o MESMO context do Signing de produção (TBSBuilder.messageDomainSeparator)
        #expect(made.publicKey.isValidSignature(sig, for: tbs, context: Data(TBSBuilder.messageDomainSeparator.utf8)))
        #expect(sig.count == 3309)
    }

    @Test("kemQuantumHW: make → encapsula na pública → decapsulate(blob) → ss byte-a-byte")
    func kemQuantumHWRoundTrip() throws {
        let factory = SoftwareOperationKeyFactory()
        let made = try factory.makeKemQuantumHW()
        let encap = try made.publicKey.encapsulate()
        let ss = try factory.decapsulateQuantumHW(blob: made.blob, encapsulated: encap.encapsulated, context: .absent)
        #expect(encap.sharedSecret.withUnsafeBytes { Data($0) } == ss.withUnsafeBytes { Data($0) })
    }

    @Test("atenção-1 (10/06): o dublê captura o número de série do passe — instrumento do teste 1-contexto-2-gates")
    func contextCapture() throws {
        let factory = SoftwareOperationKeyFactory()
        let made = try factory.makeKemQuantumHW()
        let encap = try made.publicKey.encapsulate()
        let ctx = try AuthContextScope.run(.counted(by: AuthBook())) { grant in   // o ato: o passe leva o número de série
            _ = try factory.decapsulateQuantumHW(blob: made.blob, encapsulated: encap.encapsulated, context: grant)
            return grant.serial
        }
        #expect(factory.capturedContexts.count == 1)
        #expect(ctx != nil && factory.capturedContexts.first == .some(ctx))   // o número de série DO ato, não outro
    }
}
