import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6.3 — ML-DSA-65 no Secure Enclave (Quantum-Hardware, §6). Shape garantido (compila como
/// `Signing`) + runtime **MEDIDO** (não assumido): `SecureEnclave.isAvailable` é `true` no simulador
/// iPhone 17 (Apple Silicon **emula** o Enclave), então fazemos um roundtrip real NO MESMO PROCESSO.
/// O `guard` mantém o teste honesto em CI sem Enclave (cai p/ shape-only).
///
/// **PENDENTE Fase 7 (§8.2):** isto valida o Enclave **no mesmo processo** (e emulado); NÃO valida o
/// uso no device real — não declarar o Quantum-Hardware
/// "pronto" antes da conta paga no device.
@Suite("ML-DSA-65 Enclave — shape + runtime no mesmo processo (device real PENDENTE Fase 7)")
struct MLDSA65EnclaveMessageSigningTests {

    @Test("shape (conforma Signing) + roundtrip se houver Enclave (medido); senão shape-only honesto")
    func shapeAndRuntime() throws {
        let _: any Signing.Type = MLDSA65EnclaveMessageSigning.self   // shape: compile-time materializado

        guard SecureEnclave.isAvailable else { return }   // CI sem Enclave → shape-only (runtime = Fase 7)
        // Enclave presente (device, ou simulador que o emula): roundtrip real, MESMO PROCESSO.
        let sk = try SecureEnclave.MLDSA65.PrivateKey()
        let signer = MLDSA65EnclaveMessageSigning(privateKey: sk)
        let verifier = MLDSA65SignatureVerifying(publicKey: sk.publicKey)
        #expect(signer.algorithm == .mldsa65)

        let tbs = Data("enclave-tbs".utf8)
        let sig = try signer.sign(tbs)
        #expect(sig.count == 3309)
        #expect(verifier.isValidSignature(sig, for: tbs))                  // verifica o que o chip assinou
        #expect(!verifier.isValidSignature(sig, for: Data("outro tbs".utf8)))
    }
}
