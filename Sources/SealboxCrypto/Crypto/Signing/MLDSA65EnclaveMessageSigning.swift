import CryptoKit
import Foundation

/// Assinatura de operação **ML-DSA-65 no Secure Enclave** (Quantum quando `hardwareMode == .hardware`,
/// §6). A privada nasce e vive no chip — NUNCA chega à RAM; a assinatura é pedida ao Enclave. Mesmo
/// TBS/`context` da Software (§5.4); a única diferença é onde a chave reside.
///
/// **PENDENTE — validar o Enclave no device, na conta paga (Fase 7, §8.2).** No simulador o Enclave é emulado no MESMO
/// processo (a sentinela A de `SimulatorCapabilityProbeTests.sentinels`), então o uso da chave no chip não está validado no aparelho. O leitor
/// não assina: recebe só o `SealboxReading` (`Sealboxing.swift`, sem cifrar), então a assinatura mora só no app.
/// Não declarar o Quantum-Hardware "pronto" antes da Fase 7. (Software e Ed25519 são Fase 1 plenos; este não.)
struct MLDSA65EnclaveMessageSigning: Signing {
    let algorithm = SignatureAlgorithm.mldsa65
    private let privateKey: SecureEnclave.MLDSA65.PrivateKey

    init(privateKey: SecureEnclave.MLDSA65.PrivateKey) {
        self.privateKey = privateKey
    }

    func sign(_ tbs: Data) throws -> Data {
        try privateKey.signature(for: tbs, context: Data(TBSBuilder.messageDomainSeparator.utf8))
    }
}
