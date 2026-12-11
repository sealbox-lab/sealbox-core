/// Escolha IRREVERSÍVEL do onboarding (criptografia.md §6). Governa as chaves de
/// operação do Quantum no Secure Enclave — tanto a assinatura (ML-DSA-65) quanto a
/// confidencialidade (`kemQuantumHW`, a camada ML-KEM768-SEP do `version 0x04`).
/// NÃO afeta a identidade-raiz, que é sempre software (estável e recuperável).
public enum HardwareMode: Sendable, Equatable, Hashable {
    /// `SecureEnclave.MLDSA65` (assinatura) + `SecureEnclave.MLKEM768` (`kemQuantumHW`).
    /// Ambas regeneram no novo aparelho; a KEM-SEP não migra via backup.
    case hardware
    /// `MLDSA65.PrivateKey` + X-Wing puro; migram via backup.
    case software
}
