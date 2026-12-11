import Foundation

/// O mapeamento modo → assinatura de OPERAÇÃO (criptografia.md §5.4): Ed25519 da `signClassic` no Clássico e no Compacto,
/// ML-DSA-65 da `signQuantum` no Quantum. Dono único, extraído no 2º consumidor: a mensagem de época e o início de sessão
/// (§19.16.11) verificam pela mesma regra.
enum OperationSignature {
    static func algorithm(for mode: CryptoMode) -> SignatureAlgorithm {
        switch mode { case .classic, .compact: return .ed25519; case .quantum: return .mldsa65 }
    }

    static func verifier(for bundle: KeyBundle, mode: CryptoMode) -> any SignatureVerifying {
        switch mode {
        case .classic, .compact: return Ed25519SignatureVerifying(publicKey: bundle.signClassic)
        case .quantum: return MLDSA65SignatureVerifying(publicKey: bundle.signQuantum)
        }
    }
}
