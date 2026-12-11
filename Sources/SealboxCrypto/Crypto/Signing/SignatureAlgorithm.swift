/// Algoritmo da assinatura de operação (mensagem). "Autenticidade segue
/// confidencialidade" (criptografia.md §5.2): Quantum → ML-DSA-65;
/// Clássico/Compacto → Ed25519.
public enum SignatureAlgorithm: Sendable, Equatable {
    case ed25519
    case mldsa65
}
