import Foundation

/// Verificação da assinatura de operação. 2 impls (`Ed25519SignatureVerifying`,
/// `MLDSA65SignatureVerifying`) — sempre software, cobrindo os 2 algoritmos.
protocol SignatureVerifying {
    func isValidSignature(_ sig: Data, for tbs: Data) -> Bool
}
