import CryptoKit
import Foundation

/// Verificação da assinatura de operação **ML-DSA-65** — sempre software (§5.7), cobre Software E
/// Hardware (a verificação não distingue). Usa o mesmo `context: messageDomainSeparator` do signer
/// (§5.4). A pública entra por `init` (DI) — vem do bundle certificado do contato.
struct MLDSA65SignatureVerifying: SignatureVerifying {
    private let publicKey: MLDSA65.PublicKey

    init(publicKey: MLDSA65.PublicKey) {
        self.publicKey = publicKey
    }

    func isValidSignature(_ sig: Data, for tbs: Data) -> Bool {
        publicKey.isValidSignature(sig, for: tbs, context: Data(TBSBuilder.messageDomainSeparator.utf8))
    }
}
