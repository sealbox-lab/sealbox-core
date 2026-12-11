import CryptoKit
import Foundation

/// Verificação da assinatura de operação **Ed25519** — sempre software (§5.7), cobre Clássico e
/// Compacto. A pública de operação entra por `init` (DI) — vem do bundle certificado do contato.
struct Ed25519SignatureVerifying: SignatureVerifying {
    private let publicKey: Curve25519.Signing.PublicKey

    init(publicKey: Curve25519.Signing.PublicKey) {
        self.publicKey = publicKey
    }

    func isValidSignature(_ sig: Data, for tbs: Data) -> Bool {
        publicKey.isValidSignature(sig, for: tbs)
    }
}
