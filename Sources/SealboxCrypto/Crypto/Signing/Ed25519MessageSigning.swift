import CryptoKit
import Foundation

/// Assinatura de operação **Ed25519** (Clássico E Compacto — a `signClassico-op`, §5.2). Assina o
/// TBS de mensagem já formatado (`pad||DS||0x00||content`, §5.4) com a privada de operação; 64 B
/// (RFC 8032). A privada entra por `init` (DI) — o `KeyStore` (bloco 8) a fornece.
struct Ed25519MessageSigning: Signing {
    let algorithm = SignatureAlgorithm.ed25519
    private let privateKey: Curve25519.Signing.PrivateKey

    init(privateKey: Curve25519.Signing.PrivateKey) {
        self.privateKey = privateKey
    }

    func sign(_ tbs: Data) throws -> Data {
        try privateKey.signature(for: tbs)
    }
}
