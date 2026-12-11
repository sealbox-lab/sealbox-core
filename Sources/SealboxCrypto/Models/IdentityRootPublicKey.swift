import CryptoKit

/// Pubkey da identidade-raiz composite (criptografia.md §5.6): ML-DSA-65 ‖ Ed25519,
/// 1984B (1952 + 32). É o que o TOFU fixa e do que o código de segurança deriva.
/// Tipos CryptoKit construídos (§9), nunca bytes crus. Construir não é validar a chave por inteiro (o que cada `init` aceita e quem
/// recusa o resto está em `KeyBundle`).
///
/// Nota: a serialização `Encode(IK)` prefixa o octeto `compositeGen` —
/// `LP(compositeGen)||LP(mldsaPK)||LP(edPK)` (criptografia.md §5.6). Isso é
/// responsabilidade do `CanonicalBundleSerializer` (bloco 4), não deste struct.
public struct IdentityRootPublicKey: Sendable {
    public let mldsa: MLDSA65.PublicKey
    public let ed25519: Curve25519.Signing.PublicKey

    public init(mldsa: MLDSA65.PublicKey, ed25519: Curve25519.Signing.PublicKey) {
        self.mldsa = mldsa
        self.ed25519 = ed25519
    }
}
