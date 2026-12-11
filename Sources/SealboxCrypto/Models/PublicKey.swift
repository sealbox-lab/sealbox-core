import CryptoKit
import Foundation

/// Unidade de serialização das chaves de **operação** para o
/// `CanonicalBundleSerializer` (bloco 4): itera em ordem de `typeTag` com
/// type-safety, e os bytes saem do tipo CryptoKit validado — nunca bytes crus (§9).
///
/// A identidade-raiz (tag 0x07) NÃO é um `PublicKey` — é `IdentityRootPublicKey`
/// (composite, tipo distinto), tratada pelo serializer como o último item.
public enum PublicKey: Sendable {
    case p256(P256.KeyAgreement.PublicKey)
    case curve25519(Curve25519.KeyAgreement.PublicKey)
    case xwing(XWingMLKEM768X25519.PublicKey)
    case ed25519(Curve25519.Signing.PublicKey)
    case mldsa65(MLDSA65.PublicKey)
    case mlkem768(MLKEM768.PublicKey)

    /// type_tag canônico (criptografia.md §8), estritamente crescente 0x01→0x06.
    public var typeTag: UInt8 {
        switch self {
        case .p256: 0x01
        case .curve25519: 0x02
        case .xwing: 0x03
        case .ed25519: 0x04
        case .mldsa65: 0x05
        case .mlkem768: 0x06
        }
    }

    /// Bytes canônicos da pubkey (formato §8): P-256 **comprimida** (SEC1, 33B);
    /// as demais na `rawRepresentation` do tipo CryptoKit.
    public var rawRepresentation: Data {
        switch self {
        case .p256(let k): k.compressedRepresentation
        case .curve25519(let k): k.rawRepresentation
        case .xwing(let k): k.rawRepresentation
        case .ed25519(let k): k.rawRepresentation
        case .mldsa65(let k): k.rawRepresentation
        case .mlkem768(let k): k.rawRepresentation
        }
    }
}
