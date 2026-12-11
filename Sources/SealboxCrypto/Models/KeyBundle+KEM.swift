import CryptoKit
import Foundation

/// A chave KEM de um bundle em cada modo — o dono único da regra "a KEM do destinatário no modo" (§1), que o regime de época (§7) e a
/// camada de fora da sessão (§19.18.1) usam do mesmo jeito.
extension KeyBundle {
    /// O remetente HPKE para a KEM do modo (DH no Clássico e no Compacto, KEM nativo no Quantum).
    func kemEncryptor(mode: CryptoMode) -> any HPKEEncrypting {
        switch mode {
        case .classic: HPKEDHEncryption(publicKey: kemClassic)
        case .compact: HPKEDHEncryption(publicKey: kemCompact)
        case .quantum: HPKEKEMEncryption(publicKey: kemQuantum)
        }
    }

    /// A pública KEM do modo, no tipo canônico do §8 (a P-256 sai comprimida, 33 B): a entrada do `idChave` (§19.18.2).
    @_spi(SealboxInternal) public func kemPublicKey(mode: CryptoMode) -> PublicKey {
        switch mode {
        case .classic: .p256(kemClassic)
        case .compact: .curve25519(kemCompact)
        case .quantum: .xwing(kemQuantum)
        }
    }
}
