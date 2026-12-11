import CryptoKit
import Foundation

/// Dono único dos PARÂMETROS HPKE do protocolo Sealbox (§1/§7): o `info` versionado e a tabela
/// modo→ciphersuite. Têm de ser IGUAIS nos dois lados (N3 falha se o `info` diferir) e nas duas
/// camadas do 0x04. Consumidores: `MessageCipher` (seal/open) e `KeychainEnclaveKeyStore` (o open
/// X-Wing dentro do `openQuantumHardware`). Extraído no 2º consumidor — regra DRY da Fase 1
/// (o `info` na F3.3e; a tabela na varredura F3.5, quando o literal X-Wing apareceu no store).
enum HPKEParameters {
    /// `info` do HPKE: `"Sealbox-v1"`, 10 bytes (criptografia.md §cripto).
    static let info = Data("Sealbox-v1".utf8)

    /// A tabela modo→ciphersuite (§1): Clássico P-256/AES-GCM · Compacto X25519/ChaCha20 ·
    /// Quantum X-Wing/AES-GCM. A suite do Quantum é a MESMA nas versions 0x03 e 0x04 — a camada
    /// SEP do 0x04 envelopa por fora, sem tocar o HPKE (§7).
    static func ciphersuite(for mode: CryptoMode) -> HPKE.Ciphersuite {
        switch mode {
        case .classic: return .P256_SHA256_AES_GCM_256
        case .compact: return .Curve25519_SHA256_ChachaPoly
        case .quantum: return .XWingMLKEM768X25519_SHA256_AES_GCM_256
        }
    }
}
