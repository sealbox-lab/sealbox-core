import CryptoKit
import Foundation

/// Envelope SEP do version 0x04 (Quantum-Hardware) — a 2ª construção cripto à mão (§7 criptografia.md).
/// `seal`: lado sender (usa o `ss` da encapsulação da chave PÚBLICA kemQuantumHW). `open`: lado
/// recipient, chamado DENTRO de `KeyStore.openQuantumHardware` após decapsular o `ss` no SEP.
/// HKDF-SHA3-256 + AES-256-GCM. `enc` (= enc_sep) entra no HKDF (`info ‖ enc`) — binding da camada KEM
/// ao envelope (GHP, PKC 2018); o vínculo das 2 camadas vem da assinatura de dentro, que cobre o `enc` e o `enc_sep` (não o `ct`,
/// que a contém): `TBSBuilder.enclosedContent` (RFC 9180 §9.1.1).
protocol QuantumHardwareEnveloping {
    func seal(_ ctHPKE: Data, ss: SymmetricKey, enc: Data, aad: Data) throws -> Data    // → outer_ct
    func open(_ outerCT: Data, ss: SymmetricKey, enc: Data, aad: Data) throws -> Data   // → ct_hpke
}
