import Foundation

/// Dono único da serialização canônica do bundle (criptografia.md §8). Determinístico —
/// consumido por `SecurityCode`, QR animado, TOFU e o TBS de mensagem, sem divergência possível.
/// type_tags ESTRITAMENTE CRESCENTES: 0x01 P256 · 0x02 Curve25519 · 0x03 XWing · 0x04 Ed25519-op
/// · 0x05 MLDSA65-op · 0x06 kemQuantumHW (só Hardware) · 0x07 IdentityRoot (sempre o último).
protocol BundleSerializing {
    /// Bundle completo (SBXB kind=0x01, ou 0x03 com convite: certEpoch + notAfter + 6/7 chaves + cert + nome + hardwareMode).
    func canonicalData(_ bundle: KeyBundle) -> Data

    /// Cert-object (SBXB kind=0x02: certEpoch + notAfter + chaves de operação + cert), o key-update (§11).
    func certObject(_ bundle: KeyBundle) -> Data

    /// APENAS a identidade-raiz: `LP(compositeGen)||LP(mldsaPK)||LP(edPK)` = **1997 B** (5+1956+36
    /// — a pubkey CRUA é 1984B; o encode com LPs é 1997B, N13). O octeto `compositeGen`
    /// (0x01 = MLDSA65-Ed25519-SHA512) PREFIXA — omiti-lo quebra o código de segurança e o M'.
    func encodeIdentity(_ root: IdentityRootPublicKey) -> Data

    /// APENAS as chaves de operação em ordem de tag (5 Software / 6 Hardware) — o que a raiz certifica (§5.5).
    func operationKeys(_ bundle: KeyBundle) -> Data

    /// Decode estrito do wire SBXB **kind 0x01 ou 0x03** (bundle completo, pareamento) → `KeyBundle`, via o
    /// `KeyBundle.init` validante. Rejeita malformação (§8, "Decode estrito"). O `kind 0x02` (cert-object/
    /// key-update) NÃO é um bundle completo → `throw .unexpectedKind`; seu parse é Fase 4
    /// (`KeyUpdateCodec`). O serializer é dono único do encode E do decode do SBXB.
    func decode(_ data: Data) throws -> KeyBundle
}
