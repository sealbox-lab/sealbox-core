import Foundation

/// Identidade-raiz composite (Ed25519 + ML-DSA-65, criptografia.md §5.6): **certifica** as
/// chaves de operação. Composição manual (draft-ietf-lamps-pq-composite-sigs) — a única
/// construção cripto que montamos à mão (o Argon2id vem do libsodium).
@_spi(SealboxInternal) public protocol CompositeSigning {
    func sign(_ message: Data) throws -> Data    // 3373B (mldsaSig 3309 || edSig 64)
    var publicKey: Data { get }                  // 1984B (mldsaPK 1952 || edPK 32)
}

/// Verificação composite — válida **se e somente se** AMBAS as componentes baterem
/// (verify AND estrito; weak-non-separable, WNS). Usada pela cadeia TOFU/cert.
protocol CompositeVerifying {
    func isValid(_ sig: Data, for message: Data, publicKey: Data) -> Bool
}
