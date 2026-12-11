import CryptoKit
import Foundation

/// Identidade-raiz composite — assina (certifica) com Ed25519 + ML-DSA-65 (§5.6). Compõe à mão o
/// `draft-ietf-lamps-pq-composite-sigs`: `CompositeSign(M) = MLDSA65.sign(M', context: Label) ‖
/// Ed25519.sign(M')`, sobre `M' = Prefix||Label||0x00||""||SHA512(M)` (certificação ⇒ ctx vazio).
/// Ambos os componentes são HEDGED (medido por `MLDSA65SoftwareMessageSigningTests.signingIsHedged` e
/// `Ed25519MessageSigningTests.signingIsHedged`) ⇒ a composite é não-determinística.
///
/// **MUST anti-reuso (§5.6):** as privadas da raiz são FRESCAS, nunca as de operação — reuso reabre
/// signature-stripping/EUF-CMA (garantido na geração, 6c). **Memória:** as seeds entram por `inout` e
/// são zeradas no init (Camada 2, igual ao A'' do 6.2); só as privadas opacas residem (Camada 1/N5).
struct CompositeIdentitySigning: CompositeSigning {
    private let mldsaPrivate: MLDSA65.PrivateKey
    private let edPrivate: Curve25519.Signing.PrivateKey
    private let gen: UInt8

    var publicKey: Data {
        mldsaPrivate.publicKey.rawRepresentation + edPrivate.publicKey.rawRepresentation   // 1952 ‖ 32
    }

    /// `mldsaSeed` (32 B, ξ do FIPS 204) + `edSeed` (32 B, raw do Ed25519). Por `inout`: o produtor
    /// transfere a posse única; reconstrói as privadas e zera as seeds in-place (mesmo se lançar).
    init(mldsaSeed: inout Data, edSeed: inout Data, gen: UInt8 = 0x01) throws {
        defer { mldsaSeed.secureScrub(); edSeed.secureScrub() }
        guard CompositeRecipe.recipes[gen] != nil else { throw CompositeError.unknownGeneration }
        self.mldsaPrivate = try MLDSA65.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil)
        self.edPrivate = try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed)
        self.gen = gen
    }

    func sign(_ message: Data) throws -> Data {
        guard let recipe = CompositeRecipe.recipes[gen],
              let mPrime = CompositeRecipe.mPrime(message: message, context: Data(), gen: gen)
        else { throw CompositeError.unknownGeneration }
        let mldsaSig = try mldsaPrivate.signature(for: mPrime, context: recipe.label)   // ctx nativo = Label
        let edSig = try edPrivate.signature(for: mPrime)                                 // PureEdDSA, sem ctx
        return mldsaSig + edSig   // 3309 ‖ 64 = 3373 B (ML-DSA primeiro, ordem fixa do draft)
    }
}
