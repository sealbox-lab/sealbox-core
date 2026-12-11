import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6.2 — ML-DSA-65 Software (assinatura de operação Quantum, §6). Determinismo MEDIDO
/// (não assumido), N12 (seedRepresentation zerada no init via sentinela `inout`), roundtrip do
/// MessageSigning. Os KATs de vetor ACVP (keyGen/sigVer) vivem em `MLDSA65ACVPTests`.
@Suite("ML-DSA-65 Software — assinatura de operação (FIPS 204)")
struct MLDSA65SoftwareMessageSigningTests {

    @Test("ML-DSA-65 do CryptoKit é HEDGED (não-determinístico) — MEDIDO, não assumido")
    func signingIsHedged() throws {
        let sk = try MLDSA65.PrivateKey()
        let msg = Data("sealbox-mldsa-determinism-probe".utf8)
        let ctx = Data("ctx".utf8)
        #expect(try sk.signature(for: msg, context: ctx) != sk.signature(for: msg, context: ctx))
    }

    @Test("N12: init(seedRepresentation: inout) zera a seed in-place após reconstruir a privKey")
    func n12SeedScrubbed() throws {
        var seed = try MLDSA65.PrivateKey().seedRepresentation   // 32 B reais
        let cnt = seed.count  // guardado antes da entrega (20-T0085)
        #expect(seed.contains { $0 != 0 })                       // sentinela: não era zero antes
        _ = try MLDSA65SoftwareMessageSigning(seedRepresentation: &seed)
        #expect(seed.count == cnt && seed.allSatisfy { $0 == 0 })  // mesmo size, zerado (20-T0085) DETÉM foi zerado
        // (a MLDSA65.PrivateKey opaca residente não é observável — Camada 1/limitação N5.)
    }

    @Test("roundtrip do MessageSigning — sign(tbs) verifica; tbs trocado e sig adulterada falham")
    func messageSigningRoundtrip() throws {
        var seed = try MLDSA65.PrivateKey().seedRepresentation
        let pub = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey  // antes do scrub
        let signer = try MLDSA65SoftwareMessageSigning(seedRepresentation: &seed)
        let verifier = MLDSA65SignatureVerifying(publicKey: pub)
        #expect(signer.algorithm == .mldsa65)

        let tbs = Data("to-be-signed".utf8)
        let sig = try signer.sign(tbs)
        #expect(sig.count == 3309)                                          // ML-DSA-65 sig (§5.6)
        #expect(verifier.isValidSignature(sig, for: tbs))
        #expect(!verifier.isValidSignature(sig, for: Data("outro tbs".utf8)))
        var tampered = [UInt8](sig); tampered[0] ^= 0x01
        #expect(!verifier.isValidSignature(Data(tampered), for: tbs))
    }
}
