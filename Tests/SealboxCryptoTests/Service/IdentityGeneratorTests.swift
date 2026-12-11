import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6c — `IdentityGenerator` (geração de identidade, gera-seed-primeiro). Bundle bem-formado,
/// cert da raiz cobre as 5/6 ops (`CertificateChain`), `hardwareMode` respeitado, e as seeds são
/// buffer próprio (scrub seguro — ≠ aliasing do achado 8a).
@Suite("IdentityGenerator — geração de identidade (§5.5/§5.6)")
struct IdentityGeneratorTests {
    let gen = IdentityGenerator()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("generate — bundle bem-formado + cert válido (CertificateChain); SW (5 ops) e HW (6 ops)")
    func generateValid() throws {
        for mode in [HardwareMode.software, .hardware] {
            let g = try gen.generate(name: "Eu", hardwareMode: mode, certEpoch: 7, notAfter: 1_820_000_000)
            #expect(g.bundle.name == "Eu")
            #expect(g.bundle.hardwareMode == mode)
            #expect((g.bundle.kemQuantumHW != nil) == (mode == .hardware))
            #expect(g.bundle.certEpoch == 7)
            #expect(g.cert.count == 3373)
            #expect(g.bundle.certificate == g.cert)
            #expect(CertificateChain().validate(g.bundle, fixedRoot: g.bundle.identityRoot, now: now) == .valid)
        }
    }

    @Test("assemble usa só públicas — a raiz certifica as opKeys daquelas públicas (reuso real)")
    func assembleUsesOnlyPublics() throws {
        let r = try gen.generateRoot()
        let op = try gen.generateSoftwareOperationKeys(includeHW: false)
        let (bundle, cert) = try gen.assemble(root: r.root, fixedRoot: r.publicKey, opPublicKeys: op.publicKeys,
                                              name: "Bia", hardwareMode: .software, certEpoch: 3, notAfter: 1_820_000_000)
        #expect(bundle.certificate == cert)
        #expect(bundle.identityRoot.mldsa.rawRepresentation == r.publicKey.mldsa.rawRepresentation)
        #expect(CertificateChain().validate(bundle, fixedRoot: r.publicKey, now: now) == .valid)
    }

    @Test("seeds da raiz são buffer próprio — scrubSeeds zera sem corromper a raiz (≠ aliasing 8a)")
    func seedsAreScrubSafe() throws {
        var g = try gen.generate(name: "Eu", hardwareMode: .software, certEpoch: 1, notAfter: 1_820_000_000)
        let rootPubBefore = g.root.publicKey
        g.scrubSeeds()
        #expect(g.rootMldsaSeed.allSatisfy { $0 == 0 } && g.rootEdSeed.allSatisfy { $0 == 0 })
        #expect(g.root.publicKey == rootPubBefore)   // a raiz já construída fica intacta
    }

    @Test("CSPRNG falha → o erro único da entropia (falha FECHADA §8.3/§8.5) — seed toda-zero NUNCA vira chave")
    func entropyFailureClosesShut() {
        // O SecRandomCopyBytes real não falha sob demanda → injeta o gerador que falha. O caminho fail-open (achado #1 da
        // auditoria 09/06) devolveria o buffer zerado como seed da raiz composite; desde a G4 r23 (KC1) o buffer nem sai.
        let failing = IdentityGenerator(random: .failing)
        #expect(throws: SecureRandomError.entropyUnavailable) { _ = try failing.generateRoot() }
        #expect(throws: SecureRandomError.entropyUnavailable) {
            _ = try failing.generate(name: "Eu", hardwareMode: .software, certEpoch: 1, notAfter: 1_820_000_000)
        }
    }
}
