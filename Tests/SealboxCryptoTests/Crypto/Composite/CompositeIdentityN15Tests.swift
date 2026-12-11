import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6b.1 — N15: KAT da composite Ed25519+ML-DSA-65 (§5.6) contra o vetor oficial do WG
/// `id-MLDSA65-Ed25519-SHA512`. Origem: `lamps-wg/draft-composite-sigs`, `src/testvectors_wrapped.json`,
/// commit `f3726da` (pinado + sha256 no `_source` do JSON). A composite é HEDGED (componentes medidos
/// no bloco 6) → o KAT é **M' byte-exato + CompositeVerify(vetor)→true + WNS tampers AND-estrito**,
/// NÃO sign byte-equal. O `verifyOfficial` é a prova byte-exata real do M' (a assinatura oficial só
/// verifica se o nosso M' bate o do gerador do WG).
@Suite("Composite Ed25519+ML-DSA — N15 KAT (draft-composite-sigs)")
struct CompositeIdentityN15Tests {

    struct Vector: Decodable { let m, ctx, pk, sk, s, sWithContext: String }
    static let v: Vector = {
        let url = Bundle.module.url(forResource: "composite_mldsa65_ed25519", withExtension: "json")!
        return try! JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
    }()
    static func b64(_ s: String) -> Data { Data(base64Encoded: s)! }

    let verifier = CompositeIdentityVerifying()

    @Test("Prefix/Label byte-exatos (ASCII, não OID DER) + tamanhos do vetor = §5.6")
    func constantsAndSizes() {
        let r = CompositeRecipe.recipes[0x01]!
        #expect(r.prefix == Data("CompositeAlgorithmSignatures2025".utf8))
        #expect(r.prefix.map { String(format: "%02x", $0) }.joined()
                == "436f6d706f73697465416c676f726974686d5369676e61747572657332303235")
        #expect(r.label == Data("COMPSIG-MLDSA65-Ed25519-SHA512".utf8))
        #expect(Self.b64(Self.v.pk).count == 1984)
        #expect(Self.b64(Self.v.s).count == 3373)
        #expect(Self.b64(Self.v.sWithContext).count == 3373)
        #expect(Self.b64(Self.v.sk).count == 64)
    }

    @Test("M' = Prefix||Label||len(ctx)||ctx||SHA512(m) — estrutura, ctx vazio e ctx global")
    func mPrimeStructure() {
        let m = Self.b64(Self.v.m), ctx = Self.b64(Self.v.ctx), r = CompositeRecipe.recipes[0x01]!
        var exp0 = r.prefix; exp0.append(r.label); exp0.append(0x00); exp0.append(Data(SHA512.hash(data: m)))
        #expect(CompositeRecipe.mPrime(message: m, context: Data(), gen: 0x01) == exp0)
        var expC = r.prefix; expC.append(r.label); expC.append(UInt8(ctx.count)); expC.append(ctx)
        expC.append(Data(SHA512.hash(data: m)))
        #expect(CompositeRecipe.mPrime(message: m, context: ctx, gen: 0x01) == expC)
    }

    @Test("CompositeVerify(vetor oficial) == true — s (ctx vazio) e sWithContext (ctx global)")
    func verifyOfficial() {
        let m = Self.b64(Self.v.m), ctx = Self.b64(Self.v.ctx), pk = Self.b64(Self.v.pk)
        #expect(verifier.isValid(Self.b64(Self.v.s), for: m, publicKey: pk))                          // ctx=""
        #expect(verifier.verify(Self.b64(Self.v.sWithContext), for: m, publicKey: pk, context: ctx))  // ctx global
    }

    @Test("WNS AND estrito — só ML-DSA, só Ed25519, ou mensagem adulterada → false")
    func wnsAndStrict() {
        let m = Self.b64(Self.v.m), pk = Self.b64(Self.v.pk), s = [UInt8](Self.b64(Self.v.s))
        #expect(verifier.isValid(Data(s), for: m, publicKey: pk))                     // intacto → true
        var tMldsa = s; tMldsa[10] ^= 0x01                                            // ML-DSA quebrado (só Ed bate)
        #expect(!verifier.isValid(Data(tMldsa), for: m, publicKey: pk))
        var tEd = s; tEd[3350] ^= 0x01                                                // Ed25519 quebrado (só ML-DSA)
        #expect(!verifier.isValid(Data(tEd), for: m, publicKey: pk))
        #expect(!verifier.isValid(Data(s), for: m + Data([0x00]), publicKey: pk))     // mensagem adulterada
    }

    @Test("sk → pk da raiz (mldsaSeed→mldsaPK, edSK→edPK) — confirma o formato da privada (§5.6)")
    func rootKeyGen() throws {
        let sk = Self.b64(Self.v.sk), pk = Self.b64(Self.v.pk)
        let mldsaPK = try MLDSA65.PrivateKey(seedRepresentation: Data(sk.prefix(32)), publicKey: nil).publicKey
        let edPK = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(sk.suffix(32))).publicKey
        #expect(mldsaPK.rawRepresentation == Data(pk.prefix(1952)))
        #expect(edPK.rawRepresentation == Data(pk.suffix(32)))
    }

    @Test("round-trip — sign(chaves frescas) HEDGED → verify true; tamper falha; seeds zeradas (N12)")
    func roundtripFreshKeys() throws {
        var mldsaSeed = try MLDSA65.PrivateKey().seedRepresentation
        var edSeed = Curve25519.Signing.PrivateKey().rawRepresentation
        let mcount = mldsaSeed.count  // guardado ANTES da entrega (18-T0082)
        let ecount = edSeed.count
        let signer = try CompositeIdentitySigning(mldsaSeed: &mldsaSeed, edSeed: &edSeed)
        let pk = signer.publicKey
        let msg = Data("certificar isto".utf8)
        let sig = try signer.sign(msg)
        #expect(sig.count == 3373)
        #expect(verifier.isValid(sig, for: msg, publicKey: pk))
        #expect(!verifier.isValid(sig, for: Data("outro".utf8), publicKey: pk))
        // N12: zerado E count guardado — o mutante que troca secureScrub() por `= Data()`
        // zera o count (0) sem zerar os bytes originais; a checagem de count o pega.
        #expect(mldsaSeed.count == mcount && mldsaSeed.allSatisfy { $0 == 0 })
        #expect(edSeed.count == ecount && edSeed.allSatisfy { $0 == 0 })
    }
}
