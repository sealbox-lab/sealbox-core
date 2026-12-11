import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6.2 — KAT da PRIMITIVA ML-DSA-65 (CryptoKit) contra os vetores oficiais **NIST ACVP**
/// (FIPS 204). Origem: `usnistgov/ACVP-Server`, `gen-val/json-files`, **vsId 42** —
/// `ML-DSA-keyGen-FIPS204` **tgId 2** e `ML-DSA-sigVer-FIPS204` **tgId 3**
/// (`signatureInterface=external`, `preHash=pure`, `externalMu=false` → o grupo que casa com o
/// `signature(for:context:)`/`isValidSignature(...,context:)` do CryptoKit).
/// Vetores extraídos verbatim em `Resources/mldsa65_acvp.json` (metadados em `_source`):
///   • **keyGen**: `seed → pk` byte-equal — keyGen é determinístico (a seed é a ξ de 32 B).
///   • **sigVer**: `verify(pk, msg, ctx, sig) == testPassed` — aceita os válidos, rejeita os 4 tipos
///     de modificação (message, z, commitment, hint).
/// `sigGen` é **hedged** (MEDIDO em `MLDSA65SoftwareMessageSigningTests`) → coberto por roundtrip, não KAT.
@Suite("ML-DSA-65 — KAT de vetor NIST ACVP (FIPS 204)")
struct MLDSA65ACVPTests {

    struct Vectors: Decodable {
        struct KeyGen: Decodable { let tcId: Int; let seed: String; let pk: String }
        struct SigVer: Decodable {
            let tcId: Int; let pk: String; let message: String
            let context: String; let signature: String; let testPassed: Bool
        }
        let keyGen: [KeyGen]
        let sigVer: [SigVer]
    }

    static let vectors: Vectors = {
        let url = Bundle.module.url(forResource: "mldsa65_acvp", withExtension: "json")!
        return try! JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }()

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    @Test("keyGen KAT — seed → pk byte-equal (25 casos ML-DSA-65, tgId 2, tcId 26-50)")
    func keyGenKAT() throws {
        #expect(Self.vectors.keyGen.count == 25)
        for v in Self.vectors.keyGen {
            let pk = try MLDSA65.PrivateKey(seedRepresentation: Self.hex(v.seed), publicKey: nil).publicKey
            #expect(pk.rawRepresentation == Self.hex(v.pk), "keyGen tcId \(v.tcId)")
        }
    }

    @Test("sigVer KAT — verify(pk,msg,ctx,sig) == testPassed (15 casos: 3 válidos + 12 inválidos)")
    func sigVerKAT() throws {
        #expect(Self.vectors.sigVer.count == 15)
        for v in Self.vectors.sigVer {
            let pk = try MLDSA65.PublicKey(rawRepresentation: Self.hex(v.pk))
            let ok = pk.isValidSignature(Self.hex(v.signature), for: Self.hex(v.message),
                                         context: Self.hex(v.context))
            #expect(ok == v.testPassed, "sigVer tcId \(v.tcId)")
        }
    }
}
