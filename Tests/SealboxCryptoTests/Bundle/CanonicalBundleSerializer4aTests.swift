import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 4a — `encodeIdentity` + `operationKeys` (consumidores do LP, agora em `LengthPrefix`).
/// Determinismo + `compositeGen` prefixado + tamanhos §8. (A injetividade/formato do LP vivem em
/// `LengthPrefixTests`, junto do dono.)
@Suite("CanonicalBundleSerializer 4a — encodeIdentity / operationKeys")
struct CanonicalBundleSerializer4aTests {
    let s = CanonicalBundleSerializer()

    @Test("encodeIdentity: compositeGen 0x01 prefixado, determinístico, tamanho LP(1)+LP(1952)+LP(32)")
    func encodeIdentity() throws {
        let root = try TestFixtures.makeRoot()
        let e1 = s.encodeIdentity(root)
        #expect(e1 == s.encodeIdentity(root))                          // determinístico
        #expect(e1.prefix(5) == Data([0x00, 0x00, 0x00, 0x01, 0x01]))  // LP(compositeGen = 0x01)
        #expect(e1.count == (4 + 1) + (4 + 1952) + (4 + 32))           // 1997
    }

    @Test("operationKeys: cada campo byte-à-byte à chave pública correspondente, ordem canônica §8 (pega a troca das 2 chaves de 32B)")
    func operationKeys() throws {
        // Ordem canônica §8 (criptografia.md, linhas 504-505): P256 → Curve25519 → XWing → Ed25519 → MLDSA65,
        // [kemQuantumHW só no Hardware]. Cada campo é `LengthPrefix.lp` (4B BE do comprimento + conteúdo),
        // e o conteúdo é a própria chave pública (com `compressedRepresentation` no P256, `rawRepresentation`
        // nas demais — o mesmo que o serializer emite, via `PublicKey.rawRepresentation`).
        // Comparar BYTE-A-BYTE cada campo pega qualquer troca das chaves 32B (Curve25519 KEM ↔ Ed25519),
        // que a checagem de comprimento sozinha não via.
        for (bundle, hasHW) in [
            (try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false), false),
            (try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true), true),
        ] {
            #expect(s.operationKeys(bundle) == s.operationKeys(bundle))  // determinístico
            let got = fieldContents(s.operationKeys(bundle))
            var expected: [Data] = [
                bundle.kemClassic.compressedRepresentation,  // P256 (33B, SEC1)
                bundle.kemCompact.rawRepresentation,         // Curve25519 KEM (32B)
                bundle.kemQuantum.rawRepresentation,         // XWing (1216B)
                bundle.signClassic.rawRepresentation,        // Ed25519 (32B)
                bundle.signQuantum.rawRepresentation,        // MLDSA65 (1952B)
            ]
            if hasHW { expected.append(bundle.kemQuantumHW!.rawRepresentation) }  // MLKEM768 (1184B)
            #expect(got.count == expected.count)
            for i in 0..<got.count {
                #expect(got[i] == expected[i], "campo \(i) diverge: ordem ou chave errada")
            }
        }
    }

    /// Conteúdo (bytes da chave) de cada campo `LengthPrefix.lp` de `operationKeys`, na ordem
    /// entregada. Cada campo é `LengthPrefix.lp` (4B BE do comprimento + o conteúdo). A ordem é
    /// §8 (criptografia.md, linhas 504-505); a sequência exata de bytes é a impressão digital dela.
    private func fieldContents(_ data: Data) -> [Data] {
        let b = [UInt8](data)
        var out: [Data] = []
        var i = 0
        while i < b.count {
            guard i + 4 <= b.count else { break }
            let len = (Int(b[i]) << 24) | (Int(b[i + 1]) << 16) | (Int(b[i + 2]) << 8) | Int(b[i + 3])
            guard len >= 0, i + 4 + len <= b.count else { break }
            out.append(Data(b[i + 4 ..< i + 4 + len]))
            i += 4 + len
        }
        return out
    }
}
