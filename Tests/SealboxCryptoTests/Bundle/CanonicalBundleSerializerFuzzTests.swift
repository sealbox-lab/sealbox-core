import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// N19 (3ª parte — gate de merge §8 L526): fuzz/property-based do decode. Entrada externa hostil
/// (aleatória pura + mutações de um wire válido) tem que satisfazer, SEM exceção:
///   1. o parser **nunca crasha** (sem force-unwrap fora de bounds, sem overflow de índice);
///   2. toda falha é **erro tipado** (`BundleDecodeError`) — falha-fechado, nunca erro vazado;
///   3. todo parse bem-sucedido é **canônico** (`canonicalData(decode(w)) == w`) — nenhum wire
///      não-canônico aceito, nenhuma ambiguidade (≤ 1 interpretação válida por entrada).
/// Complementa a injetividade do encode (4a, N19 1ª parte) e o round-trip por re-encode (4c, 2ª).
@Suite("CanonicalBundleSerializer — N19 fuzz do decode (gate de merge §8)")
struct CanonicalBundleSerializerFuzzTests {

    // SplitMix64 (PRNG seeded do fuzz) extraído p/ Tests/Support/SplitMix64.swift — 2º consumidor: SBX1Codec.
    private func hex(_ a: [UInt8], _ i: Int) -> String { i < a.count ? String(format: "0x%02x", a[i]) : "—" }

    @Test("fuzz: entradas hostis → zero crash, sempre erro tipado, parse válido ⟹ canônico")
    func fuzzNeverCrashesAlwaysTyped() throws {
        let s = CanonicalBundleSerializer()
        var rng = SplitMix64(state: 0x5EA1_B0C5_2026_0608)
        let valid = [UInt8](s.canonicalData(try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true)))

        var inputs: [Data] = [Data(), Data([0x53]), Data("SBXB".utf8), Data(valid.prefix(18))]
        for _ in 0..<3000 {
            if Bool.random(using: &rng) {
                let n = Int.random(in: 0...320, using: &rng)
                inputs.append(Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }))
            } else {
                var bytes = valid
                for _ in 0..<Int.random(in: 1...10, using: &rng) {
                    bytes[Int.random(in: 0..<bytes.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
                }
                inputs.append(Data(bytes))
            }
        }

        var nonCanonical = 0
        var samples: [String] = []
        for data in inputs {
            do {
                let decoded = try s.decode(data)
                let re = [UInt8](s.canonicalData(decoded))
                let d = [UInt8](data)
                if re != d {
                    nonCanonical += 1
                    if samples.count < 6 {
                        let off = (0..<min(re.count, d.count)).first(where: { re[$0] != d[$0] }) ?? min(re.count, d.count)
                        var flips: [Int] = []
                        if d.count == valid.count { for i in 0..<d.count where d[i] != valid[i] { flips.append(i) } }
                        samples.append("@\(off) wire=\(hex(d, off)) re=\(hex(re, off)) sizes(w=\(d.count),r=\(re.count)) flips=\(flips)")
                    }
                }
            } catch is BundleDecodeError {
                // esperado: falha-fechado com erro tipado
            } catch {
                Issue.record("decode lançou erro NÃO-tipado (\(type(of: error))): \(error)")
            }
        }
        if nonCanonical > 0 {
            Issue.record("\(nonCanonical) wire(s) não-canônico(s) aceito(s). Amostras: \(samples.joined(separator: " || "))")
        }
    }
}
