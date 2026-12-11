import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §9 fountain — a derivação do subconjunto é WIRE (emissor e leitor derivam o MESMO conjunto do
/// header): KATs cravam o determinismo; propriedades cravam a distribuição.
@Suite("FountainChooser — a derivação determinística das misturas (§9)")
struct FountainChooserTests {
    @Test("determinismo: mesma (seq, N, crc) → o MESMO subconjunto, sempre")
    func deterministic() {
        let a = FountainChooser.fragments(seq: 31, total: 30, crc: 0xebe6_c6e6)
        for _ in 0..<10 {
            #expect(FountainChooser.fragments(seq: 31, total: 30, crc: 0xebe6_c6e6) == a)
        }
    }

    @Test("KAT do splitmix64 (vetores públicos do algoritmo: seed 1234567 → sequência conhecida)")
    func splitmixKAT() {
        var rng = FountainChooser.SplitMix64(seed: 1_234_567)
        // Os 3 primeiros do vetor de referência do splitmix64 (Vigna):
        #expect(rng.next() == 6_457_827_717_110_365_317)
        #expect(rng.next() == 3_203_168_211_198_807_973)
        #expect(rng.next() == 9_817_491_932_198_370_423)
    }

    @Test("propriedades: grau ∈ 1..N; índices ∈ 1..N; muda com seq E com crc")
    func properties() {
        for seq in 31...90 {
            let set = FountainChooser.fragments(seq: seq, total: 30, crc: 0xDEAD_BEEF)
            #expect(!set.isEmpty && set.count <= 30)
            #expect(set.allSatisfy { (1...30).contains($0) })
        }
        let a = FountainChooser.fragments(seq: 40, total: 30, crc: 1)
        let b = FountainChooser.fragments(seq: 41, total: 30, crc: 1)
        let c = FountainChooser.fragments(seq: 40, total: 30, crc: 2)
        #expect(a != b || a != c)   // sementes distintas divergem (choque duplo seria colisão brutal)
    }

    @Test("distribuição harmônica: grau 1 é o mais comum (P≈1/H(N)≈25% p/ N=30 — sanity, ±10pt)")
    func harmonicSanity() {
        var degreeOne = 0
        let runs = 2000
        for seq in 31..<(31 + runs) {
            if FountainChooser.fragments(seq: seq, total: 30, crc: 0xABCD_1234).count == 1 { degreeOne += 1 }
        }
        let share = Double(degreeOne) / Double(runs)
        #expect(share > 0.15 && share < 0.35)
    }

    @Test("distribuição harmônica completa: cada grau dentro de 3σ de 1/(d·H(N)) — 2000 seqs fixos (24-T0093)")
    func harmonicFullDistribution() {
        let total = 30
        let runs = 2000
        let h = (1...total).reduce(0.0) { $0 + 1.0 / Double($1) }   // H(30), pela fórmula (nunca lido da produção)
        var freq: [Int: Int] = [:]
        for seq in 31..<(31 + runs) {
            freq[FountainChooser.fragments(seq: seq, total: total, crc: 0xABCD_1234).count, default: 0] += 1
        }
        for d in 1...total {
            let p = 1.0 / (Double(d) * h)                    // P(d) = 1/(d·H(N))
            let sigma = sqrt(p * (1.0 - p) / Double(runs))
            let obs = Double(freq[d, default: 0]) / Double(runs)
            #expect(abs(obs - p) < 3 * sigma, "grau \(d): obs \(obs) fora de 3σ de \(p) (σ=\(sigma))")
        }
    }
}
