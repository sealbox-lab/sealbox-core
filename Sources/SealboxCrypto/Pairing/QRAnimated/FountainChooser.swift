import Foundation

/// A DERIVAÇÃO determinística do subconjunto de chunks de uma MISTURA fountain (§9, construção
/// BC-UR bcr-2020-005): PRNG `splitmix64` semeado com `(crc << 32) | seq`; grau pela distribuição
/// HARMÔNICA (`P(d) ∝ 1/d` — a do BC-UR); índices pelos primeiros `d` de um Fisher–Yates com o
/// MESMO PRNG. É WIRE (emissor e leitor derivam o MESMO conjunto só do header) — valores estáveis,
/// KATs obrigatórios; nunca trocar o PRNG/distribuição sem versionar o formato.
enum FountainChooser {
    /// splitmix64 (Steele et al., domínio público) — 5 linhas, integer-only, KAT-ável.
    struct SplitMix64 {
        private var state: UInt64
        init(seed: UInt64) { state = seed }
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
        /// Uniforme em [0, bound) por rejeição (sem módulo enviesado).
        mutating func next(upperBound bound: UInt64) -> UInt64 {
            let threshold = (0 &- bound) % bound
            while true {
                let r = next()
                if r >= threshold { return r % bound }
            }
        }
    }

    /// O subconjunto (1-based) da mistura `seq` (chamar SÓ com `seq > total`): determinístico.
    static func fragments(seq: Int, total: Int, crc: UInt32) -> Set<Int> {
        var rng = SplitMix64(seed: (UInt64(crc) << 32) | UInt64(UInt32(seq)))
        // Grau pela harmônica: u uniforme em [0, H(N)); d = menor prefixo Σ1/i que o cobre.
        let harmonic = (1...total).reduce(0.0) { $0 + 1.0 / Double($1) }
        let u = Double(rng.next() >> 11) * (0x1.0p-53) * harmonic   // 53 bits → [0,1) exato
        var acc = 0.0
        var degree = total
        for d in 1...total {
            acc += 1.0 / Double(d)
            if u < acc { degree = d; break }
        }
        // Fisher–Yates parcial: os primeiros `degree` de um shuffle de 1..N com o MESMO PRNG.
        var indices = Array(1...total)
        for i in 0..<degree {
            let j = i + Int(rng.next(upperBound: UInt64(indices.count - i)))
            indices.swapAt(i, j)
        }
        return Set(indices.prefix(degree))
    }
}
