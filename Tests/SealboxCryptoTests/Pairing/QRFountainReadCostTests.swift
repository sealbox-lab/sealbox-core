import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O CUSTO de leitura do ciclo fountain (§9), medido com o encoder e o decoder REAIS: quantos frames o emissor exibe até o
/// leitor completar, em função de ONDE no ciclo a leitura começa (a fase) e da PERDA por frame exibido (a câmera não pega
/// todos). É o modelo que decide o desenho do ciclo — a régua do "leitor no limite" (18/09): o que a tela do QR custa ao
/// usuário é `frames exibidos ÷ fps`, e é este número, em unidades de N, que qualquer mudança de desenho tem de baixar.
/// Os valores afirmados são os MEDIDOS em 18/09 (PRNG determinístico: a mesma conta dá o mesmo número) e ficam registrados
/// na spec `implementacao/leitor-qr-maximo.md` (seção "Execução 18/09").
@Suite("QR fountain — o custo de leitura por fase e por perda (§9, leitor no limite)")
struct QRFountainReadCostTests {
    /// Um wire opaco de `n` chunks cheios de `chunkSize` bytes (o conteúdo não importa ao fountain).
    private func wire(chunks n: Int, chunkSize: Int) -> Data {
        var rng = FountainChooser.SplitMix64(seed: 0xC0FFEE ^ UInt64(n))
        return Data((0..<(n * chunkSize)).map { _ in UInt8(truncatingIfNeeded: rng.next()) })
    }

    /// O leitor vê o ciclo a partir de `phase` e perde cada frame exibido com probabilidade `loss` (PRNG determinístico);
    /// devolve quantos frames foram EXIBIDOS até completar (teto: 40 ciclos ⇒ 0 = não completou).
    private func framesToComplete(cycle: [Data], phase: Int, loss: Double, seed: UInt64) -> Int {
        let decoder = QRAnimatedDecoder()
        var rng = FountainChooser.SplitMix64(seed: seed)
        for i in 0..<(40 * cycle.count) {
            let shown = cycle[(phase + i) % cycle.count]
            let u = Double(rng.next() >> 11) * (0x1.0p-53)
            if u >= loss { decoder.accept(shown) }
            if decoder.state == .complete { return i + 1 }
        }
        return 0
    }

    /// Média de frames exibidos sobre TODAS as fases do ciclo (e `seeds` sorteios da perda), em unidades de N.
    private func meanCost(cycle: [Data], n: Int, loss: Double, seeds: Int, stride: Int = 1) -> Double {
        var total = 0.0, runs = 0.0
        for phase in Swift.stride(from: 0, to: cycle.count, by: stride) {
            for s in 0..<seeds {
                let f = framesToComplete(cycle: cycle, phase: phase, loss: loss, seed: 0x5EED &+ UInt64(s) &* 7919 &+ UInt64(phase))
                precondition(f > 0, "não completou")
                total += Double(f); runs += 1
            }
        }
        return total / runs / Double(n)
    }

    @Test("o caso perfeito — leitura a partir do começo do ciclo, sem perda: exatamente N frames (a volta sistemática), para N de 9 a 74")
    func perfectCaseIsExactlyN() throws {
        for n in [9, 22, 36, 74] {
            let cycle = try QRAnimatedEncoder(chunkSize: 300).frames(for: wire(chunks: n, chunkSize: 300))
            #expect(cycle.count == 2 * n)
            #expect(framesToComplete(cycle: cycle, phase: 0, loss: 0, seed: 1) == n, "N = \(n)")
        }
    }

    @Test("a fase custa — começando em qualquer ponto do ciclo 2N (sistemática + misturas harmônicas), sem perda, a média fica entre 1,2 N e 1,4 N (medido 18/09: 1,22 N para N = 22; 1,38 N para N = 74): é o preço de cair no meio das misturas")
    func randomPhaseCostsAThirdWithoutLoss() throws {
        for (n, expected) in [(22, 1.22), (74, 1.38)] {
            let cycle = try QRAnimatedEncoder(chunkSize: 300).frames(for: wire(chunks: n, chunkSize: 300))
            let cost = meanCost(cycle: cycle, n: n, loss: 0, seeds: 1)
            #expect(abs(cost - expected) < 0.02, "N = \(n): \(cost)")
        }
    }

    @Test("a perda custa — com 15% dos frames exibidos perdidos pela câmera a média sobe para ~1,5–1,6 N (medido 18/09: 1,52 N para N = 22; 1,62 N para N = 74 — os 8 s de 74 quadros medidos no aparelho em 18/09 são 120 frames = 1,62 N); e o ciclo SÓ sistemático, sem misturas, é pior com perda (2,07 N e 2,78 N): as misturas pagam o que custam")
    func lossCostsAndMixesEarnTheirKeep() throws {
        for (n, expected, systematicOnly) in [(22, 1.52, 2.07), (74, 1.62, 2.78)] {
            let cycle = try QRAnimatedEncoder(chunkSize: 300).frames(for: wire(chunks: n, chunkSize: 300))
            let cost = meanCost(cycle: cycle, n: n, loss: 0.15, seeds: 3, stride: 3)
            #expect(abs(cost - expected) < 0.01, "N = \(n): \(cost)")
            let bare = meanCost(cycle: Array(cycle.prefix(n)), n: n, loss: 0.15, seeds: 3, stride: 3)
            #expect(abs(bare - systematicOnly) < 0.01 && bare > cost, "N = \(n): só sistemática \(bare)")
        }
    }
}
