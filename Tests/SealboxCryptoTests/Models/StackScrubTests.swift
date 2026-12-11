import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

private struct Planted: Error {}

/// O `StackScrub` (G4, área 1, 28/09): a pilha que uma operação usou, zerada na volta. A sonda (`DeadStackProbe`) lê a pilha morta
/// abaixo de quem mede; o controle prova que ela enxerga (a primeira versão dela deu "zero" com o buffer caído no heap). O resíduo é
/// o `plant` — escrito e lido de volta, para o otimizador não o remover: o par com e sem o apagamento discrimina nas duas
/// configurações (o `verify release` roda esta suíte otimizada). O vazamento de verdade — as cópias do texto curto nos quadros do kit
/// — se mede na fachada (`StackScrubFacadeTests`).
@Suite("StackScrub — a pilha que a operação usou, zerada na volta")
struct StackScrubTests {
    private static let region = 320 * 1024
    /// O bloco do apagamento se reconhece por uma corrida de zeros deste tamanho: o que roda depois do corpo, acima dele (a volta do
    /// valor, a própria sonda), pode reescrever o topo do bloco com dados comuns, nunca o fundo — medido no Release, 28/09.
    static let minimumBlock = 96 * 1024
    private static let pattern = Array("Zr5!Tq8@Pm1#Ub3$".utf8)

    /// A pegada do próprio apagamento abaixo do bloco que ele zera (corpo vazio): os quadros do `memset_s` — e, no build de
    /// depuração, o temporário do `InlineArray(repeating:)` genérico não especializado, do tamanho do bloco e todo escrito com zeros
    /// (medido 28/09; no Release o quadro é o bloco e nada mais).
    static func scrubTail() -> Int {
        let probe = DeadStackProbe()
        probe.fillSentinel(region)
        DeadStackProbe.belowPad { StackScrub.run {} }
        let c = probe.coverage(region, minimumBlock: minimumBlock)
        return c.deepestTouched - c.blockBottom
    }

    @Test("controle: a sonda acha o resíduo deixado num quadro que já voltou")
    func probeSees() {
        let probe = DeadStackProbe()
        probe.fillSentinel(Self.region)
        let sum = DeadStackProbe.belowPad { DeadStackProbe.plant(Self.pattern) }
        #expect(sum > 0)
        #expect(probe.scan(Self.region, for: Self.pattern) > 0, "a sonda não enxerga um resíduo deixado na pilha")
    }

    @Test("sob o StackScrub, o resíduo some; o bloco zerado é contíguo e o corpo não passou dele")
    func scrubsWhatTheBodyUsed() {
        let tail = Self.scrubTail()
        #if !DEBUG
        #expect(tail <= 2048, "no Release o apagamento não usa pilha além do bloco (a pegada foi \(tail) B)")
        #endif
        let probe = DeadStackProbe()
        probe.fillSentinel(Self.region)
        _ = DeadStackProbe.belowPad { StackScrub.run { DeadStackProbe.plant(Self.pattern) } }
        #expect(probe.scan(Self.region, for: Self.pattern) == 0)
        let c = probe.coverage(Self.region, minimumBlock: Self.minimumBlock)
        #expect(c.blockLength >= Self.minimumBlock, "bloco zerado de \(c.blockLength) B")
        #expect(c.deepestTouched < Self.region, "a sonda saturou: tocado até o fim da região (\(Self.region) B), o apagamento passou dela")
        #expect(c.deepestTouched <= c.blockBottom + tail, "tocado até \(c.deepestTouched), além da pegada do apagamento (\(c.blockBottom) + \(tail))")
    }

    @Test("o corpo que lança também tem a pilha zerada, e o erro sobe o mesmo")
    func scrubsOnThrow() {
        let probe = DeadStackProbe()
        probe.fillSentinel(Self.region)
        // o erro se apanha aqui, no quadro de quem mede (o `#expect(throws:)` rodaria a maquinaria dele abaixo deste quadro e
        // escreveria por cima da pilha medida), e o resíduo fica dois calços abaixo do corpo (o runtime do `throw` reescreve os quadros
        // mortos na profundidade do corpo) — sem os dois, o mutante sem o `defer` passava (28/09)
        var threw = false
        do {
            _ = try DeadStackProbe.belowPad {
                try StackScrub.run { () throws -> Int in
                    _ = DeadStackProbe.belowPad { DeadStackProbe.belowPad { DeadStackProbe.plant(Self.pattern) } }
                    throw Planted()
                }
            }
        } catch is Planted {
            threw = true
        } catch {}
        let hits = probe.scan(Self.region, for: Self.pattern)
        #expect(threw)
        #expect(hits == 0)
    }
}
