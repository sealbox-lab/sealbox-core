import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O filtro da captura do áudio selado (TASK-129, Q1): a passa-alta de 2ª ordem a 90 Hz (`VoiceHighPass`, na taxa do codec, antes do codificador). O árbitro NÃO é um vetor externo: é a PROPRIEDADE
/// medida (a resposta a senos, como o `respostaAosSenos` do `SampleRateConverterTests`) contra um segundo cálculo independente (a derivação do Butterworth
/// pela bilinear com `K = tan(π·f0/fs)`, que o código não usa) e as propriedades exatas do desenho (blocos, estado por gravação, zeragem).
/// **O que isto NÃO prova:** o ganho percebido (a voz mais limpa) só se mede ouvindo no iPhone; aqui se prova que o filtro faz o que o
/// desenho diz, com a voz na banda passando e o rumble saindo.
@Suite("VoiceHighPass — passa-alta a 90 Hz (resposta a senos, referência independente, blocos, estado, zeragem)")
struct VoiceFiltersTests {
    static let rate = 8_000

    // MARK: apoio

    static func tone(_ freq: Int, amplitude: Double, seconds: Int = 2, rate: Int = rate) -> [Int16] {
        (0..<(rate * seconds)).map { Int16((amplitude * sin(2 * Double.pi * Double(freq) * Double($0) / Double(rate))).rounded()) }
    }

    /// Passa `input` por um filtro NOVO, em blocos de `chunk` amostras (0 = o sinal inteiro de uma vez).
    static func filtered(_ input: [Int16], chunk: Int = 0) throws -> [Int16] {
        let filter = try VoiceHighPass(sampleRate: rate)
        var out = input
        let step = chunk == 0 ? max(1, input.count) : chunk
        var at = 0
        while at < out.count {
            let n = min(step, out.count - at)
            out[at..<(at + n)].withUnsafeMutableBufferPointer { filter.process($0) }
            at += n
        }
        return out
    }

    /// A amplitude do seno de `freq` Hz no último segundo de `x` (DFT de uma frequência só; um número inteiro de períodos).
    static func amplitude(_ x: [Int16], freq: Int) -> Double {
        let n = rate, start = x.count - n
        var re = 0.0, im = 0.0
        for i in 0..<n {
            let angle = 2 * Double.pi * Double(freq) * Double(i) / Double(rate)
            re += Double(x[start + i]) * cos(angle)
            im -= Double(x[start + i]) * sin(angle)
        }
        return 2 * (re * re + im * im).squareRoot() / Double(n)
    }

    static func gainDb(_ output: [Int16], freq: Int, amplitude input: Double) -> Double { 20 * log10(amplitude(output, freq: freq) / input) }

    /// A resposta do Butterworth analógico de 2ª ordem, passa-alta: `|H| = 1 / √(1 + (f0/f)⁴)`.
    static func butterworthDb(_ freq: Int) -> Double { -10 * log10(1 + pow(VoiceHighPass.cutoffHz / Double(freq), 4)) }

    /// A referência INDEPENDENTE: o mesmo Butterworth de 2ª ordem pela bilinear com `K = tan(π·f0/fs)` (`H(s) = s²/(s² + √2·s + 1)`, `s = (1/K)(1 − z⁻¹)/(1 + z⁻¹)`),
    /// na forma direta I e em `Double`, sem o arredondamento do `Int16` até a saída. O código usa as fórmulas do cookbook do RBJ (outra derivação).
    static func reference(_ x: [Int16]) -> [Double] {
        let k = tan(Double.pi * VoiceHighPass.cutoffHz / Double(rate))
        let d = 1 + 2.0.squareRoot() * k + k * k
        let b0 = 1 / d, b1 = -2 / d, b2 = 1 / d
        let a1 = (2 * k * k - 2) / d, a2 = (1 - 2.0.squareRoot() * k + k * k) / d
        var x1 = 0.0, x2 = 0.0, y1 = 0.0, y2 = 0.0
        return x.map { sample in
            let x0 = Double(sample)
            let y0 = b0 * x0 + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
            x2 = x1; x1 = x0; y2 = y1; y1 = y0
            return y0
        }
    }

    /// Um sinal de voz sintético e repetível: três tons + um ruído congruencial (sem `random`, para o resultado não variar entre rodadas).
    static func speechLike(count: Int, peak: Double) -> [Int16] {
        var state: UInt32 = 12_345
        return (0..<count).map { i in
            state = state &* 1_664_525 &+ 1_013_904_223
            let noise = Double(Int32(bitPattern: state)) / Double(Int32.max)
            let t = Double(i) / Double(rate)
            let value = 0.5 * sin(2 * Double.pi * 140 * t) + 0.3 * sin(2 * Double.pi * 1_200 * t) + 0.15 * sin(2 * Double.pi * 3_100 * t) + 0.05 * noise
            return Int16((peak * value).rounded())
        }
    }

    // MARK: a passa-alta — o árbitro medido

    @Test("a resposta a senos: 30 Hz cai ≥ 12 dB; 200 Hz perde ≤ 1 dB; de 300 a 3 400 Hz perde ≤ 0,5 dB; em 90 Hz é -3 dB (o corte do Butterworth)")
    func respostaAosSenos() throws {
        let amplitude = 8_000.0
        for freq in [30, 200] + [300, 500, 1_000, 2_000, 3_000, 3_400] {
            let out = try Self.filtered(Self.tone(freq, amplitude: amplitude))
            let gain = Self.gainDb(out, freq: freq, amplitude: amplitude)
            let nome = "\(freq) Hz: \(gain) dB"
            if freq == 30 { #expect(gain <= -12, "\(nome)") }
            if freq == 200 { #expect(gain >= -1, "\(nome)") }
            if freq >= 300 { #expect(abs(gain) <= 0.5, "\(nome)") }
        }
        let corner = Self.gainDb(try Self.filtered(Self.tone(90, amplitude: amplitude)), freq: 90, amplitude: amplitude)
        #expect(abs(corner - -3.0103) <= 0.15, "90 Hz: \(corner) dB (o Butterworth dá -3,01 dB no corte)")
    }

    @Test("a resposta segue o Butterworth analógico de 2ª ordem (± 0,3 dB, de 30 a 400 Hz): o filtro certo, não só um que passa nos limites")
    func acompanhaOButterworth() throws {
        let amplitude = 8_000.0
        for freq in [30, 45, 60, 90, 120, 150, 200, 300, 400] {
            let gain = Self.gainDb(try Self.filtered(Self.tone(freq, amplitude: amplitude)), freq: freq, amplitude: amplitude)
            #expect(abs(gain - Self.butterworthDb(freq)) <= 0.3, "\(freq) Hz: meu \(gain) dB, o Butterworth \(Self.butterworthDb(freq)) dB")
        }
    }

    @Test("o DC sai (≥ 20 dB): um sinal com offset volta com o nível médio perto de zero, e o tom de voz em cima dele passa")
    func tiraODC() throws {
        let offset = 8_000.0
        let dc = try Self.filtered([Int16](repeating: Int16(offset), count: Self.rate * 2))
        let mean = dc[Self.rate...].reduce(0.0) { $0 + Double($1) } / Double(Self.rate)
        #expect(abs(mean) <= offset / 10, "nível médio \(mean) de um offset de \(offset): atenuação menor que 20 dB")
        let voice = Self.tone(1_000, amplitude: 3_000).map { Int16(Int($0) + Int(offset)) }
        let out = try Self.filtered(voice)
        let meanVoice = out[Self.rate...].reduce(0.0) { $0 + Double($1) } / Double(Self.rate)
        #expect(abs(meanVoice) <= offset / 10, "o offset por baixo do tom ficou: \(meanVoice)")
        #expect(abs(Self.gainDb(out, freq: 1_000, amplitude: 3_000)) <= 0.5)
    }

    @Test("sem estouro: o seno e a onda quadrada de fundo de escala saem dentro do Int16 e iguais à referência independente (± 1)")
    func fundoDeEscala() throws {
        var signals: [[Int16]] = [200, 300, 1_000, 3_400].map { Self.tone($0, amplitude: 32_767, seconds: 1) }
        signals.append((0..<4_000).map { ($0 / 40) % 2 == 0 ? Int16(32_767) : Int16(-32_767) })     // quadrada de 100 Hz, o pior transiente
        for input in signals {
            let out = try Self.filtered(input)
            let ref = Self.reference(input)
            var worst = 0.0
            for i in input.indices {
                let expected = max(-32_768, min(32_767, ref[i]))
                worst = max(worst, abs(Double(out[i]) - expected))
            }
            #expect(worst <= 1.0, "a saída difere da referência em \(worst) amostras de Int16 (o grampo é o único desvio permitido)")
        }
    }

    @Test("os coeficientes contra a referência independente: um sinal de voz sintético sai igual a ± 1 amostra em todas as amostras")
    func contraAReferencia() throws {
        let input = Self.speechLike(count: Self.rate * 2, peak: 20_000)
        let out = try Self.filtered(input)
        let ref = Self.reference(input)
        var worst = 0.0
        for i in input.indices { worst = max(worst, abs(Double(out[i]) - ref[i].rounded())) }
        #expect(worst <= 1.0, "diferença máxima \(worst) amostras")
    }

    @Test("as fórmulas do cookbook e a bilinear independente dão os MESMOS coeficientes (1e-12)")
    func coeficientes() throws {
        let filter = try VoiceHighPass(sampleRate: Self.rate)
        let k = tan(Double.pi * VoiceHighPass.cutoffHz / Double(Self.rate))
        let d = 1 + 2.0.squareRoot() * k + k * k
        let expected = [1 / d, -2 / d, 1 / d, (2 * k * k - 2) / d, (1 - 2.0.squareRoot() * k + k * k) / d]
        let mine = [filter.b0, filter.b1, filter.b2, filter.a1, filter.a2]
        for (m, e) in zip(mine, expected) { #expect(abs(m - e) <= 1e-12, "\(m) ≠ \(e)") }
    }

    // MARK: propriedades exatas

    @Test("em blocos de qualquer tamanho = de uma vez, bit a bit (o estado atravessa a borda do bloco)")
    func blocosEquivalem() throws {
        let input = Self.speechLike(count: 10_000, peak: 25_000)
        let whole = try Self.filtered(input)
        for chunk in [1, 7, 480, 2_048, 4_999] { #expect(try Self.filtered(input, chunk: chunk) == whole, "bloco de \(chunk)") }
    }

    @Test("o filtro é NOVO por gravação: dois filtros não dividem estado, e o `scrub` devolve o começo do fluxo")
    func estadoPorGravacao() throws {
        let input = Self.speechLike(count: 2_000, peak: 20_000)
        let alone = try Self.filtered(input)
        let a = try VoiceHighPass(sampleRate: Self.rate), b = try VoiceHighPass(sampleRate: Self.rate)
        var first = input, second = input
        first.withUnsafeMutableBufferPointer { a.process($0) }
        second.withUnsafeMutableBufferPointer { b.process($0) }
        #expect(first == alone && second == alone, "o segundo filtro leu o estado do primeiro")
        a.scrub()
        var again = input
        again.withUnsafeMutableBufferPointer { a.process($0) }
        #expect(again == alone, "depois do `scrub` o filtro não voltou ao começo do fluxo")
    }

    @Test("scrub: o estado que o filtro guarda (as 2 amostras de atraso) é zerado fisicamente, no lugar; o silêncio de entrada dá silêncio")
    func scrubZeraOEstado() throws {
        let filter = try VoiceHighPass(sampleRate: Self.rate)
        var block = Self.tone(700, amplitude: 9_000, seconds: 1)
        block.withUnsafeMutableBufferPointer { filter.process($0) }
        var base: UnsafeRawPointer?
        var size = 0
        filter.withState { buffer in
            base = buffer.baseAddress
            size = buffer.count
            #expect(buffer.contains { $0 != 0 }, "o estado tem de ter amostras para o teste valer")
        }
        let pointer = try #require(base)
        var silence = [Int16](repeating: 0, count: 64)
        silence.withUnsafeMutableBufferPointer { filter.process($0) }
        #expect(silence.contains { $0 != 0 }, "o estado com áudio tem de vazar para a saída do silêncio (o controle de que o próximo teste mede algo)")
        filter.scrub()
        #expect(UnsafeRawBufferPointer(start: pointer, count: size).allSatisfy { $0 == 0 })
        silence = [Int16](repeating: 0, count: 64)
        silence.withUnsafeMutableBufferPointer { filter.process($0) }
        #expect(silence.allSatisfy { $0 == 0 }, "o silêncio depois do `scrub` deve dar silêncio")
    }

    @Test("a taxa tem de comportar o corte: 0, negativa e abaixo do dobro de 90 Hz são recusadas; 8 000 e 48 000 passam")
    func taxasInvalidas() {
        for rate in [0, -8_000, 100, 180] { #expect(throws: VoiceHighPass.Failure.unsupportedRate) { _ = try VoiceHighPass(sampleRate: rate) } }
        #expect((try? VoiceHighPass(sampleRate: 8_000)) != nil)
        #expect((try? VoiceHighPass(sampleRate: 48_000)) != nil)
    }
}
