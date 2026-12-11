import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O conversor de taxa do áudio (hardware ↔ 8 kHz), sem `AVAudioConverter`. O árbitro NÃO é bit a bit (o filtro do ffmpeg é outro): é a PROPRIEDADE
/// medida, com o ffmpeg 8.0.1 como referência externa — a resposta a um seno abaixo e acima da banda (`katTaxa`, gerado por script em
/// `verify/internal/taxa`, nada digitado aqui) — mais as propriedades exatas do nosso desenho (blocos, contagem, bordas, zeragem).
@Suite("SampleRateConverter — hardware ↔ 8 kHz (resposta a senos contra o ffmpeg, blocos, bordas, zeragem)")
struct SampleRateConverterTests {

    // MARK: apoio

    static func sine(_ freq: Int, rate: Int, count: Int) -> [Int16] {
        (0..<count).map { Int16((8000 * sin(2 * Double.pi * Double(freq) * Double($0) / Double(rate))).rounded()) }
    }

    /// Converte `input` em blocos de `chunk` amostras e fecha com o `flush`: devolve tudo o que saiu.
    static func convert(_ input: [Int16], from: Int, to: Int, chunk: Int) throws -> [Int16] {
        let converter = try SampleRateConverter(inputRate: from, outputRate: to)
        var out: [Int16] = []
        var at = 0
        while at < input.count {
            let n = min(chunk, input.count - at)
            var buffer = [Int16](repeating: 0x5A5A, count: converter.outputCount(forInput: n))
            let written = try input[at..<(at + n)].withUnsafeBufferPointer { block in
                try buffer.withUnsafeMutableBufferPointer { try converter.convert(block, into: $0) }
            }
            #expect(written == buffer.count, "convert deve escrever exatamente outputCount")
            out += buffer[0..<written]
            at += n
        }
        var tail = [Int16](repeating: 0x5A5A, count: converter.flushCount)
        let written = try tail.withUnsafeMutableBufferPointer { try converter.flush(into: $0) }
        #expect(written == tail.count)
        return out + tail[0..<written]
    }

    /// A amplitude do seno de `freq` Hz em `x` (DFT de uma frequência só) nos 0,1 s que começam em 0,1 s: um número inteiro de períodos.
    static func amplitude(_ x: [Int16], rate: Int, freq: Int) -> Double {
        let start = rate / 10, n = rate / 10
        var re = 0.0, im = 0.0
        for i in 0..<n {
            let angle = 2 * Double.pi * Double(freq) * Double(i + start) / Double(rate)
            re += Double(x[start + i]) * cos(angle)
            im -= Double(x[start + i]) * sin(angle)
        }
        return 2 * (re * re + im * im).squareRoot() / Double(n)
    }

    static func gainDb(_ x: [Int16], rate: Int, freq: Int) -> Double { 20 * log10(amplitude(x, rate: rate, freq: freq) / 8000) }

    // MARK: o árbitro medido (ffmpeg)

    @Test("a resposta a senos: na banda o ganho acompanha o do ffmpeg; acima dela (alias, imagem) cai abaixo de -54 dB")
    func respostaAosSenos() throws {
        #expect(Self.katTaxa.count >= 60)
        for m in Self.katTaxa {
            let input = Self.sine(m.freq, rate: m.de, count: m.de * 3 / 10)
            let out = try Self.convert(input, from: m.de, to: m.para, chunk: 480)
            let mine = Self.gainDb(out, rate: m.para, freq: m.medida)
            let ref = m.ganhoDb
            let nome = "\(m.de)→\(m.para), \(m.freq) Hz (lido em \(m.medida) Hz): meu \(mine) dB, ffmpeg \(ref) dB"
            let down = m.para < m.de
            let inBand = m.medida == m.freq && m.freq <= 3000
            if inBand {
                #expect(abs(mine - ref) <= 0.5, "\(nome)")
            } else if m.freq == 3400 && m.medida == m.freq {
                #expect(mine >= ref - 3.0 && mine <= ref + 0.5, "\(nome)")
            } else if down && m.freq >= 5000 {
                #expect(mine <= -54, "\(nome)")                       // o alias de um tom de fora da banda (medido: no pior caso, -56,4 dB)
            } else if !down && m.medida != m.freq {
                #expect(mine <= -54, "\(nome)")                       // a imagem de um tom da banda (medido: no pior caso, -60,2 dB)
            }
        }
    }

    // MARK: propriedades exatas

    @Test("o conversor em blocos de qualquer tamanho = o de uma vez, bit a bit (a borda do bloco não perde nem repete amostra)")
    func blocosEquivalem() throws {
        var x: UInt64 = 0x1234_5678_9ABC_DEF1
        for (from, to) in [(44100, 8000), (48000, 8000), (16000, 8000), (8000, 44100), (8000, 48000), (8000, 16000), (22050, 8000)] {
            let input: [Int16] = (0..<(from / 5 + 7)).map { i in   // +7: N·out/in deixa de ser inteiro, e o ⌈⌉ do total se distingue do ⌊⌋
                x ^= x << 13; x ^= x >> 7; x ^= x << 17
                return Int16(truncatingIfNeeded: x >> 50) &+ Self.sine(1000, rate: from, count: 1)[0] &+ Int16(2000 * sin(Double(i) / 7))
            }
            let once = try Self.convert(input, from: from, to: to, chunk: input.count)
            for chunk in [1, 7, 100, 441, 1000] {
                #expect(try Self.convert(input, from: from, to: to, chunk: chunk) == once, "\(from)→\(to), bloco \(chunk)")
            }
            #expect(once.count == (input.count * to + from - 1) / from, "\(from)→\(to): ⌈N·out/in⌉ amostras no total")
        }
    }

    @Test("a mesma taxa devolve a entrada, bit a bit")
    func mesmaTaxaCopia() throws {
        let input = Self.sine(1234, rate: 8000, count: 800)
        #expect(try Self.convert(input, from: 8000, to: 8000, chunk: 64) == input)
    }

    @Test("o ganho em DC é 1 (um nível constante atravessa sem mudar), e o silêncio dá silêncio")
    func dcESilencio() throws {
        for (from, to) in [(48000, 8000), (44100, 8000), (8000, 48000), (8000, 44100)] {
            let dc = try Self.convert([Int16](repeating: 10000, count: from / 5), from: from, to: to, chunk: 333)
            let middle = dc[(dc.count / 4)..<(3 * dc.count / 4)]
            #expect(middle.allSatisfy { abs(Int($0) - 10000) <= 50 }, "\(from)→\(to): DC = \(middle.min()!)…\(middle.max()!)")
            #expect(try Self.convert([Int16](repeating: 0, count: from / 5), from: from, to: to, chunk: 333).allSatisfy { $0 == 0 })
        }
    }

    @Test("o grampo: a onda quadrada de fundo de escala não estoura o Int16")
    func grampo() throws {
        let square: [Int16] = (0..<4000).map { ($0 / 3) % 2 == 0 ? Int16.max : Int16.min }
        for (from, to) in [(8000, 48000), (48000, 8000)] {
            #expect(try Self.convert(square, from: from, to: to, chunk: 500).count > 0)
        }
    }

    @Test("a contagem de saída é exata e conhecida antes; buffer menor ⇒ erro sem consumir nada")
    func contagem() throws {
        let converter = try SampleRateConverter(inputRate: 44100, outputRate: 8000)
        let block = Self.sine(500, rate: 44100, count: 1000)
        var small = [Int16](repeating: 0, count: max(0, converter.outputCount(forInput: 1000) - 1))
        #expect(throws: SampleRateConverter.Failure.outputBufferTooSmall) {
            try block.withUnsafeBufferPointer { b in try small.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
        }
        // a recusa não consumiu: o resultado depois dela é o do conversor novo
        var good = [Int16](repeating: 0, count: converter.outputCount(forInput: 1000))
        let n = try block.withUnsafeBufferPointer { b in try good.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
        let fresh = try Self.convert(block, from: 44100, to: 8000, chunk: 1000)
        #expect(Array(good[0..<n]) == Array(fresh[0..<n]))
    }

    @Test("o rabo depois de um bloco é conhecido antes dele: `flushCount(afterInput:)` = o `flushCount` depois do `convert` (TASK-129 Q2b: o teto do gravador o reserva)")
    func raboAntesDoBloco() throws {
        for (from, to) in [(48_000, 8_000), (44_100, 8_000), (8_000, 8_000), (8_000, 48_000)] {
            let converter = try SampleRateConverter(inputRate: from, outputRate: to)
            let input = Self.sine(500, rate: from, count: 3_000)
            var at = 0
            for n in [1, 7, 100, 341, 1_000, 1_551] {
                let announced = converter.flushCount(afterInput: n)
                var buffer = [Int16](repeating: 0, count: converter.outputCount(forInput: n))
                _ = try input[at..<(at + n)].withUnsafeBufferPointer { b in try buffer.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
                #expect(announced == converter.flushCount, "\(from) → \(to), bloco de \(n): anunciado \(announced), depois \(converter.flushCount)")
                at += n
            }
        }
    }

    @Test("taxas fora de 1…384000 Hz são recusadas")
    func taxasInvalidas() {
        for (from, to) in [(0, 8000), (8000, 0), (-1, 8000), (8000, 384_001), (384_001, 8000)] {
            #expect(throws: SampleRateConverter.Failure.unsupportedRate) { _ = try SampleRateConverter(inputRate: from, outputRate: to) }
        }
    }

    // MARK: AT48-02 — os pares da taxa do codec (24 kHz), nos dois sentidos

    /// A taxa do codec sai da configuração vigente; a do hardware é a outra ponta do par: hardware → codec na captura (`VoiceCaptureConverter`), codec → hardware
    /// na reprodução (`AudioClipPlayer`). Com a mesma taxa dos dois lados o conversor é a identidade.
    static let codecRate: Int = SealedAudioCodec.current.sampleRate
    static let codecPairs: [(from: Int, to: Int)] = [16_000, 44_100, 48_000].flatMap { [(from: $0, to: codecRate), (from: codecRate, to: $0)] }

    /// Bugs plantados, um por vez: o `ceilDiv` virar `⌊a/b⌋` ⇒ `✘` no total; o `consumed += input.count` virar uma atribuição, ou o `remember` sair ⇒ `✘` nos blocos.
    @Test("AT48-02 — a taxa do codec, nos dois sentidos: a contagem anunciada pelo conversor (o bloco e o rabo) é ⌈N·saída/entrada⌉ e é a que sai, em blocos de qualquer tamanho e com o mesmo conteúdo; o nível constante atravessa sem mudar")
    func codecRateBothWays() throws {
        for (from, to) in Self.codecPairs {
            let input: [Int16] = Self.sine(1_000, rate: from, count: from / 5 + 7)   // +7, como em `blocosEquivalem`
            let total: Int = (input.count * to + from - 1) / from
            let fresh = try SampleRateConverter(inputRate: from, outputRate: to)
            #expect(fresh.outputCount(forInput: input.count) + fresh.flushCount(afterInput: input.count) == total, "\(from)→\(to): a contagem anunciada não é a da razão das taxas")
            let once: [Int16] = try Self.convert(input, from: from, to: to, chunk: input.count)
            #expect(once.count == total, "\(from)→\(to): saíram \(once.count) quadros, esperados \(total)")
            for chunk in [1, 7, 480, 1_024] {
                #expect(try Self.convert(input, from: from, to: to, chunk: chunk) == once, "\(from)→\(to), bloco \(chunk)")
            }
            let dc: [Int16] = try Self.convert([Int16](repeating: 10_000, count: from / 5), from: from, to: to, chunk: 333)
            let middle: ArraySlice<Int16> = dc[(dc.count / 4)..<(3 * dc.count / 4)]
            #expect(!middle.isEmpty && middle.allSatisfy { abs(Int($0) - 10_000) <= 50 }, "\(from)→\(to): o nível constante mudou")
        }
        let same: [Int16] = Self.sine(1_234, rate: Self.codecRate, count: 800)
        #expect(try Self.convert(same, from: Self.codecRate, to: Self.codecRate, chunk: 64) == same, "a mesma taxa não é a identidade")
    }

    /// Bug plantado: tirar o `(1...Self.maxRate).contains(inputRate)` ou o do `outputRate` do `init` ⇒ a taxa 0 não lança (e a conta seguinte divide por zero).
    @Test("AT48-02 — a taxa 0 com a do codec na outra ponta é recusada com unsupportedRate, nos dois sentidos")
    func zeroRateWithTheCodecRateIsRefused() {
        for (from, to) in [(0, Self.codecRate), (Self.codecRate, 0)] {
            #expect(throws: SampleRateConverter.Failure.unsupportedRate, "\(from)→\(to)") { _ = try SampleRateConverter(inputRate: from, outputRate: to) }
        }
    }

    /// Bugs plantados, um por vez: pôr o `remember`/`consumed +=` antes do `guard` do `convert` ⇒ `✘` no fluxo depois da recusa; tirar o `guard` do `flush` (a escrita fora do buffer) ⇒
    /// o `flush` não lança. A recusa é do buffer um quadro menor que o anunciado, no `convert` e no `flush`.
    @Test("AT48-02 — a capacidade insuficiente na taxa do codec, nos dois sentidos: o convert e o flush lançam outputBufferTooSmall sem consumir nada, e o fluxo que segue sai igual ao do conversor novo")
    func insufficientCapacityAtTheCodecRateConsumesNothing() throws {
        for (from, to) in Self.codecPairs {
            let block: [Int16] = Self.sine(500, rate: from, count: 1_000)
            let converter = try SampleRateConverter(inputRate: from, outputRate: to)
            let announced: Int = converter.outputCount(forInput: block.count)
            try #require(announced > 1, "\(from)→\(to): o bloco não dá saída: a recusa não seria exercida")
            var small = [Int16](repeating: 0x5A5A, count: announced - 1)
            #expect(throws: SampleRateConverter.Failure.outputBufferTooSmall, "\(from)→\(to), convert") {
                try block.withUnsafeBufferPointer { b in try small.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
            }
            #expect(small.allSatisfy { $0 == 0x5A5A }, "\(from)→\(to): a recusa escreveu no buffer")
            #expect(converter.outputCount(forInput: block.count) == announced, "\(from)→\(to): a recusa do convert consumiu a entrada")

            var body = [Int16](repeating: 0, count: announced)
            let written: Int = try block.withUnsafeBufferPointer { b in try body.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
            let tailCount: Int = converter.flushCount
            try #require(tailCount > 1, "\(from)→\(to): não sobrou rabo: a recusa do flush não seria exercida")
            var shortTail = [Int16](repeating: 0, count: tailCount - 1)
            #expect(throws: SampleRateConverter.Failure.outputBufferTooSmall, "\(from)→\(to), flush") {
                try shortTail.withUnsafeMutableBufferPointer { try converter.flush(into: $0) }
            }
            #expect(converter.flushCount == tailCount, "\(from)→\(to): a recusa do flush consumiu o rabo")

            var tail = [Int16](repeating: 0, count: tailCount)
            let drained: Int = try tail.withUnsafeMutableBufferPointer { try converter.flush(into: $0) }
            let fresh: [Int16] = try Self.convert(block, from: from, to: to, chunk: block.count)
            #expect(Array(body[0..<written]) + Array(tail[0..<drained]) == fresh, "\(from)→\(to): o fluxo depois das recusas não é o do conversor novo")
        }
    }

    @Test("scrub: o histórico de entrada que o conversor guarda é zerado fisicamente, no lugar")
    func scrubZeraOHistorico() throws {
        let converter = try SampleRateConverter(inputRate: 48000, outputRate: 8000)
        let block = Self.sine(700, rate: 48000, count: 2000)
        var out = [Int16](repeating: 0, count: converter.outputCount(forInput: 2000))
        _ = try block.withUnsafeBufferPointer { b in try out.withUnsafeMutableBufferPointer { try converter.convert(b, into: $0) } }
        var base: UnsafeRawPointer?
        var size = 0
        converter.withHistory { buffer in
            base = buffer.baseAddress
            size = buffer.count
            #expect(buffer.contains { $0 != 0 }, "o histórico tem de ter amostras para o teste valer")
        }
        let pointer = try #require(base)
        converter.scrub()
        #expect(UnsafeRawBufferPointer(start: pointer, count: size).allSatisfy { $0 == 0 })
    }

    // BEGIN KAT-TAXA (gerado por `go run ./internal/taxa`; não editar à mão)
    // Fonte: ffmpeg version 8.0.1-3ubuntu2 Copyright (c) 2000-2025 the FFmpeg developers. ffmpeg -f s16le -ar DE -ac 1 -i in.s16 -ar PARA -f s16le out.s16 (o seno é round(8000·sin(2π·f·n/DE)), 0,3 s); o ganho é a amplitude lida por DFT de uma só frequência nos 0,1 s que começam em 0,1 s, dividida por 8000.
    static let katTaxa: [(de: Int, para: Int, freq: Int, medida: Int, ganhoDb: Double)] = [
        (48000, 8000, 300, 300, 0.000),
        (48000, 8000, 1000, 1000, 0.000),
        (48000, 8000, 2000, 2000, 0.000),
        (48000, 8000, 3000, 3000, 0.000),
        (48000, 8000, 3400, 3400, -0.122),
        (48000, 8000, 4200, 3800, -21.880),
        (48000, 8000, 5000, 3000, -200.000),
        (48000, 8000, 6000, 2000, -200.000),
        (48000, 8000, 7000, 1000, -200.000),
        (48000, 8000, 10000, 2000, -200.000),
        (48000, 8000, 15000, 1000, -200.000),
        (48000, 8000, 18000, 2000, -200.000),
        (44100, 8000, 300, 300, 0.000),
        (44100, 8000, 1000, 1000, 0.000),
        (44100, 8000, 2000, 2000, 0.000),
        (44100, 8000, 3000, 3000, 0.000),
        (44100, 8000, 3400, 3400, -0.122),
        (44100, 8000, 4200, 3800, -21.890),
        (44100, 8000, 5000, 3000, -200.000),
        (44100, 8000, 6000, 2000, -200.000),
        (44100, 8000, 7000, 1000, -200.000),
        (44100, 8000, 10000, 2000, -200.000),
        (44100, 8000, 15000, 1000, -200.000),
        (44100, 8000, 18000, 2000, -200.000),
        (16000, 8000, 300, 300, -0.000),
        (16000, 8000, 1000, 1000, 0.000),
        (16000, 8000, 2000, 2000, 0.000),
        (16000, 8000, 3000, 3000, 0.000),
        (16000, 8000, 3400, 3400, -0.122),
        (16000, 8000, 4200, 3800, -21.877),
        (16000, 8000, 5000, 3000, -200.000),
        (16000, 8000, 6000, 2000, -200.000),
        (16000, 8000, 7000, 1000, -200.000),
        (8000, 48000, 300, 300, 0.000),
        (8000, 48000, 300, 7700, -106.233),
        (8000, 48000, 1000, 1000, 0.000),
        (8000, 48000, 1000, 7000, -113.358),
        (8000, 48000, 2000, 2000, -0.000),
        (8000, 48000, 2000, 6000, -90.615),
        (8000, 48000, 3000, 3000, 0.000),
        (8000, 48000, 3000, 5000, -93.699),
        (8000, 48000, 3400, 3400, -0.022),
        (8000, 48000, 3400, 4600, -52.119),
        (8000, 44100, 300, 300, 0.000),
        (8000, 44100, 300, 7700, -106.937),
        (8000, 44100, 1000, 1000, 0.000),
        (8000, 44100, 1000, 7000, -102.151),
        (8000, 44100, 2000, 2000, -0.000),
        (8000, 44100, 2000, 6000, -165.813),
        (8000, 44100, 3000, 3000, 0.000),
        (8000, 44100, 3000, 5000, -96.610),
        (8000, 44100, 3400, 3400, -0.022),
        (8000, 44100, 3400, 4600, -52.118),
        (8000, 16000, 300, 300, 0.000),
        (8000, 16000, 300, 7700, -95.877),
        (8000, 16000, 1000, 1000, 0.000),
        (8000, 16000, 1000, 7000, -107.531),
        (8000, 16000, 2000, 2000, 0.000),
        (8000, 16000, 2000, 6000, -97.800),
        (8000, 16000, 3000, 3000, 0.000),
        (8000, 16000, 3000, 5000, -107.531),
        (8000, 16000, 3400, 3400, -0.022),
        (8000, 16000, 3400, 4600, -52.136),
    ]
    // END KAT-TAXA
}
