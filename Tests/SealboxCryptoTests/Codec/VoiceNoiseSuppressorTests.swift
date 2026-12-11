import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O supressor de ruído da captura (TASK-129, Q2a e Q3; `DECISOES-SUPRESSAO.md` S3/S4): os árbitros 1 a 10 da S4, com sinais sintéticos e repetíveis
/// (um gerador congruencial de semente fixa escrito aqui, sem `random`), para as TRÊS geometrias admitidas (256/128, 512/256, 1024/512). O árbitro NÃO é um vetor
/// gravado (ele só fixaria o que o código faz): são as PROPRIEDADES do desenho (identidade com o ganho 1, blocos, duração, estado, determinismo) e o efeito medido
/// (o ruído estacionário cai, o tom em rajadas fica).
///
/// **As configurações** são as medidas na M2 (`m2-24k/MEDIDAS.md`): 256/128 a 8 kHz (a de hoje), 512/256 e 1024/512 a 24 kHz. Os limiares em dB não mudam; os que são
/// TEMPO (os «64 ms» depois do começo da rajada, a rajada de 300 ms, os 2 s de aquecimento) valem em tempo e viram amostras pela taxa (`Config`).
///
/// **A convenção dos níveis** (desta medida, não verificada contra norma): dBFS é o RMS relativo a 32 767. O «tom» é 500 Hz + 1 500 Hz, cada seno de
/// amplitude `A`, com o RMS da soma (= `A`) a −12 dBFS; o «ruído» é branco uniforme com RMS a −30 dBFS. A taxa e a janela da projeção deixam 500 e 1 500 Hz com um
/// número inteiro de períodos (a 8 kHz eles caem no centro dos bins 16 e 48; a 24 kHz, não: a projeção é por DFT de duas frequências, não por bin).
/// **A perda do tom** é a projeção da saída nos dois senos (uma DFT de duas frequências, num número inteiro de períodos), contra a do tom de entrada.
/// **O que isto NÃO prova:** que a voz soa melhor (voz metálica, «bombeamento», ruído musical) e o custo de CPU; isso se julga ouvindo e no iPhone (S5).
@Suite("VoiceNoiseSuppressor — supressão de ruído estacionário (identidade, blocos, ruído sai, tom fica, silêncio, estouro, duração, estado, determinismo) nas três geometrias")
struct VoiceNoiseSuppressorTests {
    static let fullScale = 32_767.0
    static let toneAmplitude = fullScale * pow(10, -12 / 20)            // o RMS da soma dos dois senos = A
    static let noiseRms = fullScale * pow(10, -30 / 20)

    /// A geometria e a taxa de uma rodada, e os tempos que dependem da taxa.
    struct Config: Sendable, CustomTestStringConvertible {
        let geometry: VoiceNoiseSuppressor.Geometry
        let rate: Int
        var frameLength: Int { geometry.frameLength }
        var hop: Int { geometry.hop }
        var burst: Int { rate * 300 / 1_000 }                           // 300 ms
        var skip64: Int { rate * 64 / 1_000 }                           // 64 ms
        var testDescription: String { "\(rate) Hz, quadro \(geometry.frameLength)/\(geometry.hop)" }

        func make() throws -> VoiceNoiseSuppressor { try VoiceNoiseSuppressor(geometry: geometry, sampleRate: rate) }
    }

    /// As três medidas na M2: a de hoje (8 kHz) e as duas de 24 kHz.
    static let configs = [
        Config(geometry: .frame256, rate: 8_000),
        Config(geometry: .frame512, rate: 24_000),
        Config(geometry: .frame1024, rate: 24_000),
    ]

    // MARK: sinais

    /// O gerador repetível: congruencial de 32 bits (Numerical Recipes: `a = 1 664 525`, `c = 1 013 904 223`, os mesmos do `VoiceFiltersTests`), uniforme em [−1, 1].
    struct Lcg {
        var state: UInt32
        mutating func next() -> Double {
            state = state &* 1_664_525 &+ 1_013_904_223
            return Double(Int32(bitPattern: state)) / Double(Int32.max)
        }
    }

    /// Ruído branco uniforme com o RMS pedido (o uniforme em [−a, a] tem RMS a/√3), sem arredondar.
    static func noise(count: Int, rms: Double, seed: UInt32 = 2_026) -> [Double] {
        var g = Lcg(state: seed)
        let a = rms * 3.0.squareRoot()
        return (0..<count).map { _ in a * g.next() }
    }

    /// O tom (500 + 1 500 Hz), amostra `i`.
    static func tone(_ i: Int, rate: Int) -> Double {
        let t = Double(i) / Double(rate)
        return toneAmplitude * (sin(2 * Double.pi * 500 * t) + sin(2 * Double.pi * 1_500 * t))
    }

    /// As rajadas do árbitro 4: o tom liga em `[start + 600·j, start + 600·j + 300)` ms. `start` = 300 ms (começa com só ruído) ou 0 (M2).
    static func burstOn(_ i: Int, start: Int, burst: Int) -> Bool { i >= start && (i - start) % (2 * burst) < burst }

    /// O tom em rajadas (sem arredondar), para a projeção de referência.
    static func burstTone(count: Int, start: Int, _ c: Config) -> [Double] {
        (0..<count).map { burstOn($0, start: start, burst: c.burst) ? tone($0, rate: c.rate) : 0 }
    }

    static func pcm(_ x: [Double]) -> [Int16] { x.map { Int16(max(-32_767, min(32_767, $0.rounded()))) } }

    static func sum(_ a: [Double], _ b: [Double]) -> [Double] { zip(a, b).map { $0 + $1 } }

    // MARK: rodar

    /// Passa `input` por `suppressor` em blocos de `chunk` (0 = tudo de uma vez) e fecha com o `flush`. Confere a cada chamada que a contagem
    /// anunciada (`outputCount(forInput:)`, `flushCount`) é a escrita, e devolve a saída inteira.
    static func run(_ input: [Int16], chunk: Int = 0, suppressor: VoiceNoiseSuppressor) throws -> [Int16] {
        var out = [Int16]()
        let step = chunk == 0 ? max(1, input.count) : chunk
        var buffer = [Int16](repeating: 0, count: step + 2 * suppressor.geometry.frameLength)
        var at = 0
        while at < input.count {
            let n = min(step, input.count - at)
            let expected = suppressor.outputCount(forInput: n)
            let written = try input[at..<(at + n)].withUnsafeBufferPointer { inp in
                try buffer.withUnsafeMutableBufferPointer { try suppressor.process(inp, into: $0) }
            }
            #expect(written == expected, "o bloco escreveu \(written), o anunciado era \(expected)")
            out.append(contentsOf: buffer[0..<written])
            at += n
        }
        let expectedFlush = suppressor.flushCount
        let tail = try buffer.withUnsafeMutableBufferPointer { try suppressor.flush(into: $0) }
        #expect(tail == expectedFlush, "o flush escreveu \(tail), o anunciado era \(expectedFlush)")
        out.append(contentsOf: buffer[0..<tail])
        // N de entrada dão N de saída (o árbitro 8); sem isto, as medidas indexariam além da saída curta.
        try #require(out.count == input.count, "entraram \(input.count) amostras e saíram \(out.count)")
        return out
    }

    static func run(_ input: [Int16], chunk: Int = 0, _ c: Config) throws -> [Int16] { try run(input, chunk: chunk, suppressor: try c.make()) }

    // MARK: medir

    static func power(_ x: [Int16], _ range: Range<Int>) -> Double {
        range.reduce(0.0) { $0 + Double(x[$1]) * Double(x[$1]) } / Double(range.count)
    }

    static func power(_ x: [Double], _ range: Range<Int>) -> Double { range.reduce(0.0) { $0 + x[$1] * x[$1] } / Double(range.count) }

    /// A potência do tom em `range`: a soma dos quadrados das amplitudes de 500 e 1 500 Hz (DFT de uma frequência; `range` tem um número inteiro de períodos).
    static func tonePower(_ x: (Int) -> Double, _ range: Range<Int>, rate: Int) -> Double {
        var total = 0.0
        for freq in [500.0, 1_500.0] {
            var re = 0.0, im = 0.0
            for i in range {
                let angle = 2 * Double.pi * freq * Double(i) / Double(rate)
                re += x(i) * cos(angle)
                im -= x(i) * sin(angle)
            }
            let amplitude = 2 * (re * re + im * im).squareRoot() / Double(range.count)
            total += amplitude * amplitude
        }
        return total
    }

    /// A perda do tom (dB, positiva = caiu) em `range`, entre a referência limpa e a saída.
    static func toneLossDb(output: [Int16], reference: [Double], _ range: Range<Int>, rate: Int) -> Double {
        10 * log10(tonePower({ reference[$0] }, range, rate: rate) / tonePower({ Double(output[$0]) }, range, rate: rate))
    }

    /// Os trechos das rajadas e dos intervalos (só ruído) de um sinal de `count` amostras que começa com ruído (`start` = 300 ms).
    static func bursts(count: Int, start: Int, burst: Int) -> [Range<Int>] {
        stride(from: start, to: count, by: 2 * burst).map { $0..<min(count, $0 + burst) }.filter { $0.count == burst }
    }

    static func gaps(count: Int, start: Int, burst: Int) -> [Range<Int>] {
        let first = start == 0 ? [] : [0..<start]
        return first + stride(from: start + burst, to: count, by: 2 * burst).map { $0..<min(count, $0 + burst) }.filter { $0.count == burst }
    }

    /// A queda do ruído (dB, positiva = caiu) somando a potência dos trechos.
    static func dropDb(input: [Int16], output: [Int16], _ ranges: [Range<Int>]) -> Double {
        let pin = ranges.reduce(0.0) { $0 + power(input, $1) }
        let pout = ranges.reduce(0.0) { $0 + power(output, $1) }
        return 10 * log10(pin / pout)
    }

    // MARK: as contas da geometria

    @Test("0 · as geometrias admitidas são só estas três, com o quadro, o salto e o atraso compensado (o salto) da M2: 256/128/128, 512/256/256, 1024/512/512")
    func geometrias() {
        #expect(VoiceNoiseSuppressor.Geometry.allCases == [.frame256, .frame512, .frame1024])
        let esperado: [(VoiceNoiseSuppressor.Geometry, Int, Int, Int)] = [(.frame256, 256, 128, 128), (.frame512, 512, 256, 256), (.frame1024, 1_024, 512, 512)]
        for (g, quadro, salto, atraso) in esperado {
            #expect(g.frameLength == quadro && g.hop == salto && g.latency == atraso, "\(g)")
        }
    }

    @Test("0 · as subjanelas do mínimo (1,5 s em TEMPO, `round(1,5·taxa/salto)` quadros repartidos em 3): 94 = 32/31/31, 141 = 47/47/47, 70 = 24/23/23, 129 = 43/43/43")
    func subjanelas() throws {
        let tabela: [(VoiceNoiseSuppressor.Geometry, Int, [Int])] = [
            (.frame256, 8_000, [32, 31, 31]),        // a de hoje: 94 quadros
            (.frame512, 16_000, [32, 31, 31]),       // a reserva de 16 kHz: o mesmo quadro e salto em tempo que a de hoje
            (.frame512, 24_000, [47, 47, 47]),       // 141
            (.frame1024, 24_000, [24, 23, 23]),      // 70 (1 493,3 ms: o 71 daria 1 514,7 ms e não foi medido)
            (.frame1024, 44_100, [43, 43, 43]),      // 129, a reserva de 44,1 kHz
        ]
        for (g, taxa, esperado) in tabela {
            #expect(VoiceNoiseSuppressor.subwindowLengths(geometry: g, sampleRate: taxa) == esperado, "\(g) a \(taxa) Hz")
            let s = try VoiceNoiseSuppressor(geometry: g, sampleRate: taxa)
            #expect(s.subwindows == esperado, "a instância \(g) a \(taxa) Hz usa outras subjanelas")
        }
    }

    @Test("0 · a conta das subjanelas é a `round(1,5·taxa/salto)` em ponto flutuante, exata, para toda taxa de 8 000 a 48 000 Hz (de 100 em 100 e as de áudio) e as três geometrias")
    func subjanelasPelaFormula() {
        let taxas = Array(stride(from: 8_000, through: 48_000, by: 100)) + [11_025, 22_050, 44_100, 44_101, 47_999]
        for g in VoiceNoiseSuppressor.Geometry.allCases {
            for taxa in taxas {
                let total = Int((1.5 * Double(taxa) / Double(g.hop)).rounded())
                let base = total / 3, resto = total % 3
                let esperado = [base + (resto > 0 ? 1 : 0), base + (resto > 1 ? 1 : 0), base]
                #expect(VoiceNoiseSuppressor.subwindowLengths(geometry: g, sampleRate: taxa) == esperado, "\(g) a \(taxa) Hz")
            }
        }
    }

    @Test("0 · taxa que não cabe na janela de 1,5 s (menos de 3 quadros: a 256/128 são 213 Hz ou menos) ou inválida é recusada, tipada; a primeira que cabe (214 Hz) é aceita")
    func taxaInvalida() throws {
        for taxa in [0, -8_000, 1, 100, 213, Int.max] {
            #expect(throws: VoiceNoiseSuppressor.Failure.unsupportedRate, "\(taxa) Hz") {
                _ = try VoiceNoiseSuppressor(geometry: .frame256, sampleRate: taxa)
            }
        }
        #expect(VoiceNoiseSuppressor.subwindowLengths(geometry: .frame256, sampleRate: 214) == [1, 1, 1])
        _ = try VoiceNoiseSuppressor(geometry: .frame256, sampleRate: 214)
    }

    /// As subjanelas declaradas de cada configuração da M2, por quadro (`MEDIDAS.md`, «As escalas declaradas»): 94 = 32/31/31, 141 = 47/47/47, 70 = 24/23/23.
    static let declaredSubwindows: [Int: [Int]] = [256: [32, 31, 31], 512: [47, 47, 47], 1_024: [24, 23, 23]]

    @Test("0 · a janela do mínimo anda na hora certa: o mínimo da 2ª subjanela começa a ser escrito no quadro L₀ + 1 e o da 3ª no quadro L₀ + L₁ + 1, com os L declarados da configuração (32/31/31, 47/47/47, 24/23/23)", arguments: VoiceNoiseSuppressorTests.configs)
    func janelaDoMinimo(_ c: Config) throws {
        let l = try #require(Self.declaredSubwindows[c.frameLength])
        let s = try c.make()
        let n = c.frameLength, h = c.hop, bins = n / 2 + 1
        let ruido = Self.pcm(Self.noise(count: (l[0] + l[1] + 4) * h, rms: Self.noiseRms))
        // o mapa do estado: [janela n][soma n][re n][im n][P bins][mínimos 3 × bins]…; a subjanela j começa em 4n + bins + j·bins
        func used(_ slot: Int) -> Bool {
            s.withState { raw in raw.bindMemory(to: Float.self)[(4 * n + bins + slot * bins)..<(4 * n + bins + (slot + 1) * bins)].contains { $0 != 0 } }
        }
        var out = [Int16](repeating: 0, count: 2 * n)
        var at = 0, frames = 0
        while at < ruido.count {
            // o primeiro quadro nasce com o meio quadro de zeros: cada quadro fecha com h amostras novas
            let take = h
            _ = try ruido[at..<(at + take)].withUnsafeBufferPointer { inp in try out.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
            at += take
            frames += 1
            #expect(used(0) == (frames >= 1), "quadro \(frames): a subjanela 0")
            #expect(used(1) == (frames >= l[0] + 1), "quadro \(frames): a subjanela 1 devia começar no quadro \(l[0] + 1)")
            #expect(used(2) == (frames >= l[0] + l[1] + 1), "quadro \(frames): a subjanela 2 devia começar no quadro \(l[0] + l[1] + 1)")
        }
        #expect(frames == l[0] + l[1] + 4)
    }

    @Test("0 · o atraso compensado é o salto da geometria: a 1ª amostra só sai com um quadro inteiro (n − 1 amostras dão 0; n dão o salto) e o `flush` escoa até n − 1", arguments: VoiceNoiseSuppressorTests.configs)
    func atraso(_ c: Config) throws {
        let s = try c.make()
        let n = c.frameLength, h = c.hop
        #expect(s.outputCount(forInput: n - 1) == 0)
        #expect(s.outputCount(forInput: n) == h)
        #expect(s.outputCount(forInput: n + h - 1) == h && s.outputCount(forInput: n + h) == 2 * h)
        #expect(s.flushCount(afterInput: n - 1) == n - 1)
        // alimentada de uma em uma, a defasagem entrada − saída anda de h (a cauda mínima) a n − 1 (a máxima)
        var defasagens = Set<Int>()
        var buffer = [Int16](repeating: 0, count: 2 * n)
        var entrou = 0, saiu = 0
        for _ in 0..<(4 * n) {
            let w = try [Int16(100)].withUnsafeBufferPointer { inp in try buffer.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
            entrou += 1
            saiu += w
            if entrou >= n { defasagens.insert(entrou - saiu) }
        }
        #expect(defasagens.min() == h && defasagens.max() == n - 1, "a defasagem foi de \(String(describing: defasagens.min())) a \(String(describing: defasagens.max()))")
    }

    // MARK: os árbitros

    @Test("1 · identidade: com o ganho forçado a 1, a saída é a entrada a ± 1 (ruído, seno, degrau): a janela reconstrói e o atraso está compensado", arguments: VoiceNoiseSuppressorTests.configs)
    func identidade(_ c: Config) throws {
        let n = 4_100
        let ruido = Self.pcm(Self.noise(count: n, rms: 9_000))
        let seno = Self.pcm((0..<n).map { 20_000 * sin(2 * Double.pi * 1_000 * Double($0) / Double(c.rate)) })
        let degrau = Self.pcm((0..<n).map { $0 < 1_000 ? 0 : 20_000 })
        for (nome, sinal) in [("ruído", ruido), ("seno", seno), ("degrau", degrau)] {
            let s = try c.make()
            s.unityGainForTesting = true
            let out = try Self.run(sinal, suppressor: s)
            #expect(out.count == sinal.count)
            let pior = zip(out, sinal).map { abs(Int($0) - Int($1)) }.max() ?? 0
            #expect(pior <= 1, "\(nome): a maior diferença foi \(pior)")
        }
    }

    @Test("2 · invariância de bloco: blocos de 1, 127, 341 e 2048 amostras dão a mesma saída, byte a byte", arguments: VoiceNoiseSuppressorTests.configs)
    func blocos(_ c: Config) throws {
        let n = 2 * c.rate + 77
        let entrada = Self.pcm(Self.sum(Self.noise(count: n, rms: Self.noiseRms), Self.burstTone(count: n, start: c.burst, c)))
        let base = try Self.run(entrada, chunk: 1, c)
        for chunk in [127, 341, 2_048] {
            #expect(try Self.run(entrada, chunk: chunk, c) == base, "o bloco de \(chunk) mudou a saída")
        }
    }

    @Test("3 · ruído sai: só ruído por 4 s, depois dos 2 primeiros segundos a potência cai ≥ 9 dB", arguments: VoiceNoiseSuppressorTests.configs)
    func ruidoSai(_ c: Config) throws {
        let n = 4 * c.rate
        let entrada = Self.pcm(Self.noise(count: n, rms: Self.noiseRms))
        let saida = try Self.run(entrada, c)
        let queda = Self.dropDb(input: entrada, output: saida, [(2 * c.rate)..<n])
        #expect(queda >= 9, "a queda foi \(queda) dB")
    }

    @Test("3b · o teto do piso: só ruído por 4 s, depois dos 2 primeiros segundos a queda é ≤ 12,5 dB (o piso de −12 dB vale de fato, não só por construção)", arguments: VoiceNoiseSuppressorTests.configs)
    func pisoLimitaAQueda(_ c: Config) throws {
        let n = 4 * c.rate
        let entrada = Self.pcm(Self.noise(count: n, rms: Self.noiseRms))
        let saida = try Self.run(entrada, c)
        let queda = Self.dropDb(input: entrada, output: saida, [(2 * c.rate)..<n])
        #expect(queda <= 12.5, "a queda foi \(queda) dB")
    }

    /// O limite do 3c por geometria (a média de grupos isolados de até 2 bins por quadro nas `musicalNoiseSeeds`, 8 s cada), da distribuição medida (o 3c).
    static let musicalNoiseLimit: [Int: Double] = [256: 0.083, 512: 0.246, 1_024: 0.262]
    /// As sementes do 3c: 4 fixas, as 4 primeiras da medida das 64.
    static let musicalNoiseSeeds: [UInt32] = [1, 2, 3, 4]

    /// O 3c (TASK-129, 18/11; o «som metálico» que o dono ouviu no iPhone): o ruído estacionário não vira tons isolados que piscam. O ruído de entrada (ganho 1
    /// em todo bin) tem 0 grupos isolados. Conta GRUPOS isolados de até 2 bins (um par de bins vizinhos levantados também pisca; com 1 bin só, um par plantado a
    /// 8 kHz passava). **A forma (2ª revisão, 18/11):** uma semente só de 4 s não separa a 8 kHz (em 64 sementes, o desenho vai até 0,128 e o viés 2,5 começa em
    /// 0,032; `metalico-1711/candidato-1811/arbitros/sementes-rev4-sem-*.tsv`); a MÉDIA de 4 sementes de 8 s separa nas três geometrias. Nos 16 grupos disjuntos
    /// de 4 das 64 sementes (8 s), o máximo do desenho é 0,058 / 0,154 / 0,176 e o mínimo dos mutantes (o viés 2,5; o par de bins plantado fica acima de 1,49)
    /// é 0,120 / 0,392 / 0,390. O limite é a média geométrica dos dois, 0,083 / 0,246 / 0,262: folga de 1,44× / 1,59× / 1,49× para cada lado.
    @Test("3c · sem ruído musical: só ruído por 8 s, depois dos 2 primeiros segundos, a média de 4 sementes dos grupos isolados de até 2 bins de ganho por quadro fica no limite da geometria (0,083 / 0,246 / 0,262; o ruído de entrada tem 0)", arguments: VoiceNoiseSuppressorTests.configs)
    func semRuidoMusical(_ c: Config) throws {
        let limite = try #require(Self.musicalNoiseLimit[c.frameLength])
        let isolados = try Self.musicalNoiseSeeds.map {
            try Self.isolatedGainBinsPerFrame(Self.pcm(Self.noise(count: 8 * c.rate, rms: Self.noiseRms, seed: $0)), warmup: 2 * c.rate, maxWidth: 2, c)
        }
        let media = isolados.reduce(0, +) / Double(isolados.count)
        #expect(media <= limite, "\(media) grupos de ganho isolados por quadro, na média das sementes \(Self.musicalNoiseSeeds) (\(isolados); limite \(limite))")
    }

    /// O 3d (TASK-129, 18/11; a M2 da spec, «quem já fala ao apertar»): o tom em rajadas desde t = 0, com o ruído. Antes de a 1ª janela do mínimo (1,5 s) se
    /// completar, o «mínimo» sai do próprio tom; com o viés 3,0 desde o começo, o tom era tratado como ruído. Medido no Linux (`CANDIDATO-1811.md` §10–11), a
    /// perda nos primeiros 300 / 64 ms, nas três geometrias: o viés 1,5 em todo o fluxo, 3,39 / 3,22 / 3,84 e 7,55 / 6,31 / 9,66 dB; o 3,0 desde o começo, 7,28 /
    /// 8,76 / 11,36 e 11,66 / 11,72 / 12,03 dB. Os limites (4,5 e 10,5 dB) ficam entre os dois, com ≥ 0,66 dB de folga sobre o 1,5.
    @Test("3d · já falando ao apertar: o tom em rajadas desde t = 0, com ruído, perde ≤ 4,5 dB nos primeiros 300 ms e ≤ 10,5 dB nos primeiros 64 ms", arguments: VoiceNoiseSuppressorTests.configs)
    func comecoJaFalando(_ c: Config) throws {
        let n = 2 * c.rate
        let referencia = Self.burstTone(count: n, start: 0, c)
        let saida = try Self.run(Self.pcm(Self.sum(Self.noise(count: n, rms: Self.noiseRms), referencia)), c)
        let perda300 = Self.toneLossDb(output: saida, reference: referencia, 0..<c.burst, rate: c.rate)
        let perda64 = Self.toneLossDb(output: saida, reference: referencia, 0..<c.skip64, rate: c.rate)
        #expect(perda300 <= 4.5, "a perda nos primeiros 300 ms foi \(perda300) dB")
        #expect(perda64 <= 10.5, "a perda nos primeiros 64 ms foi \(perda64) dB")
    }

    /// O 3e (TASK-129, 18/11, 2ª revisão: a troca em 1,5 s não estava presa; com `frames < 30` os 21 passavam): o INSTANTE da troca do viés, por diferença.
    /// O mesmo sinal (ruído e o tom em rajadas) passa pelo desenho e por dois supressores de viés constante (o `init` das medidas, os dois vieses iguais).
    /// O quadro j (de 0) analisa a entrada [j·h − h, j·h + h) e fecha a saída [j·h − h, j·h); o 1º quadro com o viés de depois é o j = a soma das 3 subjanelas
    /// (da `subwindowLengths`, não um número): até a amostra `troca` = (soma − 1)·h, a saída é a do viés 1,5 constante, amostra a amostra; a 1ª diferença cai
    /// no bloco do 1º quadro depois da troca, [troca, troca + h). Depois, o desenho NÃO é o 3,0 constante (o histórico do ganho é outro); antes, ele difere do
    /// 3,0 constante (senão o sinal não distinguiria os vieses e o teste não provaria nada).
    @Test("3e · a troca do viés no instante: até o quadro que completa a 1ª janela do mínimo, a saída é a do viés 1,5 constante, amostra a amostra; a 1ª diferença cai no bloco do 1º quadro depois da troca", arguments: VoiceNoiseSuppressorTests.configs)
    func trocaDoVies(_ c: Config) throws {
        let janela = try #require(VoiceNoiseSuppressor.subwindowLengths(geometry: c.geometry, sampleRate: c.rate)).reduce(0, +)
        let troca = (janela - 1) * c.hop
        let n = troca + 4 * c.frameLength
        let entrada = Self.pcm(Self.sum(Self.noise(count: n, rms: Self.noiseRms), Self.burstTone(count: n, start: c.burst, c)))
        func constante(_ vies: Float) throws -> [Int16] {
            try Self.run(entrada, suppressor: VoiceNoiseSuppressor(geometry: c.geometry, sampleRate: c.rate, smoothing: VoiceNoiseSuppressor.smoothing,
                                                                   settlingBias: vies, bias: vies))
        }
        let desenho = try Self.run(entrada, c)
        let de15 = try constante(VoiceNoiseSuppressor.settlingBias), de30 = try constante(VoiceNoiseSuppressor.minimumBias)
        #expect(desenho[0..<troca] != de30[0..<troca], "antes da troca o desenho devia diferir do 3,0 constante (o sinal não distingue os vieses)")
        let primeira = desenho.indices.first { desenho[$0] != de15[$0] }
        #expect(primeira.map { $0 >= troca && $0 < troca + c.hop } == true,
                "a 1ª amostra diferente do 1,5 constante foi \(String(describing: primeira)); devia cair em [\(troca), \(troca + c.hop))")
    }

    /// O ruído musical na origem (TASK-129, 18/11): os bins de ganho ISOLADOS por quadro. O ganho de cada quadro é lido do estado (o mapa do
    /// `janelaDoMinimo`: …[P bins][mínimos 3 × bins][ganho bins]…); um bin é «levantado» se o ganho fica ≥ 6 dB acima do piso, e isolado se os dois vizinhos
    /// ficam a menos de 3 dB do piso. Conta de 1 a n/2 − 1 (os bins com os dois vizinhos), nos quadros que fecham depois de `warmup` amostras.
    static func isolatedGainBinsPerFrame(_ input: [Int16], warmup: Int, maxWidth: Int = 1, _ c: Config) throws -> Double {
        let s = try c.make()
        let n = c.frameLength, h = c.hop, bins = n / 2 + 1, gainAt = 4 * n + 4 * bins
        let floor = Double(VoiceNoiseSuppressor.gainFloor)
        var out = [Int16](repeating: 0, count: 2 * n)
        var isolated = 0, frames = 0
        for at in stride(from: 0, to: input.count - h + 1, by: h) {
            _ = try input[at..<(at + h)].withUnsafeBufferPointer { inp in try out.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
            guard at + h > warmup else { continue }
            let g = s.withState { raw in (0..<bins).map { Double(raw.load(fromByteOffset: 4 * (gainAt + $0), as: Float.self)) } }
            // um GRUPO de bins levantados vizinhos, de largura ≤ `maxWidth`, com os dois vizinhos do grupo baixos (com 1, o bin isolado de sempre)
            var k = 1
            while k < bins - 1 {
                guard g[k] >= 2 * floor else { k += 1; continue }
                var b = k
                while b + 1 < bins - 1 && g[b + 1] >= 2 * floor { b += 1 }
                if b - k + 1 <= maxWidth && g[k - 1] < floor * 2.0.squareRoot() && g[b + 1] < floor * 2.0.squareRoot() { isolated += 1 }
                k = b + 1
            }
            frames += 1
        }
        return Double(isolated) / Double(frames)
    }

    /// Os números do árbitro 4 (e das medidas M1/M3): a perda do tom em cada rajada depois de `skip` amostras e a queda do ruído nos intervalos.
    struct Bursts { let lossesDb: [Double]; let gapDropDb: Double; let gapDropAllDb: Double }

    /// A queda nos intervalos conta os que começam depois dos 2 primeiros segundos (o aquecimento do mínimo, o mesmo do árbitro 3) e pula os 64 ms
    /// iniciais de cada um (a cauda do quadro da rajada anterior); `gapDropAllDb` é a mesma conta com todos os intervalos, inteiros, só como registro.
    static func measureBursts(input: [Int16], output: [Int16], reference: [Double], start: Int, skip: Int, _ c: Config) -> Bursts {
        let n = input.count
        let losses = bursts(count: n, start: start, burst: c.burst).map {
            toneLossDb(output: output, reference: reference, ($0.lowerBound + skip)..<$0.upperBound, rate: c.rate)
        }
        let late = gaps(count: n, start: start, burst: c.burst).filter { $0.lowerBound >= 2 * c.rate }.map { ($0.lowerBound + c.skip64)..<$0.upperBound }
        return Bursts(lossesDb: losses, gapDropDb: dropDb(input: input, output: output, late),
                      gapDropAllDb: dropDb(input: input, output: output, gaps(count: n, start: start, burst: c.burst)))
    }

    @Test("4 · a voz fica (rajadas de 300 ms do tom com ruído por 6 s): perda do tom ≤ 1,5 dB em cada rajada, depois dos 64 ms iniciais; nos intervalos o ruído cai ≥ 9 dB", arguments: VoiceNoiseSuppressorTests.configs)
    func rajadasComRuido(_ c: Config) throws {
        let n = 6 * c.rate
        let referencia = Self.burstTone(count: n, start: c.burst, c)
        let entrada = Self.pcm(Self.sum(Self.noise(count: n, rms: Self.noiseRms), referencia))
        let m = Self.measureBursts(input: entrada, output: try Self.run(entrada, c), reference: referencia, start: c.burst, skip: c.skip64, c)
        #expect(m.lossesDb.count == 10)
        #expect(m.lossesDb.allSatisfy { $0 <= 1.5 }, "as perdas foram \(m.lossesDb)")
        #expect(m.gapDropDb >= 9, "a queda nos intervalos foi \(m.gapDropDb) dB")
    }

    @Test("5 · sinal limpo em rajadas (o 4 sem ruído): perda ≤ 1 dB em cada rajada, depois dos 64 ms iniciais", arguments: VoiceNoiseSuppressorTests.configs)
    func rajadasLimpas(_ c: Config) throws {
        let n = 6 * c.rate
        let referencia = Self.burstTone(count: n, start: c.burst, c)
        let entrada = Self.pcm(referencia)
        let saida = try Self.run(entrada, c)
        let perdas = Self.bursts(count: n, start: c.burst, burst: c.burst).map {
            Self.toneLossDb(output: saida, reference: referencia, ($0.lowerBound + c.skip64)..<$0.upperBound, rate: c.rate)
        }
        #expect(perdas.count == 10)
        #expect(perdas.allSatisfy { $0 <= 1 }, "as perdas foram \(perdas)")
    }

    @Test("6 · silêncio digital: zeros dão zeros, e nenhum valor do estado vira NaN ou infinito", arguments: VoiceNoiseSuppressorTests.configs)
    func silencio(_ c: Config) throws {
        let s = try c.make()
        let entrada = [Int16](repeating: 0, count: 4_000)
        var out = [Int16](repeating: 1, count: 4_000 + 2 * c.frameLength)
        let w = try entrada.withUnsafeBufferPointer { inp in try out.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
        #expect(out[0..<w].allSatisfy { $0 == 0 })
        let finito = s.withState { raw in raw.bindMemory(to: Float.self).allSatisfy { $0.isFinite } }
        #expect(finito, "o estado tem valor não finito depois do silêncio")
        let t = try out.withUnsafeMutableBufferPointer { try s.flush(into: $0) }
        #expect(w + t == entrada.count)
        #expect(out[0..<t].allSatisfy { $0 == 0 })
    }

    @Test("7 · sem estouro: ruído a 0 dBFS de pico sai inteiro dentro de ± 32 767, sem armadilha", arguments: VoiceNoiseSuppressorTests.configs)
    func semEstouro(_ c: Config) throws {
        var g = Lcg(state: 7)
        let entrada = (0..<(2 * c.rate)).map { _ in Int16((32_767 * g.next()).rounded()) }
        let saida = try Self.run(entrada, c)
        #expect(saida.count == entrada.count)
        #expect(saida.allSatisfy { $0 >= -32_767 && $0 <= 32_767 })
    }

    /// O grampo direto (S3: arredonda e grampeia em ±32767; todo valor não finito vira 0). O 7 depende de o sinal ALCANÇAR o grampo (com a suavização 0,70 o ruído
    /// a 0 dBFS não alcança mais: o m12, o grampo assimétrico, sobrevivia); aqui o valor é dado, e o esperado sai da regra da spec, nunca do código.
    @Test("7b · o grampo da saída, direto: acima e abaixo do fundo de escala dos dois lados, os limites exatos, NaN e infinitos")
    func grampoDireto() {
        let casos: [(Float, Int16)] = [
            (40_000, 32_767), (-40_000, -32_767),                       // muito além: o grampo
            (32_768, 32_767), (-32_768, -32_767),                       // o fundo de escala do Int16 (o assimétrico deixaria −32 768)
            (32_767.6, 32_767), (-32_767.6, -32_767),                   // arredonda para 32 768 e o grampo traz de volta
            (32_767.4, 32_767), (-32_767.4, -32_767),                   // arredonda para 32 767
            (32_767, 32_767), (-32_767, -32_767),                       // os limites exatos
            (32_766.6, 32_767), (-32_766.6, -32_767),                   // arredonda para o limite, sem precisar do grampo
            (0, 0), (-0.0, 0),
            (0.4, 0), (-0.4, 0), (1.6, 2), (-1.6, -2),                  // o arredondamento fora do grampo
            (100.4, 100), (-100.4, -100), (12_345.7, 12_346), (-12_345.7, -12_346),
            (.nan, 0), (.infinity, 0), (-.infinity, 0),                 // não finito: 0 (e não o fundo de escala)
            (.greatestFiniteMagnitude, 32_767), (-.greatestFiniteMagnitude, -32_767),
        ]
        for (entrada, esperado) in casos {
            #expect(VoiceNoiseSuppressor.pcm16(entrada) == esperado, "pcm16(\(entrada))")
        }
    }

    /// As contagens N em torno do salto e do quadro (a 256/128 incluem as de sempre: 1, 100, 255, 256, 257, 1 000, 12 345).
    static func counts(_ c: Config) -> [Int] {
        let n = c.frameLength, h = c.hop
        return Set([1, 100, 255, 256, 257, 1_000, 12_345, h - 1, h, h + 1, n - 1, n, n + 1, 2 * n + 3, 3 * h]).sorted()
    }

    @Test("8 · duração: N de entrada dão N de saída (1, 100, 255, 256, 257, 1000, 12 345 e as relativas ao salto h e ao quadro n: h ± 1, n ± 1, 2n + 3, 3h), com as contagens anunciadas exatas", arguments: VoiceNoiseSuppressorTests.configs)
    func duracao(_ c: Config) throws {
        for n in Self.counts(c) {
            let entrada = Self.pcm(Self.noise(count: n, rms: 3_000, seed: UInt32(n)))
            #expect(try Self.run(entrada, c).count == n, "N = \(n)")
            #expect(try Self.run(entrada, chunk: 100, c).count == n, "N = \(n) em blocos de 100")
        }
    }

    /// O estado de cada geometria, em bytes (`estado zerável` da M2): `4n + 6·bins` Float, `bins = n/2 + 1` (janela, soma, re, im, P, 3 mínimos, ganho, razão).
    static let stateBytes: [VoiceNoiseSuppressor.Geometry: Int] = [.frame256: 7_192, .frame512: 14_360, .frame1024: 28_696]

    @Test("9 · estado: um buffer só, do tamanho da geometria (7 192 / 14 360 / 28 696 B), no mesmo endereço; o scrub o zera fisicamente (inclusive a parte além do estado de 256) e a gravação seguinte não herda nada", arguments: VoiceNoiseSuppressorTests.configs)
    func estado(_ c: Config) throws {
        let s = try c.make()
        let (tamanho, endereco) = s.withState { ($0.count, Int(bitPattern: $0.baseAddress)) }
        let bins = c.frameLength / 2 + 1
        try #require(tamanho == 4 * (4 * c.frameLength + 6 * bins), "o estado não tem o tamanho da geometria")
        try #require(tamanho == Self.stateBytes[c.geometry], "o estado não tem o tamanho da medida da M2")
        let ruido = Self.pcm(Self.noise(count: 3 * c.rate, rms: Self.noiseRms))
        _ = try Self.run(ruido, chunk: 333, suppressor: s)
        #expect(s.withState { ($0.count, Int(bitPattern: $0.baseAddress)) } == (tamanho, endereco), "o buffer mudou de tamanho ou de lugar")
        #expect(s.withState { $0.contains { $0 != 0 } }, "o estado devia guardar o áudio antes do scrub (senão o teste não prova nada)")
        // a ponta do estado (a razão do quadro anterior) e a parte além dos 7 192 B da geometria de hoje têm de estar usadas, ou o scrub parcial passaria
        #expect(s.withState { $0.suffix(4 * bins).contains { $0 != 0 } }, "a ponta do estado devia estar usada antes do scrub")
        if c.geometry != .frame256 { #expect(s.withState { $0.dropFirst(7_192).contains { $0 != 0 } }, "a parte além de 7 192 B devia estar usada antes do scrub") }
        s.scrub()
        #expect(s.withState { $0.allSatisfy { $0 == 0 } }, "sobrou byte não zerado no estado depois do scrub")
        #expect(s.flushCount == 0 && s.outputCount(forInput: 0) == 0)
        let fala = Self.pcm(Self.sum(Self.noise(count: 2 * c.rate, rms: Self.noiseRms / 4, seed: 99), Self.burstTone(count: 2 * c.rate, start: 0, c)))
        #expect(try Self.run(fala, chunk: 500, suppressor: s) == Self.run(fala, chunk: 500, c), "a gravação depois do scrub saiu diferente de uma nova")
    }

    @Test("10 · determinismo: duas instâncias, a mesma entrada, a mesma saída byte a byte (na mesma plataforma)", arguments: VoiceNoiseSuppressorTests.configs)
    func determinismo(_ c: Config) throws {
        let n = 3 * c.rate
        let entrada = Self.pcm(Self.sum(Self.noise(count: n, rms: Self.noiseRms), Self.burstTone(count: n, start: c.burst, c)))
        #expect(try Self.run(entrada, c) == Self.run(entrada, c))
    }

    @Test("o buffer de saída menor que o anunciado é recusado sem consumir nada", arguments: VoiceNoiseSuppressorTests.configs)
    func bufferPequeno(_ c: Config) throws {
        let s = try c.make()
        // 2n + 88 amostras: 600 a 256/128 (o número de sempre) e, em qualquer geometria, mais de um salto anunciado
        let entrada = [Int16](repeating: 100, count: 2 * c.frameLength + 88)
        let anunciado = s.outputCount(forInput: entrada.count)
        try #require(anunciado > 0, "o teste precisa de saída anunciada para ter um buffer menor")
        var pequeno = [Int16](repeating: 0, count: anunciado - 1)
        #expect(throws: VoiceNoiseSuppressor.Failure.outputBufferTooSmall) {
            try entrada.withUnsafeBufferPointer { inp in try pequeno.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
        }
        #expect(s.flushCount == 0)
    }

    @Test("M4-01: o `process` depois do `flush`, sem `scrub`, é recusado (`flushed`) sem consumir nem escrever; o `scrub` reabre o fluxo", arguments: VoiceNoiseSuppressorTests.configs)
    func processDepoisDoFlush(_ c: Config) throws {
        let s = try c.make()
        let entrada = [Int16](repeating: 100, count: 2 * c.frameLength + 88)
        var saida = [Int16](repeating: 0, count: s.outputCount(forInput: entrada.count))
        _ = try entrada.withUnsafeBufferPointer { inp in try saida.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
        var cauda = [Int16](repeating: 0, count: s.flushCount)
        _ = try cauda.withUnsafeMutableBufferPointer { try s.flush(into: $0) }
        // Sem a recusa, este `process` escreveria um salto além do que o `outputCount` anuncia (o estado depois do `flush` não é o do fluxo).
        let anunciado = s.outputCount(forInput: entrada.count)
        var sentinela = [Int16](repeating: 0x5A5A, count: max(0, anunciado) + 4 * c.frameLength)
        #expect(throws: VoiceNoiseSuppressor.Failure.flushed) {
            try entrada.withUnsafeBufferPointer { inp in
                try sentinela.withUnsafeMutableBufferPointer { try s.process(inp, into: UnsafeMutableBufferPointer(rebasing: $0[0..<max(0, anunciado)])) }
            }
        }
        #expect(sentinela.allSatisfy { $0 == 0x5A5A }, "a recusa escreveu na saída")
        #expect(s.flushCount == 0, "a recusa consumiu a entrada")
        s.scrub()
        var depois = [Int16](repeating: 0, count: s.outputCount(forInput: entrada.count))
        let escritas = try entrada.withUnsafeBufferPointer { inp in try depois.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
        #expect(escritas == depois.count)
    }

    /// TASK-55 (mutante `VoiceNoiseSuppressor.swift:280` ROR `slotFrames == 0` → `!= 0`): durante a 1ª subjanela (`frames < subwindows[0]`),
    /// apenas a subjanela 0 foi iniciada (`slotsUsed == 1`). Com o mutante `!= 0`, no 3º quadro (`slotFrames == 2`) `slotsUsed` sobe para 2 e
    /// lê a subjanela 1 ainda zerada (`minAt[1] == 0`), derrubando `minimum` para 0, `noise` para `ε = 1` e o ganho para `~1.0` no bin do sinal.
    /// Com um seno estacionário exato no bin `k = 16`, o original mantém `gain ≈ 0,41` no 3º quadro (< 0,60) e atenua o trecho `[h, 2h)` em ~9,6 dB;
    /// o mutante aplica `gain ≈ 1,0` e cai para ~4,1 dB.
    @Test("TASK-55 · 1ª subjanela usa só o slot 0: no 3º quadro o ganho do seno estacionário no bin 16 segue atenuado (não lê slots vazios zerados)", arguments: VoiceNoiseSuppressorTests.configs)
    func firstSubwindowUsesOnlyStartedSlot(_ c: Config) throws {
        let s = try c.make()
        let n = c.frameLength, h = c.hop, bins = n / 2 + 1, gainAt = 4 * n + 4 * bins
        let bin = 16
        let amplitude = 10_000.0
        let input = Self.pcm((0..<(3 * h)).map { amplitude * sin(2 * Double.pi * Double(bin) * Double($0) / Double(n)) })
        var out = [Int16](repeating: 0, count: 4 * n)
        // 3 quadros = 3·h amostras (quadro 0: slotFrames 0; quadro 1: 1; quadro 2: 2 — ainda dentro da 1ª subjanela em toda geometria)
        let written = try input.withUnsafeBufferPointer { inp in try out.withUnsafeMutableBufferPointer { try s.process(inp, into: $0) } }
        try #require(written == 2 * h, "3·h amostras devem emitir exatamente 2·h amostras")
        let gainAtFrame2 = s.withState { raw in Double(raw.load(fromByteOffset: 4 * (gainAt + bin), as: Float.self)) }
        #expect(gainAtFrame2 < 0.60, "ganho no 3º quadro foi \(gainAtFrame2): com slotsUsed avançando na 1ª subjanela o mínimo cai a 0 e o ganho vai a ~1,0")
        // e a atenuação na saída PCM do 2º bloco `[h, 2h)` (sobreposição dos quadros 1 e 2) confirma o efeito no áudio real (~9,6 dB vs ~4,1 dB no mutante)
        let emitted = Array(out[0..<written])
        let drop = Self.dropDb(input: input, output: emitted, [h..<(2 * h)])
        #expect(drop >= 7.0, "queda no bloco [h, 2h) foi \(drop) dB (esperado ≥ 7,0 dB; mutante cai para ~4,1 dB)")
    }

    /// TASK-55 (mutante `VoiceNoiseSuppressor.swift:302` CLC `k > 0 && k < bins - 1` → `||`): os bins reais DC (`k == 0`) e Nyquist
    /// (`k == bins - 1 == n / 2`) não têm espelho em `n - k` — para Nyquist, `n - (bins - 1) == bins - 1`, então o mutante aplica `gain` duas
    /// vezes (`gain² = 0,0625`, −24 dB) em vez de uma (`gain = 0,25`, −12 dB). Em regime estacionário (após 2 s), o sinal alternado `+A, −A, …`
    /// deve cair exatamente no piso de −12 dB (11,5–12,5 dB); o mutante derruba para ~19,5 dB, furando o piso declarado.
    @Test("TASK-55 · bin Nyquist (k = bins − 1) recebe o ganho uma única vez: sinal alternado estacionário respeita o piso de −12 dB (não cai para gain²)", arguments: VoiceNoiseSuppressorTests.configs)
    func nyquistBinReceivesGainOnce(_ c: Config) throws {
        let total = 2 * c.rate + 3 * c.frameLength
        let amplitude: Int16 = 10_000
        let input: [Int16] = (0..<total).map { $0.isMultiple(of: 2) ? amplitude : -amplitude }
        let output = try Self.run(input, c)
        let steady = (2 * c.rate)..<(2 * c.rate + 2 * c.frameLength)
        let drop = Self.dropDb(input: input, output: output, [steady])
        #expect(drop >= 11.5 && drop <= 12.5, "queda do sinal Nyquist foi \(drop) dB (esperado ~12,04 dB no piso −12 dB; mutante gain² cai ~19,5 dB)")
    }
}
