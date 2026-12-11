import Foundation

/// O supressor de ruído da captura do áudio selado (TASK-129, Q2a e Q3; dono, 16/11: «reduzir ruído e limpar a voz», por «supressão própria», sem recurso do
/// sistema; o desenho fechado é o `DECISOES-SUPRESSAO.md` S3, levado à `spec-audio-compor.md`). DSP nosso, em Swift puro como o `SampleRateConverter` e o
/// `VoiceHighPass`, na taxa do codec, para entrar depois da passa-alta e antes do codec (a ligação no `VoiceCaptureConverter` é a Q2b).
///
/// **O que é:** um supressor de ruído ESTACIONÁRIO (ventilador, ar-condicionado, chiado) por ganho espectral. Não é isolamento de voz: fala de outra pessoa,
/// música e ruído que muda rápido não saem; reduz o ruído de fundo constante, não o remove. Som estacionário é tratado como ruído: um tom sustentado por
/// mais de ~1,5 s (assobio, nota longa) cai até 12 dB (limite declarado).
///
/// **A geometria (Q3, M2):** o quadro e o salto (50 %) são um valor FECHADO, `Geometry`: 256/128 (a de 8 kHz), 512/256 (a de 24 kHz, escolhida pela medida M2; e a
/// reserva de 16 kHz) e 1024/512 (a reserva de 44,1 kHz); outra não é representável. O quadro é potência de 2 (a FFT é radix-2). As constantes do algoritmo NÃO
/// mudam com a geometria nem se escalam (a M2 mediu e passou os árbitros assim); só o que é TEMPO se escala: a janela do mínimo, 1,5 s, vira
/// `round(1,5·taxa/salto)` quadros (`subwindowLengths`; 94 a 8 kHz com 256/128, 141 a 24 kHz com 512/256).
///
/// **O algoritmo (S3), descrito para a geometria de 8 kHz (n = 256, salto h = 128):** janela de análise e de síntese = raiz da Hann PERIÓDICA,
/// `w[i] = √(0,5·(1 − cos(2πi/n)))` (`w²` somado com o vizinho a `h` dá 1: a reconstrução é exata com o ganho 1). FFT própria, radix-2, de n pontos,
/// em `Float`, com as tabelas calculadas por fórmula. Por bin (n/2 + 1, de 0 a n/2, espelhados em n − k): a potência suavizada `P ← 0,70·P + 0,30·|X|²`
/// (P nasce 0, o estado zerado); o ruído = o mínimo de `P` nas 3 subjanelas (32/31/31 quadros a 8 kHz, 1,5 s; vale o mínimo das subjanelas já começadas: a
/// atual e as duas anteriores, sem semente) × o viés + `ε = 1` (o viés: 1,5 enquanto a 1ª janela de 1,5 s não se completou, 3,0 depois); o ganho de Wiener `G = ξ/(1+ξ)` com o a priori decision-directed
/// `ξ = 0,98·G₋₁²·γ₋₁ + 0,02·max(γ − 1, 0)`, `γ = |X|²/ruído`, e o piso `G ≥ 0,25` (−12 dB, a supressão máxima por construção; o `G₋₁` guardado é o
/// aplicado, já com o piso). Saída em `Int16`: o valor não finito vira 0, depois arredonda e grampeia em ± 32 767 (ganho ≤ 1 por bin NÃO limita o pico no tempo).
///
/// **O atraso e as contas (o contrato que a Q2b usa no `AudioRateConverting`):** o primeiro quadro começa h amostras ANTES do sinal (meio quadro de
/// zeros), e as h amostras que ele finaliza (o passado inexistente) não saem: essa é a compensação do atraso algorítmico de h (`latency`, o salto), por
/// contador (`consumed`/`produced`), e não «na primeira chamada». A amostra n de saída corresponde à amostra n de entrada; N de entrada dão N de saída
/// (o `process` mais o `flush`). Depois de `consumed` amostras recebidas, saíram `max(0, h·⌊consumed/h⌋ − h)`: a saída anda de h em h, entre
/// h e n − 1 amostras atrás da entrada. As três contas são EXATAS: `outputCount(forInput:)` (o que o próximo `process` escreve), `flushCount` (o que o
/// `flush` escreve agora) e `flushCount(afterInput:)` (o que o `flush` escreveria depois de mais `n` amostras: o decorador que põe o conversor de taxa
/// antes soma o `flushCount` do conversor por ela). O `flush` completa o quadro com zeros e escoa a cauda; depois dele, só `scrub()`.
///
/// **Zeragem (S4.9):** todo o estado derivado do áudio mora num `Data` só, de tamanho fixo PARA A GEOMETRIA (4n + 6·(n/2 + 1) `Float`: 7 192 B a 256, 14 360 B a
/// 512, 28 696 B a 1024), alocado uma vez no `init` (nunca cresce nem realoca): a janela em curso (que é a FIFO do atraso), a cauda da soma, os re/im da FFT,
/// `P`, os mínimos das 3 subjanelas, o ganho e a razão do quadro anterior. O `scrub()` zera tudo por `secureScrub` e volta os contadores ao começo do fluxo
/// (gravação nova não herda nada); o `deinit` zera. Zerar no fim, no cancelar e no erro é de quem é dono (o gravador chama o `scrub` do conversor nesses
/// pontos). As tabelas (janela, giros, permutação de bits) são constantes, sem áudio: uma por geometria, calculadas uma vez. As variáveis locais dos laços não
/// se controlam, como as do conversor de taxa.
@_spi(SealboxInternal) public final class VoiceNoiseSuppressor {
    public enum Failure: Error, Equatable {
        case outputBufferTooSmall   // o buffer de saída é menor que a contagem anunciada: nada é consumido
        case unsupportedRate        // a taxa não é positiva, ou a janela de 1,5 s não chega a 3 quadros (cada subjanela tem de ter ao menos 1)
        case flushed                // `process` depois do `flush`, sem `scrub` (M4-01): o fluxo acabou e a contagem anunciada não vale mais; nada é consumido
    }

    /// O quadro e o salto (50 %) admitidos, e só eles (Q3, M2): 256/128 (8 kHz), 512/256 (24 kHz, a da produção, `VoiceCaptureConverter`; reserva de 16 kHz), 1024/512 (reserva de 44,1 kHz).
    public enum Geometry: CaseIterable, Sendable {
        case frame256, frame512, frame1024

        /// O quadro, em amostras (potência de 2: a FFT é radix-2).
        public var frameLength: Int {
            switch self {
            case .frame256: return 256
            case .frame512: return 512
            case .frame1024: return 1_024
            }
        }

        /// O salto, em amostras (meio quadro).
        public var hop: Int { frameLength / 2 }

        /// O atraso compensado, em amostras: o salto.
        public var latency: Int { hop }

        /// Os bins de 0 a n/2.
        var bins: Int { frameLength / 2 + 1 }

        /// As tabelas (constantes, sem áudio) desta geometria.
        var tables: Tables {
            switch self {
            case .frame256: return Self.tables256
            case .frame512: return Self.tables512
            case .frame1024: return Self.tables1024
            }
        }

        private static let tables256 = Tables(frameLength: 256)
        private static let tables512 = Tables(frameLength: 512)
        private static let tables1024 = Tables(frameLength: 1_024)
    }

    /// As tabelas de um quadro: a janela, os giros da FFT e a permutação de bits (`log2(n)` bits).
    struct Tables {
        let window: [Float], cosTable: [Float], sinTable: [Float], bitReverse: [Int]

        init(frameLength n: Int) {
            window = (0..<n).map { Float((0.5 * (1 - cos(2 * Double.pi * Double($0) / Double(n)))).squareRoot()) }
            cosTable = (0..<(n / 2)).map { Float(cos(2 * Double.pi * Double($0) / Double(n))) }
            sinTable = (0..<(n / 2)).map { Float(sin(2 * Double.pi * Double($0) / Double(n))) }
            let bits = n.trailingZeroBitCount
            bitReverse = (0..<n).map { i in
                var r = 0, v = i
                for _ in 0..<bits { r = (r << 1) | (v & 1); v >>= 1 }
                return r
            }
        }
    }

    static let smoothing: Float = 0.70              // P ← s·P + (1 − s)·|X|² (v3, D1: 0,85 perdia 8,27 dB nos 32 ms iniciais da sílaba)
    static let minimumBias: Float = 3.0             // 18/11, depois da 1ª janela: o 1,5 subestimava o ruído em ~3,2 dB e deixava tons isolados (o 3c); 3,0 erra −0,17 dB
    // 18/11: o viés enquanto a 1ª janela do mínimo (1,5 s) não se completou, o de produção até 18/11. Ali o «mínimo» pode ser a própria fala (quem já fala ao
    // apertar), e o 3,0 a tratava como ruído: a 1ª sílaba perdia ~8,2 dB (com 1,5, 3,1) e o tom desde t = 0 (o 3d), 8,76 dB nos 300 ms (com 1,5, 3,22)
    static let settlingBias: Float = 1.5
    static let epsilon: Float = 1                   // em unidades de amostra Int16 ao quadrado
    static let priorWeight: Float = 0.98            // α do decision-directed
    static let gainFloor: Float = 0.25              // −12 dB

    /// Os quadros das 3 subjanelas do mínimo: a janela de 1,5 s EM TEMPO são `round(1,5·taxa/salto)` quadros, que em inteiro (exato, sem ponto flutuante) é
    /// `⌊(3·taxa + salto) / (2·salto)⌋` (meio para cima), repartidos como `[base + 1 se sobra ≥ 1, base + 1 se sobra = 2, base]` (o que sobra da divisão por 3 vai
    /// para as primeiras): 94 = 32/31/31 a 8 kHz com 256/128, 141 = 47/47/47 a 24 kHz com 512/256 (o da produção), 70 = 24/23/23 a 24 kHz com 1024/512. `nil` se a taxa
    /// não é positiva ou se a janela não chega a 3 quadros (uma subjanela de 0 quadros nunca viraria a vez).
    static func subwindowLengths(geometry: Geometry, sampleRate: Int) -> [Int]? {
        guard sampleRate > 0, sampleRate <= Int.max / 4 else { return nil }
        let total = (3 * sampleRate + geometry.hop) / (2 * geometry.hop)
        guard total >= 3 else { return nil }
        let base = total / 3, rest = total % 3
        return [base + (rest > 0 ? 1 : 0), base + (rest > 1 ? 1 : 0), base]
    }

    /// A geometria desta instância (o quadro, o salto e o atraso).
    public let geometry: Geometry
    /// Os quadros das 3 subjanelas do mínimo, da geometria e da taxa.
    let subwindows: [Int]

    private let n: Int, h: Int, bins: Int
    private let tables: Tables

    // O mapa do estado, em `Float`: [janela n][soma n][re n][im n][P bins][mínimos 3 × bins][ganho bins][razão bins] (bins = n/2 + 1).
    private let winAt = 0, accAt: Int, reAt: Int, imAt: Int
    private let powerAt: Int, minAt: Int, gainAt: Int, gammaAt: Int

    private let smoothing: Float
    private let settlingBias: Float, bias: Float
    private var state: Data
    private var fill: Int           // amostras na janela em curso (nasce com o meio quadro de zeros)
    private var consumed = 0        // amostras recebidas
    private var produced = 0        // amostras escritas
    private var flushed = false     // o `flush` fechou o fluxo; só o `scrub` o reabre
    private var frames = 0          // quadros analisados
    private var slot = 0            // a subjanela em curso
    private var slotFrames = 0      // quadros já na subjanela em curso
    private var slotsUsed = 0       // subjanelas já começadas (até 3)

    /// O ponto de teste interno do árbitro 1: o ganho forçado a 1 (a análise roda igual; só o ganho aplicado muda).
    var unityGainForTesting = false

    /// A taxa é a do sinal que entra (a do codec); ela só decide o tamanho da janela do mínimo (1,5 s). Recusa, tipado, a taxa que não cabe (`unsupportedRate`).
    public convenience init(geometry: Geometry, sampleRate: Int) throws {
        try self.init(geometry: geometry, sampleRate: sampleRate, smoothing: Self.smoothing, settlingBias: Self.settlingBias, bias: Self.minimumBias)
    }

    /// Só para as medidas (M1, M4): a suavização e os vieses (o de antes e o de depois da 1ª janela do mínimo) trocados. A produção usa o `init(geometry:sampleRate:)`.
    init(geometry: Geometry, sampleRate: Int, smoothing: Float, settlingBias: Float, bias: Float) throws {
        guard let windows = Self.subwindowLengths(geometry: geometry, sampleRate: sampleRate) else { throw Failure.unsupportedRate }
        let n = geometry.frameLength, bins = geometry.bins
        self.geometry = geometry
        subwindows = windows
        self.n = n
        h = geometry.hop
        self.bins = bins
        tables = geometry.tables
        accAt = n
        reAt = 2 * n
        imAt = 3 * n
        powerAt = 4 * n
        minAt = powerAt + bins
        gainAt = minAt + 3 * bins
        gammaAt = gainAt + bins
        self.smoothing = smoothing
        self.settlingBias = settlingBias
        self.bias = bias
        fill = geometry.hop
        state = Data(count: (gammaAt + bins) * MemoryLayout<Float>.size)
    }

    deinit { state.secureScrub() }

    /// Quantas amostras o próximo `process` escreve para `n` amostras de entrada (exato).
    public func outputCount(forInput n: Int) -> Int {
        max(0, (consumed + n) / h * h - h) - produced
    }

    /// Quantas amostras o `flush` escreve agora (exato).
    public var flushCount: Int { flushCount(afterInput: 0) }

    /// Quantas amostras o `flush` escreveria depois de mais `n` amostras de entrada, somando o que o `process` delas escreve (exato): `consumed + n − produced`.
    public func flushCount(afterInput n: Int) -> Int { consumed + n - produced }

    /// Trata um bloco de qualquer tamanho; devolve quantas amostras escreveu (`outputCount(forInput:)`). A entrada e a saída não podem se sobrepor.
    /// Buffer menor ⇒ `outputBufferTooSmall`; depois do `flush` sem `scrub` ⇒ `flushed`; nos dois, sem consumir.
    public func process(_ input: UnsafeBufferPointer<Int16>, into output: UnsafeMutableBufferPointer<Int16>) throws -> Int {
        guard !flushed else { throw Failure.flushed }
        let count = outputCount(forInput: input.count)
        guard output.count >= count else { throw Failure.outputBufferTooSmall }
        var written = 0
        state.withUnsafeMutableBytes { raw in
            let f = raw.bindMemory(to: Float.self)
            for sample in input {
                f[winAt + fill] = Float(sample)
                fill += 1
                if fill == n { written += step(f, into: output, at: written, limit: Int.max) }
            }
        }
        consumed += input.count
        produced += written
        return written
    }

    /// Fecha o fluxo: completa o quadro com zeros e escoa a cauda (`flushCount` amostras). Buffer menor ⇒ `outputBufferTooSmall`.
    public func flush(into output: UnsafeMutableBufferPointer<Int16>) throws -> Int {
        let count = flushCount
        guard output.count >= count else { throw Failure.outputBufferTooSmall }
        var written = 0
        state.withUnsafeMutableBytes { raw in
            let f = raw.bindMemory(to: Float.self)
            while written < count {
                for i in fill..<n { f[winAt + i] = 0 }
                fill = n
                written += step(f, into: output, at: written, limit: consumed)
            }
        }
        produced += written
        flushed = true
        return written
    }

    /// Zera o estado, não-elidível, e volta ao começo do fluxo.
    public func scrub() {
        state.secureScrub()
        flushed = false
        fill = h
        consumed = 0
        produced = 0
        frames = 0
        slot = 0
        slotFrames = 0
        slotsUsed = 0
    }

    /// O estado, para o teste conferir a zeragem física, o tamanho fixo e o endereço.
    func withState<R>(_ body: (UnsafeRawBufferPointer) -> R) -> R { state.withUnsafeBytes(body) }

    // MARK: o quadro

    /// A janela está cheia: analisa, aplica o ganho, sintetiza e soma; escreve as h amostras que ficaram prontas (as de índice ≥ 0, a compensação do
    /// atraso, e < `limit`) a partir de `output[at]`; e anda meio quadro. Devolve quantas escreveu.
    private func step(_ f: UnsafeMutableBufferPointer<Float>, into output: UnsafeMutableBufferPointer<Int16>, at: Int, limit: Int) -> Int {
        for i in 0..<n {
            f[reAt + i] = f[winAt + i] * tables.window[i]
            f[imAt + i] = 0
        }
        fft(f, inverse: false)
        applyGain(f)
        fft(f, inverse: true)
        for i in 0..<n { f[accAt + i] += f[reAt + i] * tables.window[i] }
        frames += 1
        // As amostras prontas são as de índice absoluto [h·(frames − 1) − latency, + h).
        let first = (frames - 1) * h - geometry.latency
        var written = 0
        for i in 0..<h where first + i >= 0 && first + i < limit {
            output[at + written] = Self.pcm16(f[accAt + i])
            written += 1
        }
        for i in 0..<h {
            f[accAt + i] = f[accAt + h + i]
            f[accAt + h + i] = 0
            f[winAt + i] = f[winAt + h + i]
        }
        fill = h
        return written
    }

    /// A saída em `Int16` (S3): o valor não finito vira 0, o resto é arredondado e grampeado em ±32767 (o ganho ≤ 1 por bin não limita o pico no tempo).
    static func pcm16(_ v: Float) -> Int16 {
        let r = v.isFinite ? v.rounded() : 0
        return Int16(max(-32_767, min(32_767, r)))
    }

    /// O ganho por bin (S3), espelhado em n − k.
    private func applyGain(_ f: UnsafeMutableBufferPointer<Float>) {
        if slotFrames == 0 { slotsUsed = min(3, slotsUsed + 1) }
        // a 1ª janela do mínimo se completou quando os quadros já analisados (`frames`, o contador que volta a 0 no `scrub`) somam as 3 subjanelas: sem estado novo
        let bias = frames < subwindows[0] + subwindows[1] + subwindows[2] ? settlingBias : self.bias
        for k in 0..<bins {
            let re = f[reAt + k], im = f[imAt + k]
            let power = re * re + im * im
            let p = smoothing * f[powerAt + k] + (1 - smoothing) * power
            f[powerAt + k] = p
            let mine = minAt + slot * bins + k
            f[mine] = slotFrames == 0 ? p : min(f[mine], p)
            var minimum = f[mine]
            for s in 0..<slotsUsed { minimum = min(minimum, f[minAt + s * bins + k]) }
            let noise = bias * minimum + Self.epsilon
            let gamma = power / noise
            let previous = f[gainAt + k]
            let xi = Self.priorWeight * previous * previous * f[gammaAt + k] + (1 - Self.priorWeight) * max(gamma - 1, 0)
            var gain = max(xi / (1 + xi), Self.gainFloor)
            f[gainAt + k] = gain
            f[gammaAt + k] = gamma
            if unityGainForTesting { gain = 1 }
            f[reAt + k] *= gain
            f[imAt + k] *= gain
            if k > 0 && k < bins - 1 {
                f[reAt + n - k] *= gain
                f[imAt + n - k] *= gain
            }
        }
        slotFrames += 1
        if slotFrames == subwindows[slot] {
            slot = (slot + 1) % 3
            slotFrames = 0
        }
    }

    /// A FFT radix-2 no lugar, sobre re/im do estado (`inverse`: o giro conjugado e a divisão por n).
    private func fft(_ f: UnsafeMutableBufferPointer<Float>, inverse: Bool) {
        let re = reAt, im = imAt
        for i in 0..<n {
            let j = tables.bitReverse[i]
            if j > i {
                f.swapAt(re + i, re + j)
                f.swapAt(im + i, im + j)
            }
        }
        var size = 2
        while size <= n {
            let half = size / 2, stride = n / size
            for start in Swift.stride(from: 0, to: n, by: size) {
                for j in 0..<half {
                    let c = tables.cosTable[j * stride]
                    let s = inverse ? tables.sinTable[j * stride] : -tables.sinTable[j * stride]
                    let a = start + j, b = a + half
                    let tr = f[re + b] * c - f[im + b] * s
                    let ti = f[re + b] * s + f[im + b] * c
                    f[re + b] = f[re + a] - tr
                    f[im + b] = f[im + a] - ti
                    f[re + a] += tr
                    f[im + a] += ti
                }
            }
            size *= 2
        }
        if inverse {
            let scale = 1 / Float(n)
            for i in 0..<n {
                f[re + i] *= scale
                f[im + i] *= scale
            }
        }
    }
}
