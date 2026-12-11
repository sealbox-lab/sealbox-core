import Foundation

/// O conversor de taxa do áudio selado: a taxa do hardware (44,1 kHz, 48 kHz…) → a do codec (24 kHz, `SealedAudioCodec.current`) na captura, e a do codec → a taxa de saída na reprodução. Nosso,
/// sem `AVAudioConverter` (decisão da sessão a partir da P13 da spec-audio-compor, achado 5).
///
/// **O critério** (o mais simples que preserva voz): reamostragem por interpolação limitada em banda, `y(t) = Σ x[i]·h(t − i)` (J. O. Smith,
/// «Digital Audio Resampling Home Page», <https://ccrma.stanford.edu/~jos/resample/Theory_Ideal_Bandlimited_Interpolation.html>: o sinal de banda
/// limitada se reconstrói de suas amostras por `x̂(t) = Σ x(nTs)·hs(t − nTs)`), com `h` um FIR passa-baixa feito pelo método da janela (a página
/// <https://ccrma.stanford.edu/~jos/resample/Implementation.html>: «a symmetric finite-impulse-response (FIR) filter (designed by the window method
/// based on a Kaiser window)»; ali um «zero-crossing» é um múltiplo de `tc = 0.5/fc`, `fc` o corte em ciclos por amostra). Dois desvios dela, pela
/// menor superfície: a janela é a de **Hamming** (a0 = 0,54, a1 = 0,46: <https://en.wikipedia.org/wiki/Window_function>, «The original Hamming window
/// would have a0 = 0.54 and a1 = 0.46», sem a função de Bessel do Kaiser), e o núcleo se calcula direto (sem a tabela e a interpolação linear dela).
/// Um só desenho serve às duas direções: o corte é `β·min(1, saída/entrada)` da banda da entrada (β = 0,9, ou seja, 10,8 kHz de corte para 24 kHz e 3,6 kHz para os 8 kHz dos testes), então
/// descer filtra ANTES de reduzir (corta o alias) e subir filtra as imagens; o núcleo tem `Z = 10` zero-crossings por lado (os «poucos taps»: 133 a 48 kHz
/// → 8 kHz, 25 a 8 kHz → 48 kHz). A mesma taxa nos dois lados é o filtro com corte 1, que é a identidade exata.
///
/// **O árbitro** não é bit a bit (o filtro do ffmpeg é outro): é a resposta medida a um seno abaixo e acima da banda, contra o ffmpeg 8.0.1 (o KAT dos
/// testes, gerado por script). **Tolerâncias:** de 300 a 3000 Hz o ganho fica a 0,5 dB do do ffmpeg; em 3400 Hz, até 3 dB abaixo; de 5000 Hz para
/// cima (alias na descida, imagem na subida), abaixo de -54 dB (o pior caso medido é -56,4 dB). Esses números são MEDIDAS do nosso filtro com folga (não vêm de uma norma); o que a fonte
/// sustenta é o método.
///
/// **Em blocos** (a captura chega aos pedaços, a reprodução decodifica aos pedaços): `convert` recebe um bloco e escreve exatamente `outputCount(forInput:)`
/// amostras; o resultado de qualquer divisão em blocos é igual, bit a bit, ao de uma vez. A saída tem fase zero (a amostra `m` é o sinal em `m·in/out`,
/// sem atraso de grupo); por isso cada saída espera `half` amostras de entrada à frente, e o `flush` fecha o fluxo completando o futuro com zeros
/// (total: `⌈N·out/in⌉`). O custo (um seno por tap) é estimado, não medido.
///
/// **Zeragem:** o histórico de entrada que atravessa os blocos é áudio: mora num buffer de tamanho fixo (nunca cresce), zerado no `scrub()` e no `deinit`.
@_spi(SealboxInternal) public final class SampleRateConverter {
    public enum Failure: Error, Equatable {
        case unsupportedRate        // fora de 1…384000 Hz
        case outputBufferTooSmall   // o buffer de saída é menor que `outputCount(forInput:)`: nada é consumido
    }

    private static let maxRate = 384_000
    private static let passband = 0.9       // β: o corte, em fração da banda da menor das duas taxas
    private static let zeroCrossings = 10.0 // Z: zero-crossings do sinc por lado

    private let inRate: Int
    private let outRate: Int
    private let cutoff: Double              // em ciclos por amostra de ENTRADA × 2 (1 = a banda inteira da entrada)
    private let half: Int                   // o núcleo vale em |u| < half (amostras de entrada)
    private var history: Data               // as últimas `historyCount` amostras de entrada (Int16), zeradas no início
    private let historyCount: Int
    private var consumed = 0                // amostras de entrada já recebidas
    private var produced = 0                // amostras de saída já escritas

    public init(inputRate: Int, outputRate: Int) throws {
        guard (1...Self.maxRate).contains(inputRate), (1...Self.maxRate).contains(outputRate) else { throw Failure.unsupportedRate }
        inRate = inputRate
        outRate = outputRate
        cutoff = inputRate == outputRate ? 1 : Self.passband * min(1, Double(outputRate) / Double(inputRate))
        half = Int((Self.zeroCrossings / cutoff).rounded(.up))
        historyCount = 2 * half + inputRate / outputRate + 3
        history = Data(count: 2 * historyCount)
    }

    deinit { history.secureScrub() }

    /// Quantas amostras `convert` escreve para um bloco de `n` amostras de entrada (exato).
    public func outputCount(forInput n: Int) -> Int {
        let limit = max(0, consumed + n - half)
        return max(0, ceilDiv(limit * outRate, inRate) - produced)
    }

    /// Quantas amostras o `flush` escreve agora (exato).
    public var flushCount: Int { max(0, ceilDiv(consumed * outRate, inRate) - produced) }

    /// Quantas amostras o `flush` escreveria depois de um `convert` de mais `n` amostras (exato): o `flushCount` de depois, sabido antes. O teto da
    /// gravação o reserva (TASK-129 Q2b: o que entrou no conversor sai no clipe, em vez de ser descartado mudo no fim).
    public func flushCount(afterInput n: Int) -> Int {
        max(0, ceilDiv((consumed + n) * outRate, inRate) - produced - outputCount(forInput: n))
    }

    /// Converte um bloco; devolve quantas amostras escreveu (`outputCount(forInput:)`). Buffer menor ⇒ `outputBufferTooSmall`, sem consumir.
    public func convert(_ input: UnsafeBufferPointer<Int16>, into output: UnsafeMutableBufferPointer<Int16>) throws -> Int {
        let count = outputCount(forInput: input.count)
        guard output.count >= count else { throw Failure.outputBufferTooSmall }
        write(count, from: input, into: output)
        remember(input)
        consumed += input.count
        return count
    }

    /// Fecha o fluxo: escreve as amostras que faltam (o futuro é silêncio). Buffer menor ⇒ `outputBufferTooSmall`.
    public func flush(into output: UnsafeMutableBufferPointer<Int16>) throws -> Int {
        let count = flushCount
        guard output.count >= count else { throw Failure.outputBufferTooSmall }
        write(count, from: UnsafeBufferPointer(start: nil, count: 0), into: output)
        return count
    }

    /// Zera o histórico, não-elidível, e volta ao começo do fluxo.
    public func scrub() {
        history.secureScrub()
        consumed = 0
        produced = 0
    }

    /// O histórico de entrada, para o teste conferir a zeragem física.
    func withHistory<R>(_ body: (UnsafeRawBufferPointer) -> R) -> R { history.withUnsafeBytes(body) }

    // MARK: cálculo

    private func ceilDiv(_ a: Int, _ b: Int) -> Int { (a + b - 1) / b }

    /// O núcleo: `h(u) = c·sinc(c·u)·hamming(u)`, `sinc(x) = sin(πx)/(πx)`, nulo fora de |u| < half.
    private func kernel(_ u: Double) -> Double {
        let x = cutoff * u
        let sinc = x == 0 ? 1 : sin(Double.pi * x) / (Double.pi * x)
        return cutoff * sinc * (0.54 + 0.46 * cos(Double.pi * u / Double(half)))
    }

    /// Escreve as próximas `count` amostras de saída, lendo a entrada pelo histórico e pelo bloco (índices absolutos; antes do começo e depois do fim = 0).
    private func write(_ count: Int, from block: UnsafeBufferPointer<Int16>, into output: UnsafeMutableBufferPointer<Int16>) {
        let blockStart = consumed
        let historyStart = consumed - historyCount
        history.withUnsafeBytes { raw in
            func sample(_ i: Int) -> Double {
                if i >= blockStart { return i - blockStart < block.count ? Double(block[i - blockStart]) : 0 }
                if i >= historyStart { return Double(raw.loadUnaligned(fromByteOffset: 2 * (i - historyStart), as: Int16.self)) }
                return 0
            }
            for k in 0..<count {
                let m = produced + k
                let base = (m * inRate) / outRate
                let frac = Double((m * inRate) % outRate) / Double(outRate)
                var acc = 0.0
                for i in (base - half + 1)...(base + half) { acc += sample(i) * kernel(Double(base - i) + frac) }
                output[k] = Int16(max(-32768, min(32767, acc.rounded())))
            }
        }
        produced += count
    }

    /// Guarda no histórico as últimas `historyCount` amostras de entrada (as de antes + o bloco).
    private func remember(_ block: UnsafeBufferPointer<Int16>) {
        let n = block.count
        let total = historyCount
        history.withUnsafeMutableBytes { raw in
            let h = raw.bindMemory(to: Int16.self)
            if n >= total {
                for j in 0..<total { h[j] = block[n - total + j] }
            } else {
                for j in 0..<(total - n) { h[j] = h[j + n] }
                for j in 0..<n { h[total - n + j] = block[j] }
            }
        }
    }
}
