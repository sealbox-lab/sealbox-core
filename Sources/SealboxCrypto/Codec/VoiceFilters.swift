import Foundation

/// O filtro da captura do áudio selado (TASK-129, Q1; dono, 16/11: «precisa melhorar a qualidade do áudio no sentido de reduzir ruído e limpar a
/// voz», com o áudio 100% do app, sem recurso do sistema): DSP nosso, em Swift puro como o `SampleRateConverter`, antes do codec. O decoder, o
/// `AudioClip` e o fio não o veem: o codificador só recebe o PCM já filtrado.
///
/// **A passa-alta** tira o que não é voz abaixo dela: o rumble, o DC e o ruído de manuseio. É um biquad de 2ª ordem, Butterworth (a resposta de magnitude mais
/// plana na banda passante: <https://en.wikipedia.org/wiki/Butterworth_filter>, a tabela dos polinômios normalizados dá `s² + √2·s + 1` para a ordem 2), a 90 Hz,
/// na taxa do codec (24 kHz, `SealedAudioCodec.current`), depois do conversor de taxa. Os coeficientes saem das fórmulas do «Audio EQ Cookbook» de Robert Bristow-Johnson
/// (<https://www.w3.org/TR/audio-eq-cookbook/>, W3C Note, filtro HPF: `H(s) = s² / (s² + s/Q + 1)`, digitalizado pela bilinear com a correção de
/// distorção de frequência): `ω0 = 2π·f0/fs`, `α = sin ω0 / (2Q)`, `b0 = b2 = (1 + cos ω0)/2`, `b1 = −(1 + cos ω0)`, `a0 = 1 + α`, `a1 = −2 cos ω0`,
/// `a2 = 1 − α`, tudo dividido por `a0`; Butterworth é `Q = 1/√2` (`s² + s/Q + 1` com `Q = 1/√2` é `s² + √2·s + 1`). Nada digitado de memória: o teste confere
/// os coeficientes contra a outra derivação (a bilinear com `K = tan(π·f0/fs)`), e a resposta a senos contra o Butterworth analógico.
///
/// **O corte de 90 Hz** é uma escolha do desenho, não de uma norma: a pergunta «onde fica a fundamental da voz» **não foi verificada em fonte**; 90 Hz fica
/// abaixo das fundamentais típicas e acima do rumble, e o que o filtro faz está medido (30 Hz cai ≥ 12 dB, 200 Hz perde ≤ 1 dB, de 300 a 3 400 Hz ≤ 0,5 dB).
///
/// **Zeragem:** o estado da passa-alta (as duas amostras de atraso) deriva do áudio e se zera por `secureScrub` no `scrub()` e no `deinit`. As variáveis
/// locais do laço de `process` (as mesmas duas amostras, nos registradores ou na pilha) não se controlam, como as do conversor de taxa.
@_spi(SealboxInternal) public final class VoiceHighPass {
    public enum Failure: Error, Equatable {
        case unsupportedRate    // o corte não cabe abaixo da metade da taxa (fs ≤ 2·f0), ou a taxa não é positiva
    }

    /// O corte de -3 dB, em Hz.
    public static let cutoffHz = 90.0

    // os coeficientes já divididos por a0 (forma direta II transposta)
    let b0: Double, b1: Double, b2: Double, a1: Double, a2: Double
    private var state: Data     // z1 e z2 (2 × Double), zeradas no começo do fluxo

    public init(sampleRate: Int) throws {
        guard sampleRate > 0, Double(sampleRate) > 2 * Self.cutoffHz else { throw Failure.unsupportedRate }
        let w0 = 2 * Double.pi * Self.cutoffHz / Double(sampleRate)
        let q = 1 / 2.0.squareRoot()                // Butterworth de 2ª ordem
        let alpha = sin(w0) / (2 * q)
        let a0 = 1 + alpha
        b0 = (1 + cos(w0)) / 2 / a0
        b1 = -(1 + cos(w0)) / a0
        b2 = b0
        a1 = -2 * cos(w0) / a0
        a2 = (1 - alpha) / a0
        state = Data(count: 2 * MemoryLayout<Double>.size)
    }

    deinit { state.secureScrub() }

    /// Filtra o bloco no lugar, continuando de onde o anterior parou (em blocos de qualquer tamanho dá o mesmo que de uma vez). A saída é arredondada e
    /// grampeada ao `Int16` (o Butterworth não passa de 0 dB na banda, mas um transiente de fundo de escala pode ultrapassar o teto).
    public func process(_ block: UnsafeMutableBufferPointer<Int16>) {
        state.withUnsafeMutableBytes { raw in
            var z1 = raw.loadUnaligned(fromByteOffset: 0, as: Double.self)
            var z2 = raw.loadUnaligned(fromByteOffset: MemoryLayout<Double>.size, as: Double.self)
            for i in block.indices {
                let x = Double(block[i])
                let y = b0 * x + z1
                z1 = b1 * x - a1 * y + z2
                z2 = b2 * x - a2 * y
                block[i] = Int16(max(-32768, min(32767, y.rounded())))
            }
            raw.storeBytes(of: z1, toByteOffset: 0, as: Double.self)
            raw.storeBytes(of: z2, toByteOffset: MemoryLayout<Double>.size, as: Double.self)
        }
    }

    /// Zera o estado, não-elidível, e volta ao começo do fluxo.
    public func scrub() { state.secureScrub() }

    /// O estado, para o teste conferir a zeragem física.
    func withState<R>(_ body: (UnsafeRawBufferPointer) -> R) -> R { state.withUnsafeBytes(body) }
}
