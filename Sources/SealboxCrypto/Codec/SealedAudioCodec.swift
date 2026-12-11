import Foundation

/// Uma configuração conhecida do áudio selado (spec-audio-compor §16.3.3): o que o nosso codificador gerou numa versão publicada. O parse
/// aceita por IGUALDADE do `codec`, da `rate`, do `primingFrames` e do `cookie`; nada se aceita por intervalo. Nada aqui é segredo.
@_spi(SealboxInternal) public struct SealedAudioConfiguration: Sendable, Equatable {
    /// O byte do fio do codec (`0x01` = AAC-LC).
    public let codec: UInt8
    /// O byte do fio da taxa (`0x01` = 24 000 Hz na v1).
    public let rate: UInt8
    public let sampleRate: Int
    /// O bitrate nominal (bit/s), de onde sai `M`.
    public let bitRate: Int
    /// `A`, o atraso inicial que o codificador reporta.
    public let primingFrames: Int
    public let framesPerPacket: Int
    public let maxPacketBytes: Int
    /// `K`, o cookie da configuração (comprimento e bytes).
    public let cookie: [UInt8]

    /// `M` (regra 12(a)): a duração que o orçamento `T − R` comporta na taxa nominal, `⌊(T − R) × 8 × taxa ÷ bitrate⌋`.
    public var maxValidSamples: Int { SealedAudioCodec.budget * 8 * sampleRate / bitRate }

    /// `n_max` (regra 12(a′)): `⌈(M + A) ÷ quadros⌉ + 1`; o percurso recusa no pacote `n_max + 1`.
    public var maxPacketWalk: Int { packetCount(forValidSamples: maxValidSamples) + 1 }

    /// A regra 10: `⌈(amostras + A) ÷ quadros⌉`, em `Int` de 64 bits.
    public func packetCount(forValidSamples samples: Int) -> Int {
        (samples + primingFrames + framesPerPacket - 1) / framesPerPacket
    }
}

/// O áudio recusado pelo nosso formato: a classe «áudio» do §16.3.2 (com a estrutura de quem o carrega válida, o recipiente abre sem
/// ele). Um caso por regra; a regra 11 (a soma com o texto) é da ESTRUTURA de quem carrega e não sai do `parse`.
@_spi(SealboxInternal) public enum SealedAudioError: Error, Equatable, Sendable {
    case tooShort          // 1: menos que o cabeçalho e o comprimento do cookie (13 B)
    case unknownFormat     // 2: `formato` ≠ 0x01
    case unknownCodec      // 3: nenhuma entrada com o codec
    case unknownRate       // 4: nenhuma entrada com o codec e a taxa
    case noValidSamples    // 5: `amostras_válidas` = 0
    case unknownPriming    // 6: nenhuma entrada com o codec, a taxa e o atraso
    case unknownCookie     // 7: o `LP(cookie)` passa do fim, ou nenhuma entrada com os quatro iguais
    case packetLength      // 8: um pacote de 0 B ou acima do máximo da entrada
    case trailingBytes     // 9: sobra depois do último pacote completo
    case packetCount       // 10: `n` ≠ ⌈(amostras_válidas + A) ÷ quadros⌉
    case tooLong           // 12(a): `amostras_válidas` > M, no cabeçalho
    case tooManyPackets    // 12(a′): o pacote `n_max + 1`, no percurso

    /// O número da regra (o mesmo texto do decoder de referência em Go, `verify/internal/audioaac`).
    public var rule: String {
        switch self {
        case .tooShort: "1"
        case .unknownFormat: "2"
        case .unknownCodec: "3"
        case .unknownRate: "4"
        case .noValidSamples: "5"
        case .unknownPriming: "6"
        case .unknownCookie: "7"
        case .packetLength: "8"
        case .trailingBytes: "9"
        case .packetCount: "10"
        case .tooLong: "12a"
        case .tooManyPackets: "12a'"
        }
    }
}

/// O que o `parse` devolve: só existe se todas as regras passaram (o `init` é deste arquivo). Nada disto é segredo.
@_spi(SealboxInternal) public struct SealedAudioHeader: Sendable, Equatable {
    /// A entrada da lista que casou.
    public let configuration: SealedAudioConfiguration
    public let validSampleCount: Int
    public let packetCount: Int
    /// O deslocamento do 1º pacote a partir do começo do áudio.
    let packetsOffset: Int

    fileprivate init(configuration: SealedAudioConfiguration, validSampleCount: Int, packetCount: Int, packetsOffset: Int) {
        self.configuration = configuration
        self.validSampleCount = validSampleCount
        self.packetCount = packetCount
        self.packetsOffset = packetsOffset
    }

    /// As faixas (índices de `audio`) dos pacotes, sem copiar nada. `audio` tem de ser o mesmo que o `parse` aceitou.
    public func packets(in audio: Data) -> SealedAudioPackets {
        SealedAudioPackets(audio: audio, offset: audio.startIndex + packetsOffset)
    }
}

/// O percurso dos pacotes de um áudio aceito: cada `next()` é a faixa do próximo pacote no `Data` (sem o u16 do comprimento).
@_spi(SealboxInternal) public struct SealedAudioPackets: Sequence, IteratorProtocol {
    private let audio: Data
    private var offset: Int

    fileprivate init(audio: Data, offset: Int) {
        self.audio = audio
        self.offset = offset
    }

    public mutating func next() -> Range<Int>? {
        guard offset < audio.endIndex else { return nil }
        let length = Int(audio[offset]) << 8 | Int(audio[offset + 1])
        let range = offset + 2..<offset + 2 + length
        precondition(range.upperBound <= audio.endIndex, "o áudio não é o que o parse aceitou")
        offset = range.upperBound
        return range
    }
}

/// O áudio selado (spec-audio-compor §16.3.2): `formato(u8) ‖ codec(u8) ‖ taxa(u8) ‖ amostras_válidas(u32 BE) ‖ atraso_inicial(u16 BE) ‖
/// LP(cookie) ‖ (comprimento(u16 BE) ‖ pacote)…`, posicional e estrito. O conteúdo de cada pacote não se lê aqui: só o decodificador do
/// sistema o interpreta (§16.7). Toda conta é em `Int` de 64 bits; os campos u32/u16 se alargam antes de qualquer soma, e a comparação
/// que protege uma soma vem antes dela.
@_spi(SealboxInternal) public enum SealedAudioCodec {
    static let format: UInt8 = 0x01
    /// O cabeçalho (9 B) e o u32 do comprimento do cookie: o mínimo da regra 1.
    static let fixedPrefix = 13

    /// O orçamento do áudio, `T − R` (§16.4, D2).
    public static let budget = PastedWireLimit.maxPlaintextUTF8Bytes - AudioClip.reservedTextBytes

    /// A lista FECHADA das configurações conhecidas (§16.3.3); o escritor grava a última. Cada versão que mudar a configuração ACRESCENTA a
    /// sua; nenhuma sai sem decisão do dono. A v1: a sonda do simulador (`sonda-aac-2.tsv`, `taxa=24000 bitrate=32000 modo=cbr`: o cookie
    /// L830, o atraso L832, os quadros L834, o pacote máximo L835), conferida contra o mesmo arquivo de vetores que o Go gera.
    public static let known: [SealedAudioConfiguration] = [
        SealedAudioConfiguration(codec: 0x01, rate: 0x01, sampleRate: 24_000, bitRate: 32_000, primingFrames: 2112, framesPerPacket: 1024,
                                 maxPacketBytes: 768, cookie: [0x03, 0x80, 0x80, 0x80, 0x22, 0x00, 0x00, 0x00, 0x04, 0x80, 0x80, 0x80, 0x14, 0x40, 0x14, 0x00, 0x18, 0x00, 0x00, 0x00, 0x7d, 0x00, 0x00, 0x00, 0x7d, 0x00, 0x05, 0x80, 0x80, 0x80, 0x02, 0x13, 0x08, 0x06, 0x80, 0x80, 0x80, 0x01, 0x02]),
    ]

    /// A configuração vigente (a que o escritor grava).
    public static var current: SealedAudioConfiguration { known[known.count - 1] }

    /// As regras na ordem do §16.3.2: a numérica de 1 a 7, a 12(a), o percurso (8, 9, com a 12(a′) no pacote `n_max + 1`) e a 10; o
    /// primeiro erro decide. Lê por índices, sem copiar.
    public static func parse(_ audio: Data) throws(SealedAudioError) -> SealedAudioHeader {
        let base = audio.startIndex, end = audio.count
        func byte(_ i: Int) -> Int { Int(audio[base + i]) }
        guard end >= fixedPrefix else { throw .tooShort }
        guard audio[base] == format else { throw .unknownFormat }
        let codec = audio[base + 1], rate = audio[base + 2]
        let samples = byte(3) << 24 | byte(4) << 16 | byte(5) << 8 | byte(6)
        let priming = byte(7) << 8 | byte(8)
        let cookieCount = byte(9) << 24 | byte(10) << 16 | byte(11) << 8 | byte(12)
        guard known.contains(where: { $0.codec == codec }) else { throw .unknownCodec }
        guard known.contains(where: { $0.codec == codec && $0.rate == rate }) else { throw .unknownRate }
        guard samples != 0 else { throw .noValidSamples }
        guard known.contains(where: { $0.codec == codec && $0.rate == rate && $0.primingFrames == priming }) else { throw .unknownPriming }
        guard end - fixedPrefix >= cookieCount else { throw .unknownCookie }
        let cookie = audio[base + fixedPrefix..<base + fixedPrefix + cookieCount]
        guard let entry = known.first(where: {
            $0.codec == codec && $0.rate == rate && $0.primingFrames == priming && $0.cookie.elementsEqual(cookie)
        }) else { throw .unknownCookie }
        guard samples <= entry.maxValidSamples else { throw .tooLong }
        let start = fixedPrefix + cookieCount, walk = entry.maxPacketWalk
        var pos = start, n = 0
        while pos != end {
            n += 1
            guard n != walk + 1 else { throw .tooManyPackets }
            guard end - pos >= 2 else { throw .trailingBytes }
            let length = byte(pos) << 8 | byte(pos + 1)
            guard length != 0, length <= entry.maxPacketBytes else { throw .packetLength }
            guard end - pos - 2 >= length else { throw .trailingBytes }
            pos += 2 + length
        }
        guard n == entry.packetCount(forValidSamples: samples) else { throw .packetCount }
        return SealedAudioHeader(configuration: entry, validSampleCount: samples, packetCount: n, packetsOffset: start)
    }
}

/// O escritor da forma canônica, na configuração VIGENTE (§16.3.3, §16.5): o acumulador nasce UMA vez no tamanho da capacidade (nunca
/// cresce, logo nunca realoca nem solta uma cópia velha sem zerar), com o cabeçalho reservado no começo e preenchido no `finish`. Falha
/// cedo, ANTES de o pacote entrar: 0 B, acima do máximo, além de `⌈(M + A) ÷ quadros⌉` pacotes ou da capacidade; o que já entrou fica
/// válido. Classe de propósito: o `deinit` zera o buffer por construção, e uma cópia da referência não
/// duplica o áudio.
@_spi(SealboxInternal) public final class SealedAudioWriter {
    @_spi(SealboxInternal) public enum Failure: Error, Equatable, Sendable {
        case emptyPacket          // um pacote de 0 B
        case packetTooLarge       // acima do pacote máximo da entrada
        case overBudget           // o pacote não cabe na capacidade
        case overDuration         // além de ⌈(M + A) ÷ quadros⌉ pacotes, ou `amostras_válidas` > M no fim
        case noValidSamples       // `amostras_válidas` < 1 no fim
        case packetCountMismatch  // os pacotes escritos ≠ ⌈(amostras_válidas + A) ÷ quadros⌉ no fim
        case finished             // um pacote depois do `finish`
    }

    private let configuration = SealedAudioCodec.current
    private var storage: Data
    private var written: Int
    private var isFinished = false
    /// Os pacotes aceitos até aqui.
    public private(set) var packetCount = 0

    /// `capacity`: o tamanho máximo do áudio selado (no gravador, `T − R`); ao menos o cabeçalho e o cookie.
    public init(capacity: Int) {
        precondition(capacity >= SealedAudioCodec.fixedPrefix + SealedAudioCodec.current.cookie.count, "capacidade menor que o cabeçalho")
        storage = Data(count: capacity)
        written = SealedAudioCodec.fixedPrefix + configuration.cookie.count
    }

    public func append(_ packet: UnsafeRawBufferPointer) throws(Failure) {
        guard !isFinished else { throw .finished }
        guard packet.count != 0 else { throw .emptyPacket }
        guard packet.count <= configuration.maxPacketBytes else { throw .packetTooLarge }
        guard packetCount < configuration.packetCount(forValidSamples: configuration.maxValidSamples) else { throw .overDuration }
        guard storage.count - written >= 2 + packet.count else { throw .overBudget }
        let at = written
        storage.withUnsafeMutableBytes { out in
            out[at] = UInt8(packet.count >> 8)
            out[at + 1] = UInt8(packet.count & 0xFF)
            UnsafeMutableRawBufferPointer(rebasing: out[at + 2..<at + 2 + packet.count]).copyMemory(from: packet)
        }
        written += 2 + packet.count
        packetCount += 1
    }

    /// Fecha o áudio com `validSampleCount` amostras válidas — as ENTREGUES ao codificador, contadas por quem grava, nunca derivadas de
    /// `n × quadros − A` (§16.5; com M e os 7 831 pacotes fecha): o cabeçalho e o `LP(cookie)` no começo. Recusado ⇒ o escritor fica como
    /// estava (os pacotes aceitos seguem lá).
    public func finish(validSampleCount: Int) throws(Failure) {
        guard !isFinished else { throw .finished }
        guard validSampleCount >= 1 else { throw .noValidSamples }
        guard validSampleCount <= configuration.maxValidSamples else { throw .overDuration }
        guard configuration.packetCount(forValidSamples: validSampleCount) == packetCount else { throw .packetCountMismatch }
        let c = configuration
        let fields: [Int] = [Int(SealedAudioCodec.format), Int(c.codec), Int(c.rate),
                             validSampleCount >> 24 & 0xFF, validSampleCount >> 16 & 0xFF, validSampleCount >> 8 & 0xFF, validSampleCount & 0xFF,
                             c.primingFrames >> 8 & 0xFF, c.primingFrames & 0xFF,
                             c.cookie.count >> 24 & 0xFF, c.cookie.count >> 16 & 0xFF, c.cookie.count >> 8 & 0xFF, c.cookie.count & 0xFF]
        storage.withUnsafeMutableBytes { out in
            for (i, v) in fields.enumerated() { out[i] = UInt8(v) }
            c.cookie.withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: out[fields.count..<fields.count + c.cookie.count]).copyMemory(from: $0) }
        }
        isFinished = true
    }

    /// O áudio selado, sem copiá-lo, só depois do `finish` (quem precisa de um dono próprio copia de dentro da closure).
    public func withBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        precondition(isFinished, "o áudio só existe depois do finish")
        return try storage.withUnsafeBytes { try body(UnsafeRawBufferPointer(rebasing: $0[0..<written])) }
    }

    /// O buffer inteiro, para o teste conferir a zeragem.
    func withStorage<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try storage.withUnsafeBytes(body) }

    /// Zera o buffer inteiro, não-elidível, e volta ao começo (vazio, sem `finish`).
    public func scrub() {
        storage.secureScrub()
        written = SealedAudioCodec.fixedPrefix + configuration.cookie.count
        packetCount = 0
        isFinished = false
    }

    deinit { storage.secureScrub() }
}
