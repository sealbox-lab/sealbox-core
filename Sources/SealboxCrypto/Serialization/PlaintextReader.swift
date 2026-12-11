import Foundation

/// Cursor de leitura sequencial (big-endian, over-read tipado) para PLAINTEXT COM SEGREDO — o estado de sessão em claro (§19.14).
/// É o par do `ByteReader`, que serve aos bytes PÚBLICOS (wire, bundle) e por isso pode copiar o buffer para um `[UInt8]`; aqui isso
/// deixaria a raiz, as cadeias, as `MK` e as privadas numa cópia que morre sem zeragem (achado ZER-SBXT, 17/09/2026). Este leitor
/// **não copia o buffer**: anda por índices sobre o `Data` de quem chama — que o zera (`secureScrub`) quando termina, e para isso o
/// leitor não pode sobreviver à chamada —; uma seção (`LP`) é outro cursor sobre a MESMA memória; e cada campo lido sai em cópia com
/// buffer PRÓPRIO (`Data(scrubbableCopyOf:)`), que vai para o estado (zerado no `scrub`) ou é zerado por quem leu — nunca uma fatia
/// que aliasasse o buffer, porque o `secureScrub` de um `Data` compartilhado zera uma cópia e deixa o original (o COW medido em
/// `SecureScrubAliasingTests`). O mesmo desenho do plaintext do backup (`BackupPayload.decode`).
struct PlaintextReader {
    /// De onde vem o buffer de cada cópia (`readBytes`): em produção, o heap; num teste, memória do teste, que sobrevive à liberação
    /// — é o que deixa ver se um decode que falhou zerou o que tinha copiado (no simulador, o alocador zera o que solta, e a memória
    /// liberada não diria nada: a medição do `SymmetricKey`, 27/09).
    typealias Buffers = (Int) -> Data
    static func heap(_ n: Int) -> Data { Data(count: n) }

    private let data: Data
    private var offset: Int      // índice absoluto em `data`
    private let end: Int
    private let overread: any Error
    private let buffers: Buffers

    init(_ data: Data, overread: any Error, buffers: @escaping Buffers = PlaintextReader.heap) {
        self.init(data, from: data.startIndex, to: data.endIndex, overread: overread, buffers: buffers)
    }

    private init(_ data: Data, from: Int, to: Int, overread: any Error, buffers: @escaping Buffers) {
        self.data = data
        self.offset = from
        self.end = to
        self.overread = overread
        self.buffers = buffers
    }

    var isAtEnd: Bool { offset == end }
    private var remaining: Int { end - offset }

    private mutating func advance(_ n: Int) throws -> Range<Int> {
        guard n >= 0, remaining >= n else { throw overread }
        defer { offset += n }
        return offset..<offset + n
    }

    mutating func readUInt8() throws -> UInt8 { data[try advance(1).lowerBound] }
    mutating func readUInt16() throws -> UInt16 { data[try advance(2)].reduce(0) { $0 << 8 | UInt16($1) } }
    mutating func readUInt32() throws -> UInt32 { data[try advance(4)].reduce(0) { $0 << 8 | UInt32($1) } }
    mutating func readUInt64() throws -> UInt64 { data[try advance(8)].reduce(0) { $0 << 8 | UInt64($1) } }

    /// `n` bytes numa cópia com buffer próprio (do provedor), zerável por quem a recebe.
    mutating func readBytes(_ n: Int) throws -> Data { copy(of: data[try advance(n)]) }

    /// Uma cópia de `source` num buffer do PROVEDOR, sem tocar o cursor (TASK-76, 76.3.0 g, desenho A): o dado já foi lido por um `readBytes`, e o grupo do
    /// estado fica com ESTA cópia, que só ele segura — a que o decode zera quando o `init` do grupo lança, e a que o teste enxerga pelo provedor.
    func copy(of source: Data) -> Data { Self.copy(source, from: buffers) }

    /// A cópia de `source` num buffer do provedor dado, a regra única de quem copia por provedor: o leitor (`readBytes`, `copy(of:)`), o segredo do pareamento
    /// que nasce ou que o grupo recebe (`PairingSecret`).
    static func copy(_ source: Data, from buffers: Buffers) -> Data {
        var copy = buffers(source.count)
        precondition(copy.count == source.count, "o provedor devolveu um buffer de outro tamanho")
        copy.withUnsafeMutableBytes { dst in source.withUnsafeBytes { dst.copyMemory(from: $0) } }
        return copy
    }

    /// Avança `n` bytes sem copiar nada — a primeira passada dos decoders que validam antes de copiar.
    mutating func skip(_ n: Int) throws { _ = try advance(n) }

    /// O que resta, SEM copiar: uma fatia da mesma memória, para outro decoder ler no lugar (o corpo do plaintext do início). Quem a
    /// recebe não a guarda nem a zera — a memória é de quem passou o plaintext.
    var remainder: Data { data[offset..<end] }

    /// O resto, numa cópia com buffer próprio (o corpo do plaintext do início); o leitor fica no fim.
    mutating func readToEnd() throws -> Data { try readBytes(remaining) }

    /// Os próximos `n` bytes como um cursor à parte, sobre a mesma memória — a seção `LP` do formato; o pai avança os `n`.
    mutating func section(_ n: Int) throws -> PlaintextReader {
        let range = try advance(n)
        return PlaintextReader(data, from: range.lowerBound, to: range.upperBound, overread: overread, buffers: buffers)
    }

    /// O que resta, sem copiar — é o que prova, no teste, que o leitor lê no lugar.
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try data[offset..<end].withUnsafeBytes(body)
    }
}
