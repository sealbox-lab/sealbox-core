import CryptoKit
import Foundation

/// Áudio sensível **residente** (o áudio selado do spec-audio-compor §16.3.2, gravado ou decifrado, §10): o molde do `SecureText` — os bytes
/// vivem num `SymmetricKey`, e o buffer solto sai zerado pela `ZeroingAllocator`. Nunca `Data` cru residente. **Só nasce válido** (§16.3.2,
/// P8, K9b): o único `init` roda o `parse` do `SealedAudioCodec`; um áudio que ele recusa não chega a existir como `SecureAudio`.
///
/// **Não-logável:** NÃO conforma `CustomStringConvertible`/`CustomDebugStringConvertible` (o padrão do `SecureText`).
///
/// O `Data` fonte é transiente do **produtor**, que o zera (`secureScrub`) **depois** de construir o `SecureAudio` — não aqui dentro,
/// por COW (o `SymmetricKey(data:)` copia a origem: `SecureScrubAliasingTests.symmetricKeyInitCopies`).
public struct SecureAudio: Sendable {
    private let key: SymmetricKey
    /// O deslocamento do 1º pacote e o número deles, do cabeçalho que o `parse` aceitou (não são segredo).
    private let packetsOffset: Int
    private let packetCount: Int
    /// A taxa (Hz) da configuração que casou e as amostras válidas do cabeçalho (§16.3.2); não são segredo.
    public let sampleRate: Int
    public let validSampleCount: Int

    /// Valida pelo `parse` (as regras 1–10 e 12) e copia os bytes para o `SymmetricKey`; recusado ⇒ o `SealedAudioError` com a regra.
    public init(validating bytes: Data) throws {
        let header = try SealedAudioCodec.parse(bytes)
        self.key = SymmetricKey(data: bytes)
        self.packetsOffset = header.packetsOffset
        self.packetCount = header.packetCount
        self.sampleRate = header.configuration.sampleRate
        self.validSampleCount = header.validSampleCount
    }

    /// Os bytes numa cópia com buffer próprio, no tamanho exato, para o kit cifrar; quem recebe a zera (§10 (a)).
    @_spi(SealboxInternal) public func copyBytes() -> Data {
        var out = Data(count: byteCount)
        out.withUnsafeMutableBytes { dst in key.withUnsafeBytes { dst.copyMemory(from: $0) } }
        return out
    }

    /// Quantos bytes o áudio tem (o `AudioClip.fits` do compor o soma ao texto).
    public var byteCount: Int { key.bitCount / 8 }

    /// A faixa pedida não está dentro de `0..<byteCount`, ou é vazia; ou o buffer do cursor é menor que o pacote.
    public enum RangeError: Error, Equatable {
        case outOfBounds
    }

    /// Lê uma faixa do áudio no lugar, sem cópia nossa (o tocador lê por pedaços sem manter o clipe inteiro em claro): o ponteiro só vale
    /// dentro do `body`. Faixa vazia ou fora de `0..<byteCount` ⇒ `RangeError.outOfBounds` (fail-closed, nunca trap).
    public func withBytes<R>(in range: Range<Int>, _ body: (UnsafeRawBufferPointer) throws -> R) throws -> R {
        guard !range.isEmpty, range.lowerBound >= 0, range.upperBound <= byteCount else { throw RangeError.outOfBounds }
        return try key.withUnsafeBytes { try body(UnsafeRawBufferPointer(rebasing: $0[range])) }
    }

    /// O cursor dos pacotes, do primeiro ao último (§16.3.2, «A leitura por pacote»).
    public func packets() -> PacketCursor { PacketCursor(audio: self) }

    /// A leitura por pacote (o tocador e a onda leem só por ele): `next(into:)` copia o próximo pacote, pelo `withBytes(in:_:)`, para o
    /// buffer de quem chama (até 768 B) e devolve o comprimento; `nil` no fim. Buffer menor que o pacote ⇒ `RangeError.outOfBounds`, sem
    /// copiar nada e sem andar. Os comprimentos já passaram pelo `parse`: o cursor só lê dentro de cada pacote.
    public struct PacketCursor: Sendable {
        private let audio: SecureAudio
        private var offset: Int
        private var remaining: Int

        init(audio: SecureAudio) {
            self.audio = audio
            self.offset = audio.packetsOffset
            self.remaining = audio.packetCount
        }

        public mutating func next(into buffer: UnsafeMutableRawBufferPointer) throws -> Int? {
            guard remaining > 0 else { return nil }
            let length = try audio.withBytes(in: offset..<offset + 2) { Int($0[0]) << 8 | Int($0[1]) }
            guard length <= buffer.count else { throw RangeError.outOfBounds }
            try audio.withBytes(in: offset + 2..<offset + 2 + length) { buffer.copyMemory(from: $0) }
            offset += 2 + length
            remaining -= 1
            return length
        }
    }
}
