import Foundation

/// Cursor de leitura sequencial com checagem de over-read (big-endian). Toda leitura além do buffer
/// lança o erro `overread` **injetado** pelo decoder dono — cada um tem seu `.truncated` tipado
/// (`BundleDecodeError` §8, `SBX1DecodeError` §7); injetar o erro unifica o cursor sem acoplar os enums.
///
/// Cursor ÚNICO do kit (era duplicado no `CanonicalBundleSerializer` e no `SBX1Codec` até a
/// consolidação da Fase 1). Opera sobre bytes PÚBLICOS (wire/bundle), nunca segredo — `[UInt8]` é
/// seguro aqui (≠ material de chave, onde Array carregaria o segredo fora do controle de zeragem).
struct ByteReader {
    private let bytes: [UInt8]
    private var offset = 0
    private let overread: any Error

    init(_ data: Data, overread: any Error) {
        self.bytes = [UInt8](data)
        self.overread = overread
    }

    var isAtEnd: Bool { offset == bytes.count }
    private var remaining: Int { bytes.count - offset }

    mutating func readUInt8() throws -> UInt8 {
        guard remaining >= 1 else { throw overread }
        defer { offset += 1 }
        return bytes[offset]
    }
    mutating func readUInt16() throws -> UInt16 {
        guard remaining >= 2 else { throw overread }
        defer { offset += 2 }
        return (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }
    mutating func readUInt32() throws -> UInt32 {
        guard remaining >= 4 else { throw overread }
        defer { offset += 4 }
        var v: UInt32 = 0
        for i in 0..<4 { v = (v << 8) | UInt32(bytes[offset + i]) }
        return v
    }
    mutating func readUInt64() throws -> UInt64 {
        guard remaining >= 8 else { throw overread }
        defer { offset += 8 }
        var v: UInt64 = 0
        for i in 0..<8 { v = (v << 8) | UInt64(bytes[offset + i]) }
        return v
    }
    mutating func readBytes(_ n: Int) throws -> Data {
        guard n >= 0, remaining >= n else { throw overread }
        defer { offset += n }
        return Data(bytes[offset..<offset + n])
    }
    /// Consome o resto do buffer (último campo auto-delimitado — ex.: `cert_object` do SBX1).
    mutating func readRemaining() -> Data {
        defer { offset = bytes.count }
        return Data(bytes[offset...])
    }
}
