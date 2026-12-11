import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.1 — formato canônico do frame (§9): `SBXQ:<crc32-hex8>:i/N:<chunk binário>` + o CRC-32/
/// ISO-HDLC (o message-id, construção BC-UR). O CRC NÃO é digest cripto e não precisa ser
/// (autenticidade = CompositeVerify pós-remontagem) — impl própria com KAT é checksum, não
/// primitiva inventada.
@Suite("QRFrameFormat — header SBXQ + CRC-32 (§9)")
struct QRFrameFormatTests {

    @Test("KAT CRC-32/ISO-HDLC — o vetor da §9 + o check value canônico + vazio")
    func crc32KAT() {
        #expect(CRC32.checksum(Data("Hello, world!".utf8)) == 0xebe6_c6e6)   // §9 (validado em zlib)
        #expect(CRC32.checksum(Data("123456789".utf8)) == 0xCBF4_3926)       // check value ISO-HDLC
        #expect(CRC32.checksum(Data()) == 0x0000_0000)
        // O estado incremental (o que o corte do último chunk usa): o mesmo laço, byte a byte, dá o mesmo valor.
        for (text, expected) in [("Hello, world!", UInt32(0xebe6_c6e6)), ("123456789", UInt32(0xCBF4_3926)), ("", UInt32(0))] {
            let crc = text.utf8.reduce(UInt32(0xFFFF_FFFF)) { CRC32.update($0, $1) } ^ 0xFFFF_FFFF
            #expect(crc == expected, "update em laço: \(text)")
        }
    }

    @Test("CRC-32 — a tabela (checksum e update) contra a referência bit a bit (o laço de 8 passos, sem tabela), num payload aleatório")
    func crc32AgainstBitwiseReference() {
        var rng = FountainChooser.SplitMix64(seed: 0xC0C0_0032)
        let payload = Data((0..<4096).map { _ in UInt8(truncatingIfNeeded: rng.next()) })
        var reference: UInt32 = 0xFFFF_FFFF
        for byte in payload {
            reference ^= UInt32(byte)
            for _ in 0..<8 { reference = (reference & 1) == 1 ? 0xEDB8_8320 ^ (reference >> 1) : reference >> 1 }
        }
        reference ^= 0xFFFF_FFFF
        #expect(CRC32.checksum(payload) == reference)
        #expect(payload.reduce(UInt32(0xFFFF_FFFF)) { CRC32.update($0, $1) } ^ 0xFFFF_FFFF == reference)
    }

    @Test("encode — header ASCII exato + chunk BASE64URL: o frame INTEIRO é ASCII (10/07 — o canal de leitura da plataforma é string; binário cru era ilegível)")
    func encodeLayout() {
        let chunk = Data([0x00, 0x3A, 0x39, 0xFF])   // ':' e binário DENTRO do chunk não vazam pro wire
        let f = QRFrameFormat.Frame(crc: 0xebe6_c6e6, index: 3, total: 44, chunk: chunk)
        let encoded = QRFrameFormat.encode(f)
        #expect(encoded == Data("SBXQ:ebe6c6e6:3/44:ADo5_w".utf8))   // base64url de 00 3A 39 FF
        // A propriedade que MATOU o formato antigo: todo byte do frame é ASCII imprimível.
        #expect(encoded.allSatisfy { (0x21...0x7E).contains($0) })
    }

    @Test("decode — round-trip; índices 1-based; hex lowercase de 8 dígitos")
    func decodeRoundTrip() {
        let chunk = Data((0..<200).map { UInt8($0 % 256) })
        for (i, n) in [(1, 1), (1, 44), (44, 44), (999, 999)] {
            let f = QRFrameFormat.Frame(crc: 0x0102_03FF, index: i, total: n, chunk: chunk)
            #expect(QRFrameFormat.decode(QRFrameFormat.encode(f)) == f)
        }
    }

    @Test("decode oportunista — entrada que não é frame válido devolve nil (descarte, não erro)")
    func decodeRejects() {
        let valid = QRFrameFormat.encode(.init(crc: 1, index: 1, total: 2, chunk: Data([0xAA])))
        #expect(QRFrameFormat.decode(valid) != nil)   // sanidade

        #expect(QRFrameFormat.decode(Data()) == nil)
        #expect(QRFrameFormat.decode(Data("QRRR:ebe6c6e6:1/2:x".utf8)) == nil)    // magic errado
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6zz:1/2:x".utf8)) == nil)    // crc não-hex
        #expect(QRFrameFormat.decode(Data("SBXQ:e6c6:1/2:x".utf8)) == nil)        // crc curto
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:0/2:x".utf8)) == nil)    // i = 0 (1-based)
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:3/2:x".utf8)) == nil)    // i > N (auto-inconsistente)
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:1/1000:x".utf8)) == nil) // N > 999 (1-3 dígitos)
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:1/2:".utf8)) == nil)     // chunk vazio
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:12:x".utf8)) == nil)     // sem '/'
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:01/44:x".utf8)) == nil)  // zero à esquerda (não-canônico)
        #expect(QRFrameFormat.decode(Data("SBXQ:ebe6c6e6:1/044:x".utf8)) == nil)  // idem no N
    }
}
