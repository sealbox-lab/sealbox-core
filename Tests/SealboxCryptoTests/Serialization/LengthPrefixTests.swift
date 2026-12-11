import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Length-prefix (§0.8) — a convenção injetiva compartilhada (TBS §5.4, opKeys §5.5, código §10).
/// Dono único; testado aqui, reusado pelo `CanonicalBundleSerializer` e pelo `TBSBuilder`.
@Suite("LengthPrefix — LP(x) = UInt32 BE(len) || x, injetivo (§0.8)")
struct LengthPrefixTests {

    @Test("N19: LP é injetivo — ('a','bc') vs ('ab','c') dão bytes distintos (a concat crua colide)")
    func n19Injectivity() {
        let lp1 = LengthPrefix.lp(Data("a".utf8)) + LengthPrefix.lp(Data("bc".utf8))
        let lp2 = LengthPrefix.lp(Data("ab".utf8)) + LengthPrefix.lp(Data("c".utf8))
        #expect(lp1 != lp2)
        // a concatenação CRUA colidiria (ambas são "abc") — é o LP que separa os campos:
        #expect(Data("a".utf8) + Data("bc".utf8) == Data("ab".utf8) + Data("c".utf8))
    }

    @Test("formato: UInt32 BE (len) || bytes")
    func format() {
        #expect(LengthPrefix.lp(Data([0xAA, 0xBB])) == Data([0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB]))
        #expect(LengthPrefix.lp(Data()) == Data([0x00, 0x00, 0x00, 0x00]))
    }

    @Test("BE: u16/u32/u64 big-endian")
    func beEncoders() {
        #expect(BE.u16(0x0102) == Data([0x01, 0x02]))
        #expect(BE.u32(0x0102_0304) == Data([0x01, 0x02, 0x03, 0x04]))
        #expect(BE.u64(0x0102_0304_0506_0708) == Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]))
    }
}
