import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 4b — wire SBXB (`canonicalData` kind 0x01, `certObject` kind 0x02). Header, keyCount por
/// modo/kind, tamanhos §8, sensibilidade, e a forma do cert-object.
@Suite("CanonicalBundleSerializer 4b — canonicalData / certObject (wire SBXB)")
struct CanonicalBundleSerializer4bTests {
    let s = CanonicalBundleSerializer()

    // offsets do header: magic(4) version(1) kind(1) certEpoch(4) notAfter(8) → keyCount no byte 18
    private func bytes(_ d: Data) -> [UInt8] { [UInt8](d) }

    @Test("header: SBXB / version 0x03 / kind 0x01, determinístico")
    func headerKind01() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        let w = bytes(s.canonicalData(b))
        #expect(Data(w.prefix(4)) == Data("SBXB".utf8))
        #expect(w[4] == 0x03)   // version
        #expect(w[5] == 0x01)   // kind
        #expect(s.canonicalData(b) == s.canonicalData(b))   // determinístico
    }

    @Test("keyCount por modo/kind: bundle SW 0x06 / HW 0x07 · cert-object SW 0x05 / HW 0x06")
    func keyCounts() throws {
        let sw = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        let hw = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true)
        #expect(bytes(s.canonicalData(sw))[18] == 0x06)
        #expect(bytes(s.canonicalData(hw))[18] == 0x07)
        #expect(bytes(s.certObject(sw))[18] == 0x05)
        #expect(bytes(s.certObject(hw))[18] == 0x06)
    }

    @Test("tamanho: ~8.7 KB (SW); HW = SW + wireField(kemQuantumHW) = +3+1184")
    func sizes() throws {
        let name64 = String(repeating: "x", count: 64)
        let sw = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, name: name64)
        let hw = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true, name: name64)
        let swSize = s.canonicalData(sw).count
        #expect(swSize > 8600 && swSize < 8800)                       // ~8715 B
        #expect(s.canonicalData(hw).count == swSize + 3 + 1184)       // + kemQuantumHW (tag+len+1184)
    }

    @Test("certObject: kind 0x02, sem raiz/nome/hardwareMode → mais curto que o bundle")
    func certObjectShape() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        #expect(bytes(s.certObject(b))[5] == 0x02)                    // kind
        #expect(s.certObject(b).count < s.canonicalData(b).count)     // sem raiz(3+1984)/nome/modo
    }

    @Test("sensibilidade: o wire carrega os bytes das pubkeys; bundles distintos → wires distintos")
    func pubkeysInWire() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        let w = s.canonicalData(b)
        #expect(w.range(of: b.kemClassic.compressedRepresentation) != nil)   // P256 comprimida no wire
        #expect(w.range(of: b.signQuantum.rawRepresentation) != nil)         // ML-DSA-65 no wire
        let b2 = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        #expect(s.canonicalData(b) != s.canonicalData(b2))                   // chaves diferentes → wire diferente
    }
}
