import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("CanonicalBundleSerializer — convite de pareamento, kind 0x03 (§8/§19.13)")
struct InviteBundleTests {
    private let s = CanonicalBundleSerializer()

    /// Offsets DENTRO da seção do convite (§19.13): cabeçalho 16+8+16+1 = 41; registros de 7 + |pub|:
    /// clássico 40 (33 B), compacto 39 (32 B), quantum 1223 (1216 B).
    private static let sectionHeader = 41
    private static let classicRecord = 40
    private static let compactRecord = 39
    private static let quantumRecord = 1223

    /// A seção começa onde o wire sem convite (kind 0x01, mesmos campos) termina.
    private func sectionStart(_ b: KeyBundle) throws -> Int {
        try s.canonicalData(TestFixtures.withInvite(b, nil)).count
    }

    @Test("byte do kind: 0x03 com convite, 0x01 sem; a seção é o sufixo exato")
    func inviteKindByte() throws {
        let plain = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        let invited = try TestFixtures.withInvite(plain, try TestFixtures.makeInvite())
        let w0 = s.canonicalData(plain), w3 = s.canonicalData(invited)
        #expect(w0[5] == 0x01)
        #expect(w3[5] == 0x03)
        #expect(w3.count == w0.count + 41 + 2 * 40 + 2 * 39 + 2 * 1223 + 2 + 3373)
        #expect(w3.prefix(5) == w0.prefix(5) && w3.dropFirst(6).prefix(w0.count - 6) == w0.dropFirst(6))
    }

    @Test("round-trip SW e HW: decode(canonicalData(b)).invite == b.invite, e re-encode idêntico (bijeção)")
    func roundTripSWandHW() throws {
        for (mode, hw) in [(HardwareMode.software, false), (.hardware, true)] {
            let b = try TestFixtures.withInvite(try TestFixtures.makeBundle(hardwareMode: mode, includeHW: hw),
                                                try TestFixtures.makeInvite())
            let wire = s.canonicalData(b)
            let d = try s.decode(wire)
            #expect(d.invite == b.invite, "\(mode)")
            #expect(s.canonicalData(d) == wire, "\(mode)")
        }
    }

    @Test("decode ESTRITO — registros clássico e compacto trocados de lugar → .invalidInvite")
    func strictOrder() throws {
        let b = try TestFixtures.withInvite(try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false),
                                            try TestFixtures.makeInvite())
        var wire = s.canonicalData(b)
        let r0 = try sectionStart(b) + Self.sectionHeader
        let rec0 = wire[r0 ..< r0 + Self.classicRecord]
        let rec2Start = r0 + 2 * Self.classicRecord
        let rec2 = wire[rec2Start ..< rec2Start + Self.compactRecord]
        wire.replaceSubrange(r0 ..< rec2Start + Self.compactRecord, with: rec2 + wire[r0 + Self.classicRecord ..< rec2Start] + rec0)
        #expect(throws: BundleDecodeError.invalidInvite) { try s.decode(wire) }
    }

    @Test("decode ESTRITO — série 3 no 2º registro → .invalidInvite; contagem 5 → .invalidInvite")
    func strictSeriesAndCount() throws {
        let b = try TestFixtures.withInvite(try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false),
                                            try TestFixtures.makeInvite())
        let start = try sectionStart(b)
        var wire = s.canonicalData(b)
        wire[start + Self.sectionHeader + Self.classicRecord + 4] = 3   // série do 2º registro: bytes 1..4 BE
        #expect(throws: BundleDecodeError.invalidInvite) { try s.decode(wire) }
        var wire2 = s.canonicalData(b)
        wire2[start + 40] = 5                                              // aberturaCount
        #expect(throws: BundleDecodeError.invalidInvite) { try s.decode(wire2) }
    }

    @Test("C3-5 (G4 r24) — os dois registros de CADA modo trocados (Clássico, Compacto, Quantum) → .invalidInvite: a série 2 antes da 1 não passa")
    func strictSeriesOrderWithinEachMode() throws {
        let b = try TestFixtures.withInvite(try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false),
                                            try TestFixtures.makeInvite())
        let wire = s.canonicalData(b)
        var at = try sectionStart(b) + Self.sectionHeader
        for (mode, size) in [("Clássico", Self.classicRecord), ("Compacto", Self.compactRecord), ("Quantum", Self.quantumRecord)] {
            var swapped = wire
            swapped.replaceSubrange(at ..< at + 2 * size, with: wire[at + size ..< at + 2 * size] + wire[at ..< at + size])
            #expect(swapped != wire, "\(mode): os dois registros são iguais — a troca não muda nada")
            #expect(throws: BundleDecodeError.invalidInvite, "\(mode)") { try s.decode(swapped) }
            at += 2 * size
        }
        #expect(try s.decode(wire).invite == b.invite)   // o controle: sem a troca, o convite abre
    }

    @Test("decode ESTRITO — byte a mais depois da assinatura → .trailingData; kind 0x02 continua .unexpectedKind")
    func trailingAndKind() throws {
        let b = try TestFixtures.withInvite(try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false),
                                            try TestFixtures.makeInvite())
        var wire = s.canonicalData(b)
        wire.append(0x00)
        #expect(throws: BundleDecodeError.trailingData) { try s.decode(wire) }
        #expect(throws: BundleDecodeError.unexpectedKind) { try s.decode(s.certObject(b)) }
    }
}
