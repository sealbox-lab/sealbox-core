import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 7.1 (Fase 1) + F3.1 (Fase 3) + TASK-130 — `SBX1Codec` (wire §7). Round-trip por version, decode
/// estrito (falha FECHADO), e o **N19/fuzz** (gate de merge): bytes hostis → ≤1 parse (zero crash,
/// erro tipado) + injetividade (`encode(decode(w)) == w`). F3.1 põe o **0x04** no wire (duplo-
/// envelope: `enc_xw` + `enc_sep`, §7 "Camada de hardware"). TASK-130: o fio é só o cabeçalho de 10 B, o(s) `enc` e o
/// `ct` — a assinatura, a época do remetente e o anexo vão dentro do cifrado (`EpochInnerCodecTests`); `flags` é todo reservado
/// e nada vem depois do `ct`.
@Suite("SBX1Codec — wire SBX1 (§7, versions 0x01–0x04) + N19 fuzz")
struct SBX1CodecTests {
    let codec = SBX1Codec()

    private func payload(version: UInt8, ct: [UInt8] = [0xAB, 0xCD]) throws -> Payload {
        let s = SBX1Codec.sizes(version: version)!
        return try Payload(version: version, flags: 0, recipientEpoch: 9,
                       encapsulated: Data(repeating: 0xEE, count: s.enc), ciphertext: Data(ct),
                       hardwareEnvelope: s.encSEP.map { Data(repeating: 0xE5, count: $0) })
    }

    @Test("sizes — 0x04 = (1120, 1088, 3309): os DOIS encapsulated keys do duplo-envelope (§7)")
    func sizes() {
        let s4 = SBX1Codec.sizes(version: 0x04)
        #expect(s4?.enc == 1120 && s4?.encSEP == 1088 && s4?.sig == 3309)
        #expect(SBX1Codec.sizes(version: 0x01)?.encSEP == nil)
        #expect(SBX1Codec.sizes(version: 0x02)?.encSEP == nil)
        #expect(SBX1Codec.sizes(version: 0x03)?.encSEP == nil)
        #expect(SBX1Codec.sizes(version: 0x05) == nil)
    }

    @Test("round-trip por version (0x01–0x04)")
    func roundTrip() throws {
        for v: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            let a = try payload(version: v)
            #expect(try codec.decode(codec.encode(a)) == a)
        }
    }

    @Test("o cabeçalho é de 10 B e é a AAD: magic ‖ version ‖ flags(0) ‖ recipientEpoch BE — sem a época do remetente")
    func headerIsTheAAD() throws {
        let aad = SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: 0x0102_0304)
        #expect(aad == Data("SBX1".utf8) + Data([0x03, 0x00, 0x01, 0x02, 0x03, 0x04]))
        #expect(aad.count == 10)
        let w = try codec.encode(payload(version: 0x03))
        #expect(w.prefix(10) == SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: 9))
    }

    @Test("wire 0x04 — ordem §7: header(10) ‖ enc_xw(1120) ‖ enc_sep(1088) ‖ ctLen(4) ‖ ct, e nada depois do ct")
    func wireShape0x04() throws {
        let w = try codec.encode(payload(version: 0x04, ct: [0xAA, 0xBB, 0xCC]))
        #expect(w.count == 10 + 1120 + 1088 + 4 + 3)
        #expect(w[4] == 0x04)
        #expect(w[5] == 0x00)                                           // flags
        #expect(Data(w[6..<10]) == Data([0, 0, 0, 9]))                  // recipientEpoch BE
        #expect(w[10] == 0xEE && w[10 + 1119] == 0xEE)                  // enc_xw (camada interna, HPKE)
        #expect(w[10 + 1120] == 0xE5 && w[10 + 1120 + 1087] == 0xE5)    // enc_sep (camada externa, SEP)
        let ctLen = 10 + 1120 + 1088
        #expect(Data(w[ctLen..<(ctLen + 4)]) == Data([0, 0, 0, 3]))     // ctLength BE
        #expect(Data(w[(ctLen + 4)...]) == Data([0xAA, 0xBB, 0xCC]))    // outer_ct, por último
    }

    @Test("ctLength delimita o único campo variável: um byte a mais é trailingData, um a menos é truncated")
    func ctLengthDelimits() throws {
        let w = try codec.encode(payload(version: 0x02))
        #expect(throws: SBX1DecodeError.trailingData) { _ = try codec.decode(w + Data([0x00])) }
        #expect(throws: SBX1DecodeError.truncated) { _ = try codec.decode(Data(w.dropLast())) }
        // um ct que contém os bytes "SBXB" volta intacto: o ctLength decide a fronteira, não um magic dentro do ct
        let p = try payload(version: 0x02, ct: Array("SBXB".utf8) + [0x02, 0x03])
        #expect(try codec.decode(codec.encode(p)) == p)
    }

    // As recusas do valor inválido (o enc_sep que some ou sobra, o `flags` ≠ 0) moraram aqui, no encode, até 27/09; hoje são do
    // init do `Payload` (`PayloadTests`), e o encode não tem como falhar (auditoria G4, área 1).

    @Test("decode estrito — falha FECHADO em cada violação (0x05 = não-suportado; 0x04 truncado no enc_sep)")
    func strictDecode() throws {
        let w = try codec.encode(payload(version: 0x03))
        #expect(throws: SBX1DecodeError.badMagic) { _ = try codec.decode(Data("XXX1".utf8) + w.dropFirst(4)) }
        #expect(throws: SBX1DecodeError.unsupportedVersion(0x05)) { var m = w; m[4] = 0x05; _ = try codec.decode(m) }
        #expect(throws: SBX1DecodeError.truncated) { _ = try codec.decode(w.prefix(20)) }
        #expect(throws: SBX1DecodeError.truncated) { _ = try codec.decode(w.prefix(9)) }   // nem o header inteiro (10 B)
        #expect(throws: SBX1DecodeError.trailingData) { _ = try codec.decode(w + Data([0x00])) }

        // 0x04 truncado DENTRO do enc_sep (a camada nova): falha fechada, sem parse parcial.
        let w4 = try codec.encode(payload(version: 0x04))
        #expect(throws: SBX1DecodeError.truncated) { _ = try codec.decode(w4.prefix(10 + 1120 + 500)) }
    }

    @Test("TASK-130 — flags ≠ 0 recusa em TODOS os valores (todos os bits reservados; o bit0 do anexo do fio antigo também)")
    func everyFlagBitIsReserved() throws {
        for v: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            let w = try codec.encode(payload(version: v))
            for f in 1...255 {
                var m = w
                m[5] = UInt8(f)
                let bad = m
                #expect(throws: SBX1DecodeError.reservedFlagsSet) { _ = try codec.decode(bad) }
            }
        }
    }

    @Test("TASK-130 — o fio do formato antigo (assinatura e anexo depois do ct) não é aceito: nada depois do ct")
    func oldShapeWithSignatureAfterCtIsRefused() throws {
        for v: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            let s = SBX1Codec.sizes(version: v)!
            let w = try codec.encode(payload(version: v))
            #expect(throws: SBX1DecodeError.trailingData) { _ = try codec.decode(w + Data(repeating: 0x55, count: s.sig)) }
        }
    }

    @Test("N2-base — version amarra a estrutura (0x03↔0x04/0x02 desalinham o parse) e entra na AAD")
    func versionBindsStructure() throws {
        var w = try codec.encode(payload(version: 0x03))   // enc 1120 / SEM enc_sep
        w[4] = 0x02                                         // 0x02 espera enc 32 → desalinha e falha
        #expect(throws: SBX1DecodeError.self) { _ = try codec.decode(w) }
        var w43 = try codec.encode(payload(version: 0x03))
        w43[4] = 0x04                                       // 0x04 espera +1088 (enc_sep) que o 0x03 não tem
        #expect(throws: SBX1DecodeError.self) { _ = try codec.decode(w43) }
        #expect(SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: 2)
                != SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 2))
        #expect(SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: 1)
                != SBX1Codec.aad(version: 0x03, flags: 0, recipientEpoch: 2))
    }

    @Test("N19 / fuzz — 10k entradas hostis (corpus inclui 0x04): ≤1 parse, erro tipado, injetividade")
    func fuzzN19() throws {
        var rng = SplitMix64(state: 0x5BC0_DEF0_2026_0609)
        let valids = [try codec.encode(payload(version: 0x01)),
                      try codec.encode(payload(version: 0x02)),
                      try codec.encode(payload(version: 0x03)),
                      try codec.encode(payload(version: 0x04))]
        for _ in 0..<10_000 {
            var w: Data
            if Bool.random(using: &rng) {
                let n = Int.random(in: 0...2700, using: &rng)
                w = Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
            } else {
                w = valids[Int.random(in: 0..<valids.count, using: &rng)]
                let flips = Int.random(in: 1...4, using: &rng)
                for _ in 0..<flips where !w.isEmpty {
                    let idx = Int.random(in: 0..<w.count, using: &rng)
                    w[idx] = UInt8.random(in: 0...255, using: &rng)
                }
            }
            do {
                let p = try codec.decode(w)
                #expect(codec.encode(p) == w)   // injetividade: o parse aceito re-emite o MESMO wire
            } catch is SBX1DecodeError {
                // erro tipado — esperado p/ entrada hostil
            }
        }
    }
}

extension SBX1CodecTests {
    @Test("KAT (TASK-130 §9.3) — o fio e a AAD de 10 B que a Swift monta são os do vetor do Go, byte a byte, e o decode devolve o Payload")
    func wireMatchesTheGoVector() throws {
        let cases = SBX1EnclosedVectors.loaded.cases
        #expect(cases.count == 8)
        for c in cases {
            let h = SBX1EnclosedVectors.hex
            #expect(SBX1Codec.aad(version: c.version, flags: 0, recipientEpoch: c.recipientEpoch) == h(c.aad), "\(c.name): a AAD")
            let p = try Payload(version: c.version, flags: 0, recipientEpoch: c.recipientEpoch, encapsulated: h(c.enc),
                                ciphertext: h(c.ct), hardwareEnvelope: c.encSep.map(h))
            #expect(SBX1Codec().encode(p) == h(c.wire), "\(c.name): o fio")
            #expect(try SBX1Codec().decode(h(c.wire)) == p, "\(c.name): o decode")
        }
    }
}
