import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O `Payload` só existe válido (§7): o `init` confere as mesmas regras que o decode confere no fio (auditoria G4, área 1 — antes,
/// um `Payload` inválido podia ser montado, e o encode emitia um fio que o próprio decode recusava). TASK-130: o `Payload` perdeu a
/// época do remetente, a assinatura e o anexo (vão dentro do cifrado, `EpochInnerCodecTests`) e o `flags` só vale 0.
@Suite("Payload — só existe válido")
struct PayloadTests {
    private func make(version: UInt8, flags: UInt8 = 0, enc: Int? = nil, env: Int?? = .none,
                      ciphertext: Data = Data(repeating: 7, count: 32)) throws -> Payload {
        let s = SBX1Codec.sizes(version: version) ?? (enc: 32, encSEP: nil, sig: 64)
        let envSize: Int? = { if case .some(let chosen) = env { return chosen }; return s.encSEP }()
        return try Payload(version: version, flags: flags, recipientEpoch: 2,
                           encapsulated: Data(repeating: 1, count: enc ?? s.enc), ciphertext: ciphertext,
                           hardwareEnvelope: envSize.map { Data(repeating: 3, count: $0) })
    }

    @Test("os quatro versions nascem")
    func validVersions() throws {
        for v: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            _ = try make(version: v)
        }
    }

    @Test("cada regra do §7 recusa o valor com o erro dela")
    func eachRuleRefuses() {
        #expect(throws: PayloadError.unsupportedVersion(0x05)) { try make(version: 0x05) }
        #expect(throws: PayloadError.badEncapsulatedLength) { try make(version: 0x01, enc: 64) }
        #expect(throws: PayloadError.missingHardwareEnvelope) { try make(version: 0x04, env: .some(nil)) }
        #expect(throws: PayloadError.unexpectedHardwareEnvelope) { try make(version: 0x03, env: .some(1088)) }
        #expect(throws: PayloadError.invalidHardwareEnvelope) { try make(version: 0x04, env: .some(1087)) }
    }

    @Test("TASK-130 — flags ≠ 0 não nasce, em nenhum valor: todos os bits são reservados (o bit0 do anexo saiu do fio)")
    func everyFlagBitIsReserved() {
        for f in 1...255 {
            #expect(throws: PayloadError.reservedFlagsSet) { try make(version: 0x02, flags: UInt8(f)) }
        }
    }

    @Test("o que o decode aceita nasce, e o encode dele é o mesmo fio")
    func decodeRoundTrip() throws {
        let p = try make(version: 0x04)
        let wire = SBX1Codec().encode(p)
        #expect(try SBX1Codec().decode(wire) == p)
    }

    @Test("o cifrado que não cabe no ctLength (u32) recusa com ciphertextTooLong, e o do limite exato nasce — medido sem alocar os 4 GiB: o Data declara o tamanho sobre um buffer de 1 byte, e o init só lê o count (G4, área 1, rodada 4)")
    func ciphertextBeyondU32Refuses() throws {
        let one = UnsafeMutableRawPointer.allocate(byteCount: 1, alignment: 1)
        defer { one.deallocate() }
        let over = Data(bytesNoCopy: one, count: Int(UInt32.max) + 1, deallocator: .none)
        #expect(throws: PayloadError.ciphertextTooLong) { try make(version: 0x02, ciphertext: over) }
        let atLimit = Data(bytesNoCopy: one, count: Int(UInt32.max), deallocator: .none)
        _ = try make(version: 0x02, ciphertext: atLimit)
    }
}
