import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// TX-14 (TASK-76, spec v2.11, 76.4.1): o decode ESTRITO do corpo `0x07` da confirmação do código curto — 42 B de plaintext EXATOS (`kind ‖ sas(9) ‖ meuInviteID(16) ‖ idDoOutro(16)`),
/// sem campo opcional, e a SAS de 70 bits (os 2 bits altos do 1º byte em zero). E o dono do layout do corpo, `PairingCodeBody`.
@Suite("TX-14 — o corpo 0x07 do código curto: decode estrito e o layout do corpo")
struct PairingCodeBodyTests {
    private func plaintext(count: Int, sas0: UInt8 = 0x01) -> Data {
        var d = Data([0x07]) + Data(repeating: 0x11, count: max(0, count - 1))
        if count > 1 { d[1] = sas0 }
        return d
    }

    @Test("o byte de wire do .pairingCode é 0x07, com qualquer política de cópia (não há texto a mostrar)")
    func wireKindIs07() {
        #expect(MessageBodyCodec.wireKind(.pairingCode, .blocked) == 0x07)
        #expect(MessageBodyCodec.wireKind(.pairingCode, .allowed) == 0x07)
    }

    @Test("42 B exatos com a máscara certa decodificam: kind .pairingCode, cópia bloqueada, o corpo de 41 B intacto; e o encode é o inverso")
    func exactSizeDecodes() throws {
        let p = plaintext(count: 42)
        let body = try MessageBodyCodec.decode(p)
        #expect(body.kind == .pairingCode && body.copy == .blocked && body.body == p.dropFirst())
        #expect(MessageBodyCodec.encode(kind: .pairingCode, copy: .blocked, body: Data(p.dropFirst())) == p)
    }

    @Test("o corpo de 0, 40, 41 (o corpo de 40 B), 43 e 44 B de plaintext é malformedPairingCode: nem falta, nem sobra, e nada é devolvido")
    func wrongSizesAreRefused() {
        for n in [1, 2, 41, 43, 44, 100] {
            #expect(throws: MessageBodyError.malformedPairingCode, "plaintext de \(n) B") { _ = try MessageBodyCodec.decode(plaintext(count: n)) }
        }
    }

    @Test("sas[0] com um dos 2 bits altos ligado (0x40, 0x80, 0xC0) é malformedPairingCode; 0x3F e os 9 zeros do cruzado decodificam")
    func maskOnTheSAS() throws {
        for high in [UInt8(0x40), 0x80, 0xC0, 0x41, 0xFF] {
            #expect(throws: MessageBodyError.malformedPairingCode, "sas[0] = \(high)") { _ = try MessageBodyCodec.decode(plaintext(count: 42, sas0: high)) }
        }
        _ = try MessageBodyCodec.decode(plaintext(count: 42, sas0: 0x3F))
        let crossed = MessageBodyCodec.encode(kind: .pairingCode, copy: .blocked, body: PairingCodeBody.crossed())
        #expect(crossed.count == 42)
        _ = try MessageBodyCodec.decode(crossed)
    }

    @Test("PairingCodeBody — make e parts são inversas; comprimento errado de qualquer campo não monta; o cruzado são 41 zeros")
    func bodyLayout() throws {
        let sas = Data(repeating: 0x05, count: 9), mine = Data(repeating: 0xA1, count: 16), peer = Data(repeating: 0xB2, count: 16)
        let body = try #require(PairingCodeBody.make(sas: sas, myInviteID: mine, peerInviteID: peer))
        #expect(body.count == 41)
        let parts = try #require(PairingCodeBody.parts(body))
        #expect(parts.sas == sas && parts.sender == mine && parts.receiver == peer)
        #expect(PairingCodeBody.make(sas: Data(count: 8), myInviteID: mine, peerInviteID: peer) == nil)
        #expect(PairingCodeBody.make(sas: sas, myInviteID: Data(count: 15), peerInviteID: peer) == nil)
        #expect(PairingCodeBody.make(sas: sas, myInviteID: mine, peerInviteID: Data(count: 17)) == nil)
        #expect(PairingCodeBody.parts(body.dropLast()) == nil && PairingCodeBody.parts(body + Data([0])) == nil)
        #expect(PairingCodeBody.crossed() == Data(count: 41))
    }
}
