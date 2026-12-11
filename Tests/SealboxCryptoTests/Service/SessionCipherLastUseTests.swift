import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §26.1 — "o relógio: o último uso, nos dois sentidos". A `StoredSession.lastSent` é escrita pela fundação por ENVIAR
/// (`commitStart`, com o mesmo instante da `lastAccepted`), pela fundação por RECEBER (`commitFirstStart`, `lastSent = 0` — o
/// `lastAccepted` já é o instante dela) e por todo `send` seguinte (o mesmo `now` do envio, sem tocar `lastAccepted`).
@Suite("SessionCipher — o último uso (§26.1): lastSent na fundação e no envio")
struct SessionCipherLastUseTests {
    private func body(_ text: String) -> SessionBody {
        SessionBody(kind: .attachment, copy: .blocked, text: Data(text.utf8), repostedOpening: nil, certObject: nil)
    }

    @Test("commitStart grava lastSent = lastAccepted = now do início; commitFirstStart (quem recebe) grava lastSent = 0")
    func foundationWritesLastSent() throws {
        var p = try SessionPair.make()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                             state: &p.ana.state)
        let nowS = UInt64(SessionPair.now.timeIntervalSince1970)
        let ana = try #require(p.ana.state.sessions.first)
        #expect(ana.lastSent == nowS && ana.lastAccepted == nowS, "a fundação por enviar grava os dois no mesmo instante")

        guard case .message = try p.bia.cipher.open(payload, state: &p.bia.state, sender: p.resolver()) else {
            Issue.record("a Bia não abriu o início"); return
        }
        let bia = try #require(p.bia.state.sessions.first)
        #expect(bia.lastSent == 0, "a fundação por receber não inventa um envio")
        #expect(bia.lastAccepted == nowS, "o lastAccepted da fundação por receber é o instante dela")
    }

    @Test("send grava o lastSent com o now do envio, sem tocar o lastAccepted (mutante: o lastSent não gravado no send)")
    func sendWritesLastSent() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let later = SessionPair.now.addingTimeInterval(3600)
        let laterS = UInt64(later.timeIntervalSince1970)
        let sendingCipher = SessionCipher(keyStore: p.ana.store, myBundle: p.ana.bundle, clock: { later })
        let before = try #require(p.ana.state.sessions.first)
        _ = try sendingCipher.send(body("depois"), session: sid, recipient: p.bia.bundle, state: &p.ana.state)
        let after = try #require(p.ana.state.sessions.first)
        #expect(after.lastSent == laterS, "o send não atualizou o lastSent para o now do envio")
        #expect(after.lastAccepted == before.lastAccepted, "o send tocou o lastAccepted, que só a recepção grava")
    }
}
