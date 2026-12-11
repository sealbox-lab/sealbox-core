import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §19.5b-12 — o enchimento de 2 B do envelope vem do CSPRNG do sistema; sem ele, nada vira wire e o estado não muda (G4 r23, KC1:
/// a guarda do status existia e nenhum teste a exercitava).
@Suite("SessionCipher — sem entropia para o enchimento, o início e o envio recusam (§19.5b-12, G4 r23 KC1)")
struct SessionCipherEntropyTests {
    @Test("o início: o preparo lança o erro único")
    func startWithoutEntropy() throws {
        let pair = try SessionPair.make()
        let failing = SessionCipher(keyStore: pair.ana.store, myBundle: pair.ana.bundle, clock: SessionPair.clock, random: .failing)
        #expect(throws: SecureRandomError.entropyUnavailable) {
            _ = try failing.prepareStart(SessionPair.body("início"), to: pair.bia.bundle, contact: pair.biaOnAna,
                                         opening: pair.opening(.quantum, series: 1))
        }
    }

    @Test("a cadeia: o envio lança o erro único, e o estado não muda")
    func sendWithoutEntropy() throws {
        var pair = try SessionPair.make()
        let sid = try pair.start(.quantum)
        let failing = SessionCipher(keyStore: pair.ana.store, myBundle: pair.ana.bundle, clock: SessionPair.clock, random: .failing)
        var state = pair.ana.state
        let before = state
        #expect(throws: SecureRandomError.entropyUnavailable) {
            _ = try failing.send(SessionPair.body("sem enchimento"), session: sid, recipient: pair.bia.bundle, state: &state)
        }
        #expect(state == before, "a falha mudou o estado")
    }
}
