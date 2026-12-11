import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// A frase de recuperação (§12) no container zerável: o contrato do tipo — as palavras só existem dentro da closure, na ordem, e o
/// que a closure devolve ou lança atravessa (auditoria G4, área 1: o tipo não tinha suíte própria).
@Suite("RecoveryPhrase — as palavras só na closure, na ordem")
struct RecoveryPhraseTests {
    private static let words = (1...24).map { "palavra\($0)" }

    private func phrase(_ text: String) -> RecoveryPhrase { RecoveryPhrase(SecureText(Data(text.utf8))) }

    @Test("as 24 palavras separadas por espaço saem na ordem, uma por posição")
    func wordsInOrder() {
        let got = phrase(Self.words.joined(separator: " ")).withWords { $0 }
        #expect(got == Self.words)
    }

    @Test("o que a closure devolve é o que withWords devolve; o que ela lança atravessa")
    func resultAndErrorPropagate() {
        struct Stop: Error {}
        #expect(phrase("a b c").withWords { $0.count } == 3)
        #expect(throws: Stop.self) { try phrase("a b c").withWords { _ in throw Stop() } }
    }
}
