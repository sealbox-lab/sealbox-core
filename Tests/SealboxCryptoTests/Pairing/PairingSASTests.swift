import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// As palavras da SAS: os limites que o vetor do Go não cobre (comprimento, lista) e o que a spec diz dos bits (TASK-76, 76.3.2).
@Suite("PairingSAS — comprimento e bits (TASK-76)")
struct PairingSASTests {
    @Test("S de comprimento diferente de 9 não vira índices nem palavras: erro tipado")
    func wrongLengthIsRefused() {
        for n in [0, 8, 10, 16] {
            #expect(throws: PairingSAS.Failure.invalidLength) { _ = try PairingSAS.indices(Data(count: n)) }
            #expect(throws: PairingSAS.Failure.invalidLength) { _ = try PairingSAS.words(Data(count: n)) }
        }
    }

    @Test("code: R de comprimento diferente de 9 (em qualquer dos dois lados) é erro tipado, nunca uma SAS truncada")
    func codeRefusesWrongLength() throws {
        let nine = Data(repeating: 0x2A, count: 9)
        for n in [0, 8, 10, 16] {
            let wrong = Data(repeating: 0x15, count: n)
            #expect(throws: PairingSAS.Failure.invalidLength) { _ = try PairingSAS.code(wrong, nine) }
            #expect(throws: PairingSAS.Failure.invalidLength) { _ = try PairingSAS.code(nine, wrong) }
        }
        #expect(try PairingSAS.code(nine, nine) == Data(count: 9))
    }

    @Test("os 2 bits altos do 1º byte não entram: são os 70 bits baixos dos 72 (a spec)")
    func highTwoBitsAreOutside() throws {
        let base = Data([0x15, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55])
        var withHigh = base
        withHigh[0] |= 0xC0
        #expect(try PairingSAS.indices(base) == PairingSAS.indices(withHigh))
    }

    @Test("os extremos: S zero dá sete vezes o índice 0; S com os 70 bits em 1 dá sete vezes o 1023")
    func extremes() throws {
        #expect(try PairingSAS.indices(Data(count: 9)) == Array(repeating: 0, count: 7))
        let full = Data([0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        #expect(try PairingSAS.indices(full) == Array(repeating: 1023, count: 7))
    }

    @Test("a lista ausente falha fechada: o erro da lista sobe, nenhuma palavra sai")
    func missingListFailsClosed() {
        #expect(throws: SecurityCode.Failure.wordlistUnavailable) { _ = try PairingSAS.words(Data(count: 9), list: nil) }
    }
}
