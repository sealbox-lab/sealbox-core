import Foundation
import Testing

// TASK-109 (28/11): o ajudante das esperas por semáforo nos alvos de teste do kit, recortado do `TestHold.swift` do app (o `TestWait` e as esperas do semáforo; o
// portão `TestHold` não entra: o kit não o usa). No app, o mutante ME2 do lote 5 (pacote 1128-081827) pendurou a suíte 34 min numa espera sem prazo; no kit não houve
// trava medida, e o conserto é preventivo da mesma classe. Aqui toda espera tem prazo, e o estouro reprova dizendo QUAL espera estourou: a regressão vira teste
// vermelho, nunca suíte pendurada. Há uma cópia IDÊNTICA por alvo (`SealboxCryptoTests/Support/` e `SealboxKitTests/Support/`): os alvos não têm apoio de teste
// comum fora de `Sources/`, e o ponto único é a régua (`esperaSemPrazoViolations`, `verify callsites`), que compara as cópias byte a byte e proíbe o `.wait()`
// sem prazo nos alvos de teste do kit fora delas.

enum TestWait {
    /// O prazo padrão de toda espera, o mais comum nos testes do kit (`wait(timeout: .now() + 30)`, 12 das 35 na forma `.now() + N` em 28/11; o app usa 10): folgado sobre
    /// o que se espera (uma thread crua que toma o lock com a suíte em paralelo, um export do backup) e curto diante do vigia dos lotes.
    static let prazo: TimeInterval = 30

    /// A espera que estourou o prazo; o `description` é a mensagem do teste vermelho.
    struct Estouro: Error, CustomStringConvertible {
        let espera: String
        let prazo: TimeInterval
        var description: String { "a espera «\(espera)» estourou o prazo de \(prazo) s" }
    }
}

extension DispatchSemaphore {
    /// O lado do TESTE (onde se pode lançar): espera o sinal com prazo; no estouro, registra a falha com o nome da espera e lança.
    func waitOrFail(_ espera: String, prazo: TimeInterval = TestWait.prazo, sourceLocation: SourceLocation = #_sourceLocation) throws {
        guard wait(timeout: .now() + prazo) == .timedOut else { return }
        let estouro = TestWait.Estouro(espera: espera, prazo: prazo)
        Issue.record(Comment(rawValue: estouro.description), sourceLocation: sourceLocation)
        throw estouro
    }

    /// O lado que NÃO pode lançar (o fecho do código sob teste, o bloco de uma fila, uma `Thread`): espera o sinal com prazo; no estouro, registra a falha com o nome
    /// da espera e SEGUE (a thread se solta). Devolve se o sinal chegou.
    @discardableResult
    func waitOrRecord(_ espera: String, prazo: TimeInterval = TestWait.prazo, sourceLocation: SourceLocation = #_sourceLocation) -> Bool {
        guard wait(timeout: .now() + prazo) == .timedOut else { return true }
        Issue.record(Comment(rawValue: TestWait.Estouro(espera: espera, prazo: prazo).description), sourceLocation: sourceLocation)
        return false
    }
}
