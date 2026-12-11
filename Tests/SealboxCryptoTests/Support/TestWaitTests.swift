import Foundation
import Testing

/// TASK-109 (28/11): o ajudante das esperas do kit (`TestWait.swift`) nos dois estados: o estouro reprova em tempo curto (o teste vermelho, não a suíte pendurada),
/// com a falha que nomeia a espera, e a passagem normal passa. Roda no alvo aberto, o da cópia de referência; a outra cópia é idêntica byte a byte pela régua.
@Suite("TestWait — a espera com prazo do kit (TASK-109)")
struct TestWaitTests {
    private func elapsed(since t0: DispatchTime) -> Double { Double(DispatchTime.now().uptimeNanoseconds - t0.uptimeNanoseconds) / 1e9 }
    /// A falha fala da espera: o comentário do `Issue.record`, ou o `Estouro` lançado (o Swift Testing registra o erro lançado como outra falha).
    private func names(_ issue: Issue, _ espera: String) -> Bool {
        if let estouro = issue.error as? TestWait.Estouro { return estouro.espera.contains(espera) }
        return issue.comments.contains { $0.rawValue.contains(espera) }
    }

    @Test("o estouro do waitOrFail registra a falha com o nome da espera e lança, no prazo")
    func waitOrFailTimesOut() throws {
        let never = DispatchSemaphore(value: 0)
        let t0 = DispatchTime.now()
        try withKnownIssue("o estouro tem de reprovar") {
            try never.waitOrFail("o sinal que nunca vem", prazo: 0.05)
        } matching: { issue in
            names(issue, "o sinal que nunca vem")
        }
        #expect(elapsed(since: t0) < 2, "o estouro demorou: a espera não respeitou o prazo")
    }

    @Test("o estouro do waitOrRecord registra a falha e segue, devolvendo false, no prazo")
    func waitOrRecordTimesOut() {
        let never = DispatchSemaphore(value: 0)
        let t0 = DispatchTime.now()
        var got = true
        withKnownIssue("o estouro tem de reprovar") {
            got = never.waitOrRecord("o lock que ninguém solta", prazo: 0.05)
        } matching: { issue in
            names(issue, "o lock que ninguém solta")
        }
        #expect(!got)
        #expect(elapsed(since: t0) < 2, "o estouro demorou: a espera não respeitou o prazo")
    }

    @Test("a passagem normal: o sinal que chega passa sem falha")
    func signalPasses() throws {
        let sem = DispatchSemaphore(value: 0)
        Thread { sem.signal() }.start()
        try sem.waitOrFail("o sinal da outra thread")
        sem.signal()
        #expect(sem.waitOrRecord("o sinal já dado"))
    }
}
