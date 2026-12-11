import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Os dublês do sistema de arquivos do App Group aguentam threads como o real (auditoria de 26/09). O real é seguro entre threads —
/// a gravação é atômica (`.atomic`), e quem lê vê o arquivo velho ou o novo —, e a produção lê a config na fila do backup automático
/// enquanto a main a grava. Os dublês eram um dicionário e dois arrays sem lock: o Thread Sanitizer derrubava a suíte do kit
/// inteira nessa corrida, e nenhum teste do `SealboxKitTests` rodava sob ele.
@Suite("Os dublês do sistema de arquivos do App Group — seguros entre threads, como o real")
struct AppGroupFileSystemDoublesTests {
    @Test("o dublê em memória: gravar, ler e apagar de threads diferentes não corrompe nem derruba o processo")
    func inMemoryAcrossThreads() throws {
        let fs = InMemoryAppGroupFileSystem()
        DispatchQueue.concurrentPerform(iterations: 2_000) { i in
            let name = "f\(i % 16)"
            switch i % 3 {
            case 0: try? fs.write(Data([UInt8(i % 256)]), to: name)
            case 1: _ = fs.read(name)
            default: try? fs.delete(name)
            }
        }
        try fs.write(Data([7]), to: "fim")
        #expect(fs.read("fim") == Data([7]))
    }

    @Test("o dublê que observa as gravações: o registro de cada gravação não se perde entre threads")
    func observerAcrossThreads() throws {
        let fs = LockObservingAppGroupFileSystem()
        DispatchQueue.concurrentPerform(iterations: 2_000) { i in
            try? fs.write(Data([1]), to: "f\(i % 16)")
            _ = fs.read("f\(i % 16)")
        }
        #expect(fs.writes.count == 2_000)
    }

    /// G0160 (auditoria 19/10): a outra thread segura o lock; esta grava, apaga e apaga-reportando FORA dele. O registro tem de dizer
    /// `locked == false` — o lock "na mão" é o da thread que grava, não o de qualquer thread (senão uma gravação sem lock dá verde).
    @Test("o dublê que observa: a gravação e o apagar de uma thread SEM o lock, com outra thread segurando-o, registram locked == false; dentro do lock da própria thread, true")
    func observerSeesTheLockOfTheWritingThread() throws {
        let fs = LockObservingAppGroupFileSystem()
        let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
        let holder = Thread {
            try? fs.withExclusiveLock { held.signal(); release.waitOrRecord("a soltura da dona do lock") }
            done.signal()
        }
        holder.start()
        try held.waitOrFail("a dona dentro do lock")
        try fs.write(Data([1]), to: "a")
        try fs.delete("a")
        try fs.write(Data([1]), to: "b")
        try fs.deleteReporting("b")
        release.signal()
        try done.waitOrFail("a saída da dona do lock")
        #expect(fs.writes.map(\.locked) == [false, false], "a gravação sem lock foi vista como com lock (o lock era de outra thread)")
        #expect(fs.deletes.map(\.locked) == [false, false], "o apagar sem lock foi visto como com lock (o lock era de outra thread)")

        try fs.withExclusiveLock {
            try fs.write(Data([2]), to: "c")
            try fs.delete("c")
        }
        #expect(fs.writes.last?.locked == true && fs.deletes.last?.locked == true, "dentro do lock da própria thread, o registro tem de dizer true")
    }

    @Test("o dublê que falha: o unreadableOnce faz a PRÓXIMA leitura de cada nome devolver nil e o tira do conjunto sozinho (a 2ª lê os bytes); outro nome não o consome; o readPrefix o consome como o read; a listagem o mostra o tempo todo (o T22 do órfão rotativo)")
    func faultyUnreadableOnceFailsOnlyTheNextReadOfThatName() throws {
        let fs = FaultyAppGroupFileSystem()
        try fs.write(Data([1, 2, 3]), to: "blob.a")
        try fs.write(Data([4, 5]), to: "blob.b")
        fs.unreadableOnce = ["blob.a", "blob.b"]

        #expect(fs.read("blob.a") == nil, "a próxima leitura do nome não falhou")
        #expect(fs.unreadableOnce == ["blob.b"], "só o nome lido saiu do conjunto")
        #expect(fs.read("blob.a") == Data([1, 2, 3]), "a 2ª leitura do mesmo nome não leu os bytes")
        #expect(fs.readPrefix("blob.b", count: 1) == nil, "o readPrefix não consumiu o tiro como o read")
        #expect(fs.unreadableOnce.isEmpty)
        #expect(fs.readPrefix("blob.b", count: 1) == Data([4]))
        #expect(try fs.rootFilenames().sorted() == ["blob.a", "blob.b"], "a listagem deixou de mostrar o arquivo")

        // o `unreadable` (permanente) segue como era: toda leitura devolve nil e o conjunto não se esvazia
        fs.unreadable = ["blob.a"]
        #expect(fs.read("blob.a") == nil && fs.read("blob.a") == nil && fs.unreadable == ["blob.a"])
    }

    @Test("TASK-111 — o unreadableWhole: o read devolve nil e o readPrefix devolve os primeiros bytes do mesmo arquivo; a listagem o mostra; outro nome lê inteiro; o unreadable segue derrubando o prefixo; o limite do prefixo vale")
    func faultyUnreadableWholeReadsThePrefixAndNotTheWhole() throws {
        let fs = FaultyAppGroupFileSystem()
        try fs.write(Data([1, 2, 3, 4, 5]), to: "blob.a")
        try fs.write(Data([6, 7]), to: "blob.b")
        fs.unreadableWhole = ["blob.a"]

        #expect(fs.read("blob.a") == nil, "o inteiro do nome do conjunto leu")
        #expect(fs.read("blob.a") == nil, "o conjunto é permanente: a 2ª leitura leu")
        #expect(fs.readPrefix("blob.a", count: 3) == Data([1, 2, 3]), "o prefixo do nome do conjunto não leu")
        #expect(fs.readPrefix("blob.a", count: 99) == Data([1, 2, 3, 4, 5]), "o prefixo maior que o arquivo não devolveu o arquivo")
        #expect(fs.unreadableWhole == ["blob.a"], "o conjunto se esvaziou")
        #expect(try fs.rootFilenames().sorted() == ["blob.a", "blob.b"], "a listagem deixou de mostrar o arquivo")
        #expect(fs.read("blob.b") == Data([6, 7]) && fs.readPrefix("blob.b", count: 1) == Data([6]), "outro nome foi afetado")

        fs.unreadable = ["blob.a"]
        #expect(fs.readPrefix("blob.a", count: 3) == nil, "o unreadable não derrubou o prefixo")
    }

    @Test("AT20-01 — o nth: só a n-ésima gravação dos nomes falha, contada desde que o modo foi ligado; outro nome não conta; religar zera a conta")
    func faultyNthFailsOnlyThatWrite() throws {
        let fs = FaultyAppGroupFileSystem()
        try fs.write(Data([1]), to: "blob.a")   // antes de ligar: não conta
        fs.writeFailure = .nth(2, of: ["blob.a"])
        for round in [1, 2] {
            try fs.write(Data([2]), to: "blob.a")
            try fs.write(Data([9]), to: "blob.b")   // outro nome: passa e não conta
            #expect(throws: FaultyAppGroupFileSystem.Injected.self, "rodada \(round)") { try fs.write(Data([3]), to: "blob.a") }
            #expect(fs.read("blob.a") == Data([2]) && fs.read("blob.b") == Data([9]), "rodada \(round): a gravação que falhou se aplicou")
            try fs.write(Data([4]), to: "blob.a")
            #expect(fs.read("blob.a") == Data([4]), "rodada \(round): a gravação depois da n-ésima não passou")
            fs.writeFailure = .nth(2, of: ["blob.a"])   // religar zera a conta
        }
    }
}
