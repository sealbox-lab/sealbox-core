import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-116 U1 (spec §3.1, §12.1) — o escopo de uma ação pedida pela pessoa e a espera do decorador: depois dos 150 ms de hoje, só com escopo, na
/// thread do `run` que o abriu, fora da main, com orçamento > 0 e a sessão aberta; o orçamento é da AÇÃO e soma só o tempo esperando (E1); a
/// condição é reconferida depois da espera, antes do `flock` e do corpo; o `flock` entre processos não espera. Tempo real: uma thread dona segura o
/// lock do decorador e o solta por sinal ou por prazo, com margens largas.
@Suite("LockWaitScope — a ação da pessoa espera o lock, com orçamento (TASK-116 U1)")
struct LockWaitScopeTests {
    struct BodyFailure: Error {}

    /// O decorador e o de dentro numa caixa `@unchecked Sendable`: os fechos de `Thread` e de `Task` os levam sem depender de como o Swift 6 trata a captura.
    final class World: @unchecked Sendable {
        let inner = InMemoryAppGroupFileSystem()
        let fs: ReentrantLockingFileSystem
        init() { fs = ReentrantLockingFileSystem(inner: inner) }
    }

    /// Os eventos do escopo, as chamadas ao `mayProceed` e a condição que o teste vira, sob `NSLock` (escritos de outras threads).
    final class Probe: @unchecked Sendable {
        private let lock = NSLock()
        private var _events: [String] = []
        private var _checks = 0
        private var _open: Bool
        var onBegan: (@Sendable () -> Void)?
        init(open: Bool = true) { _open = open }
        var events: [String] { lock.withLock { _events } }
        var checks: Int { lock.withLock { _checks } }
        func close() { lock.withLock { _open = false } }
        func mayProceed() -> Bool { lock.withLock { _checks += 1; return _open } }
        func record(_ event: LockWaitEvent) {
            let name: String
            switch event {
            case .began: name = "began"
            case .ended(let sessionOpen): name = "ended(\(sessionOpen))"
            }
            lock.withLock { _events.append(name) }
            if case .began = event { onBegan?() }
        }
        func scope(budget: TimeInterval) -> LockWaitScope {
            LockWaitScope(budget: budget, mayProceed: { [self] in mayProceed() }, onWait: { [self] in record($0) })
        }
    }

    /// Uma thread dona que segura o lock do decorador até ser solta; o `init` volta quando ela já está dentro.
    final class Holder: @unchecked Sendable {
        private let gate = DispatchSemaphore(value: 0)
        private let done = DispatchSemaphore(value: 0)
        init(_ world: World) {
            let entered = DispatchSemaphore(value: 0)
            Thread { [gate, done] in
                try? world.fs.withExclusiveLock { entered.signal(); gate.waitOrRecord("a soltura da dona do lock") }
                done.signal()
            }.start()
            entered.waitOrRecord("a dona dentro do lock")
        }
        func release() { gate.signal() }
        /// Solta a dona depois de `delay`, por uma thread crua (como a própria dona): o bloco no `DispatchQueue.global()` não rodava dentro do orçamento com a suíte em paralelo
        /// (16/11: os seis testes que usam este atraso falharam duas vezes no Mac, ~21 s cada, com orçamento de até 5 s). Hipótese até a rodada do Mac.
        func release(after delay: TimeInterval) { Thread { [gate] in Thread.sleep(forTimeInterval: delay); gate.signal() }.start() }
        /// Solta (se ainda não soltou) e espera a dona sair.
        func finish() { gate.signal(); done.waitOrRecord("a saída da dona do lock") }
    }

    static func uptime() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

    /// Roda `body` numa `Thread` crua (fora de qualquer tarefa) e espera ela acabar.
    static func onRawThread(_ body: @escaping @Sendable () -> Void) {
        let done = DispatchSemaphore(value: 0)
        Thread { body(); done.signal() }.start()
        done.waitOrRecord("o fim do corpo na thread crua")
    }

    @Test("TASK-116 T1.1 — o lock livre, com e sem escopo: o corpo roda 1×, nenhum evento e nenhuma chamada ao mayProceed (o caminho livre não lê o escopo)")
    func freePathHasNoEvents() throws {
        let world = World()
        let probe = Probe()
        var runs = 0
        try world.fs.withExclusiveLock { runs += 1 }
        try probe.scope(budget: 5).run { try world.fs.withExclusiveLock { runs += 1 } }
        #expect(runs == 2)
        #expect(probe.events.isEmpty)
        #expect(probe.checks == 0, "o caminho livre chamou o mayProceed")
    }

    @Test("TASK-116 T1.2 — sem escopo, a dona presa: AppGroupLockBusy(contended: true) em ~150 ms, o corpo não roda (o comportamento de hoje)")
    func noScopeIsToday() throws {
        let world = World()
        let holder = Holder(world)
        defer { holder.finish() }
        var ran = false
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy(contended: true)) { try world.fs.withExclusiveLock { ran = true } }
        let waited = Self.uptime() - start
        #expect(!ran)
        #expect(waited >= ReentrantLockingFileSystem.waitLimit * 0.9 && waited < 1.0, "esperou \(waited) s")
    }

    @Test("TASK-116 T1.3 — com escopo, a dona solta em ~400 ms: o corpo roda 1×, eventos [began, ended(true)], a espera passa de 0,4 s")
    func scopeWaitsAndRunsOnce() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        holder.release(after: 0.4)
        var runs = 0
        let start = Self.uptime()
        try probe.scope(budget: 5).run { try world.fs.withExclusiveLock { runs += 1 } }
        #expect(runs == 1)
        #expect(probe.events == ["began", "ended(true)"])
        #expect(Self.uptime() - start >= 0.38)
    }

    @Test("TASK-116 T1.4 — com escopo, a dona não solta: o ocupado no fim do orçamento (0,3 s), o corpo não roda, eventos [began, ended(true)]")
    func scopeGivesUpAtBudget() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        var ran = false
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy(contended: true)) { try probe.scope(budget: 0.3).run { try world.fs.withExclusiveLock { ran = true } } }
        let waited = Self.uptime() - start
        #expect(!ran)
        #expect(probe.events == ["began", "ended(true)"])
        #expect(waited >= (ReentrantLockingFileSystem.waitLimit + 0.3) * 0.9 && waited < 2.0, "esperou \(waited) s")
    }

    @Test("TASK-116 T1.5 — o mayProceed falso desde o começo (sessão fechada): o ocupado em ~150 ms e nenhum evento (guarda a)")
    func closedSessionNeverWaits() throws {
        let world = World()
        let probe = Probe(open: false)
        let holder = Holder(world)
        defer { holder.finish() }
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy(contended: true)) { try probe.scope(budget: 5).run { try world.fs.withExclusiveLock {} } }
        #expect(Self.uptime() - start < 1.0)
        #expect(probe.events.isEmpty)
    }

    @Test("TASK-116 T1.6 — a sessão fecha durante a espera: o ocupado, o corpo não roda, o lock de dentro não é pedido, eventos [began, ended(false)], e o lock volta livre para outra thread (guarda b)")
    func closedDuringWaitAborts() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        probe.onBegan = { probe.close(); holder.release() }
        var ran = false
        #expect(throws: AppGroupLockBusy(contended: true)) { try probe.scope(budget: 5).run { try world.fs.withExclusiveLock { ran = true } } }
        #expect(!ran)
        #expect(world.inner.lockAcquisitions == 1, "o de dentro foi pedido depois da espera (só a dona devia tê-lo pedido)")
        #expect(probe.events == ["began", "ended(false)"])
        holder.finish()
        final class After: @unchecked Sendable {
            private let lock = NSLock()
            private var _acquired = false
            var acquired: Bool { lock.withLock { _acquired } }
            func markAcquired() { lock.withLock { _acquired = true } }
        }
        let after = After()
        Self.onRawThread {
            do { try world.fs.withExclusiveLock { after.markAcquired() } } catch {}
        }
        #expect(after.acquired, "guarda (b) abortou mas deixou threadLock preso para outra thread (mutante L75 RSE)")
        #expect(world.inner.lockAcquisitions == 2)
    }

    @Test("TASK-116 T1.7 — na main: o run não abre o escopo, e a aquisição com a dona presa recebe o ocupado em ~150 ms, sem evento")
    @MainActor
    func mainNeverWaits() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy(contended: true)) {
            try probe.scope(budget: 5).run {
                #expect(LockWaitScope.current == nil, "o run abriu o escopo na main")
                try world.fs.withExclusiveLock {}
            }
        }
        #expect(Self.uptime() - start < 1.0)
        #expect(probe.events.isEmpty)
    }

    @Test("TASK-116 T1.8 — fora de qualquer tarefa (Thread crua): o withValue síncrono vale, a thread com escopo espera e roda, a outra sem escopo recebe o ocupado em ~150 ms")
    func scopeIsPerThreadOutsideTasks() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        holder.release(after: 0.6)
        final class Results: @unchecked Sendable { var sawScope = false; var scopedRan = false; var otherBusy = false; var otherWaited = 0.0 }
        let results = Results()
        let scope = probe.scope(budget: 5)
        let other = DispatchSemaphore(value: 0)
        Thread {
            let start = Self.uptime()
            do { try world.fs.withExclusiveLock {} } catch is AppGroupLockBusy { results.otherBusy = true } catch {}
            results.otherWaited = Self.uptime() - start
            other.signal()
        }.start()
        Self.onRawThread {
            scope.run {
                results.sawScope = LockWaitScope.current === scope
                try? world.fs.withExclusiveLock { results.scopedRan = true }
            }
        }
        try other.waitOrFail("a thread sem escopo")
        #expect(results.sawScope, "PREMISSA FALSA (§3.2, não verificada): o withValue síncrono fora de uma tarefa não pôs o escopo no contexto")
        #expect(results.scopedRan)
        #expect(results.otherBusy && results.otherWaited < 1.0, "a thread sem escopo esperou \(results.otherWaited) s")
        #expect(probe.events == ["began", "ended(true)"])
    }

    @Test("TASK-116 T1.8b — duas threads cruas, cada uma com o seu escopo e a sua dona: as duas esperam e rodam o corpo (o escopo é de cada thread, não um valor global)")
    func twoScopesOnTwoThreads() throws {
        let worlds = [World(), World()]
        let probes = [Probe(), Probe()]
        let holders = worlds.map { Holder($0) }
        defer { holders.forEach { $0.finish() } }
        holders.forEach { $0.release(after: 0.6) }
        final class Ran: @unchecked Sendable {
            private let lock = NSLock()
            private var marks = [false, false]
            var all: [Bool] { lock.withLock { marks } }
            func mark(_ i: Int) { lock.withLock { marks[i] = true } }
        }
        let ran = Ran()
        let done = DispatchSemaphore(value: 0)
        for i in 0..<2 {
            let scope = probes[i].scope(budget: 5), world = worlds[i]
            Thread {
                scope.run { try? world.fs.withExclusiveLock { ran.mark(i) } }
                done.signal()
            }.start()
        }
        try done.waitOrFail("a 1ª das duas threads com escopo")
        try done.waitOrFail("a 2ª das duas threads com escopo")
        #expect(ran.all == [true, true], "uma das threads perdeu o próprio escopo (o valor de uma vazou para a outra)")
        #expect(probes[0].events == ["began", "ended(true)"] && probes[1].events == ["began", "ended(true)"])
    }

    @Test("TASK-116 T1.9 — fora de tarefa: o escopo some no fim do run (que volta ou lança), o aninhado devolve o de fora, e depois do run ele não vale mais")
    func scopeEndsWithRun() throws {
        let outer = Probe().scope(budget: 5)
        let inner = Probe().scope(budget: 5)
        final class Trail: @unchecked Sendable { var marks: [Bool] = []; var remainingAfter: TimeInterval?? = .none }
        let trail = Trail()
        Self.onRawThread {
            trail.marks.append(LockWaitScope.current == nil)
            outer.run {
                trail.marks.append(LockWaitScope.current === outer)
                inner.run { trail.marks.append(LockWaitScope.current === inner) }
                trail.marks.append(LockWaitScope.current === outer)
            }
            trail.marks.append(LockWaitScope.current == nil)
            _ = try? outer.run { () throws -> Void in throw BodyFailure() }
            trail.marks.append(LockWaitScope.current == nil)
            trail.remainingAfter = .some(outer.remaining())
        }
        #expect(trail.marks == [true, true, true, true, true, true])
        #expect(trail.remainingAfter == .some(nil), "o escopo ainda vale depois do run")
    }

    @Test("TASK-116 T1.10 — a reentrada da mesma thread, dentro do escopo, não espera nem chama o mayProceed")
    func reentrantNeverWaits() throws {
        let world = World()
        let probe = Probe()
        var depth = 0
        try probe.scope(budget: 5).run {
            try world.fs.withExclusiveLock { try world.fs.withExclusiveLock { depth = 2 } }
        }
        #expect(depth == 2)
        #expect(probe.events.isEmpty && probe.checks == 0)
    }

    @Test("TASK-116 T1.11 — o flock entre processos ocupado, com escopo: o ocupado na hora, sem evento (guarda c: o flock não espera)")
    func flockUnchanged() throws {
        let world = World()
        let probe = Probe()
        world.inner.holdsLockExternally = true
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy.self) { try probe.scope(budget: 5).run { try world.fs.withExclusiveLock {} } }
        #expect(Self.uptime() - start < ReentrantLockingFileSystem.waitLimit + 0.5)
        #expect(probe.events.isEmpty)
    }

    @Test("TASK-116 T1.12 — o corpo já vê o ended(true): o evento vem antes do corpo")
    func endedArrivesBeforeBody() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        holder.release(after: 0.3)
        var seen: [String] = []
        try probe.scope(budget: 5).run { try world.fs.withExclusiveLock { seen = probe.events } }
        #expect(seen == ["began", "ended(true)"])
    }

    @Test("TASK-116 T1.13 — E1: uma pausa SEM lock entre duas aquisições não conta; com orçamento 2,0 s, duas esperas curtas (0,25 s cada) separadas por 2,0 s rodam as duas")
    func pauseOutsideWaitDoesNotCount() throws {
        let world = World()
        let probe = Probe()
        // Tempos relativos ao `.began` (a dona só solta depois dele) e ao orçamento: a soma das esperas (2 × `wait`) cabe com folga; a pausa sozinha
        // (`pause` = orçamento) estouraria o orçamento se contasse.
        let budget: TimeInterval = 2.0
        let wait = budget / 8
        let pause = budget
        let scope = probe.scope(budget: budget)
        var runs = 0
        try scope.run {
            let first = Holder(world)
            probe.onBegan = { first.release(after: wait) }
            try world.fs.withExclusiveLock { runs += 1 }
            first.finish()
            let second = Holder(world)
            probe.onBegan = { second.release(after: wait) }
            Thread.sleep(forTimeInterval: pause)   // o Argon2id ou a Face ID de mentira: fora do lock
            try world.fs.withExclusiveLock { runs += 1 }
            second.finish()
        }
        #expect(runs == 2, "a 2.ª aquisição desistiu: a pausa fora do lock entrou na conta")
        #expect(probe.events == ["began", "ended(true)", "began", "ended(true)"])
    }

    @Test("TASK-116 T1.14 — E1: as esperas somam; com orçamento 2,0 s, a 1.ª espera 1,2 s e roda, a 2.ª (a dona soltaria em 1,6 s) desiste no que resta")
    func waitsAddUpAcrossAcquisitions() throws {
        let world = World()
        let probe = Probe()
        // Tempos relativos ao `.began` (a dona só solta depois dele): a 1.ª espera cabe no orçamento; a 2.ª dona soltaria dentro do orçamento
        // (orçamento por aquisição rodaria o corpo) mas depois do que resta (orçamento − 1.ª espera), então a soma faz a 2.ª desistir.
        let budget: TimeInterval = 2.0
        let firstWait = budget * 0.6
        let secondRelease = budget * 0.8
        let scope = probe.scope(budget: budget)
        var runs = 0
        var secondBusy = false
        var secondWaited = 0.0
        scope.run {
            let first = Holder(world)
            probe.onBegan = { first.release(after: firstWait) }
            try? world.fs.withExclusiveLock { runs += 1 }
            first.finish()
            let second = Holder(world)
            probe.onBegan = { second.release(after: secondRelease) }
            let start = Self.uptime()
            do { try world.fs.withExclusiveLock { runs += 1 } } catch is AppGroupLockBusy { secondBusy = true } catch {}
            secondWaited = Self.uptime() - start
            second.finish()
        }
        #expect(runs == 1, "a 2.ª aquisição esperou o orçamento inteiro de novo (orçamento por aquisição)")
        #expect(secondBusy)
        #expect(secondWaited < budget, "a 2.ª esperou \(secondWaited) s")
        #expect(probe.events == ["began", "ended(true)", "began", "ended(true)"])
    }

    @Test("TASK-116 T1.14b — o orçamento esgotado: a aquisição seguinte recebe o ocupado em ~150 ms, sem evento e sem chamar o mayProceed (guarda a: o que resta tem de ser > 0)")
    func exhaustedBudgetIsToday() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        let scope = probe.scope(budget: 0.3)
        var busy = false
        var waited = 0.0
        scope.run {
            scope.add(waited: 0.3)   // a soma das esperas da ação já chegou ao orçamento (E1)
            let start = Self.uptime()
            do { try world.fs.withExclusiveLock {} } catch is AppGroupLockBusy { busy = true } catch {}
            waited = Self.uptime() - start
        }
        #expect(busy)
        #expect(waited < 1.0, "esperou \(waited) s")
        #expect(probe.events.isEmpty, "o orçamento esgotado ainda abriu uma espera: \(probe.events)")
        #expect(probe.checks == 0, "o orçamento esgotado chamou o mayProceed")
    }

    @Test("TASK-116 T1.15 — a Task {} criada no corpo (o run numa thread crua) herda o valor e é recusada: a filha durante o run e a filha depois dele recebem o ocupado em ~150 ms, sem evento")
    func childTaskDoesNotInherit() async throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        let scope = probe.scope(budget: 5)
        final class Child: @unchecked Sendable { var inherited = false; var busy = false; var waited = 0.0 }
        final class Late: @unchecked Sendable { var task: Task<Void, Never>? }
        let during = Child()
        let after = Child()
        let late = Late()
        // R4 (revisão curta da v3): o `run` é síncrono e espera a filha de dentro dele; quem espera é uma thread crua, nunca uma do pool cooperativo
        // (a filha precisa do pool para rodar). O teste só SUSPENDE (a continuação) até a thread crua sair do `run`.
        await withCheckedContinuation { (finished: CheckedContinuation<Void, Never>) in
            Thread {
                scope.run {
                    let duringDone = DispatchSemaphore(value: 0)
                    Task {
                        during.inherited = LockWaitScope.current === scope
                        let start = Self.uptime()
                        do { try world.fs.withExclusiveLock {} } catch is AppGroupLockBusy { during.busy = true } catch {}
                        during.waited = Self.uptime() - start
                        duringDone.signal()
                    }
                    duringDone.waitOrRecord("a tarefa filha dentro do run")
                    late.task = Task {
                        try? await Task.sleep(nanoseconds: 300_000_000)   // depois de o run voltar
                        after.inherited = LockWaitScope.current === scope
                        let start = Self.uptime()
                        do { try world.fs.withExclusiveLock {} } catch is AppGroupLockBusy { after.busy = true } catch {}
                        after.waited = Self.uptime() - start
                    }
                }
                finished.resume()
            }.start()
        }
        await late.task?.value
        #expect(during.inherited && after.inherited, "a filha não herdou o escopo: o teste não exercita o item 3")
        #expect(during.busy && during.waited < 1.0, "a filha durante o run esperou \(during.waited) s")
        #expect(after.busy && after.waited < 1.0, "a filha depois do run esperou \(after.waited) s")
        #expect(probe.events.isEmpty)
    }

    @Test("TASK-116 T1.16 — orçamento 0: o ocupado em ~150 ms, nenhum evento e nenhuma chamada ao mayProceed (o comportamento de hoje)")
    func zeroBudgetIsToday() throws {
        let world = World()
        let probe = Probe()
        let holder = Holder(world)
        defer { holder.finish() }
        let start = Self.uptime()
        #expect(throws: AppGroupLockBusy(contended: true)) { try probe.scope(budget: 0).run { try world.fs.withExclusiveLock {} } }
        #expect(Self.uptime() - start < 1.0)
        #expect(probe.events.isEmpty && probe.checks == 0)
    }

    @Test("TASK-116 T1.17 — o mesmo escopo em dois run, em threads cruas diferentes: o 2.º vê o orçamento menos o que o 1.º esperou (o gasto soma entre os run; o que o shareKey usa nas duas metades, spec §12.4 (v))")
    func spentCarriesAcrossRuns() throws {
        final class Seen: @unchecked Sendable { var ran = false; var remaining: TimeInterval? }
        let world = World()
        let probe = Probe()
        let budget: TimeInterval = 2.0
        let scope = probe.scope(budget: budget)
        let seen = Seen()
        let holder = Holder(world)
        probe.onBegan = { holder.release(after: 0.4) }
        Self.onRawThread { scope.run { try? world.fs.withExclusiveLock { seen.ran = true } } }
        holder.finish()
        Self.onRawThread { scope.run { seen.remaining = scope.remaining() } }
        #expect(seen.ran, "a 1.ª metade não rodou depois da espera")
        #expect(probe.events == ["began", "ended(true)"])
        let rest = try #require(seen.remaining, "o 2.º run não viu o escopo na thread dele")
        #expect(rest > 0 && rest < budget - 0.3, "o 2.º run viu \(rest) s de \(budget) s: o gasto do 1.º não somou")
    }
}
