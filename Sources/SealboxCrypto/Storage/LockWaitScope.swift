import Foundation

/// O que o decorador conta a quem abriu o escopo (TASK-116, spec §3.1): a espera a mais começou; acabou, com a sessão aberta ou não. Não carrega dado.
public enum LockWaitEvent: Sendable {
    case began
    case ended(sessionOpen: Bool)
}

/// O escopo de uma ação pedida pela pessoa (TASK-116, spec §3.1): dentro dele, a aquisição que perde os 150 ms de hoje
/// (`ReentrantLockingFileSystem.waitLimit`) espera mais, até o orçamento da AÇÃO, que soma só o tempo esperando (E1). Quem o abre é a
/// fachada (`Sealbox.servingPersonAction`, e o `shareKey`, uma vez por metade) e a sonda do G-obter; o valor viaja como contexto da tarefa (`@TaskLocal`) e só vale na thread do
/// `run` que o abriu, enquanto ele está aberto: a `Task {}` criada no corpo herda o valor e espera como hoje (item 3).
/// `@unchecked Sendable`: o `@TaskLocal` pede valor `Sendable`, e `spent` e `owner` mudam só sob `state`; o resto é `let`.
@_spi(SealboxInternal) public final class LockWaitScope: @unchecked Sendable {
    /// A espera a mais da ação inteira, somada em todas as aquisições; 0 = a de hoje (sem tentativa a mais, sem evento).
    let budget: TimeInterval
    /// A sessão segue aberta e o pânico não começou: consultado só depois de a 1.ª espera falhar, e de novo depois da espera.
    let mayProceed: @Sendable () -> Bool
    /// Não bloqueia nem salta para a main: o `.ended(sessionOpen: true)` roda com o lock de thread na mão.
    let onWait: @Sendable (LockWaitEvent) -> Void
    private let state = NSLock()
    private var spent: TimeInterval = 0
    private var owner: Thread?

    @TaskLocal static var current: LockWaitScope?

    @_spi(SealboxInternal) public init(budget: TimeInterval, mayProceed: @escaping @Sendable () -> Bool,
                                       onWait: @escaping @Sendable (LockWaitEvent) -> Void) {
        self.budget = budget
        self.mayProceed = mayProceed
        self.onWait = onWait
    }

    /// Na main só roda o corpo (a main nunca espera além de hoje); fora dela, o corpo roda com o escopo no contexto e preso a esta thread.
    @_spi(SealboxInternal) public func run<T>(_ body: () throws -> T) rethrows -> T {
        if Thread.isMainThread { return try body() }
        let previous = state.withLock { () -> Thread? in
            let previous = owner
            owner = Thread.current
            return previous
        }
        defer { state.withLock { owner = previous } }
        return try Self.$current.withValue(self) { try body() }
    }

    /// O que resta esperar AQUI: nil fora da thread do `run` aberto; senão o orçamento menos o já esperado (nunca negativo: com orçamento 0, é 0, e a
    /// guarda (a) do decorador recusa sem evento nem `mayProceed`).
    func remaining() -> TimeInterval? {
        state.withLock {
            guard let owner, owner === Thread.current else { return nil }
            return max(0, budget - spent)
        }
    }

    /// Soma o que a última espera durou (E1: só o tempo esperando conta).
    func add(waited: TimeInterval) {
        state.withLock { spent += max(0, waited) }
    }
}
