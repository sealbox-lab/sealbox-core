import Foundation

/// O lock do App Group (§19.11, §20.1): abre o arquivo-sentinela (`open`) e pede `flock(LOCK_EX | LOCK_NB)`, três tentativas. Exclui
/// outra instância sobre o mesmo `session.lock` (o `PanicShredder.standalone`) e, pelo decorador, outra thread. O corpo roda com o lock;
/// lock indisponível ⇒ `AppGroupLockBusy`, e o corpo não roda. O `AppGroupFileSystem` o refina; o `KeychainEnclaveKeyStore` e o `BackupService` recebem só esta capacidade.
@_spi(TestSupport) public protocol AppGroupLock {
    func withExclusiveLock<T>(_ body: () throws -> T) throws -> T
}

/// O lock do App Group reentrante dentro do processo (§20.2). O de dentro é o primitivo (o `flock` cru do `RealAppGroupFileSystem`,
/// que recusa o aninhamento); este decorador deixa a mesma thread reentrar e faz a outra thread do processo esperar até
/// `waitLimit` (ou, numa ação pedida pela pessoa, até o orçamento do `LockWaitScope`, TASK-116), recebendo `AppGroupLockBusy` como se o lock estivesse ocupado por outra instância. O lock de dentro só é pedido na profundidade 0. Uma
/// instância por processo: a fábrica embrulha o sistema de arquivos uma vez e a passa a todos os que precisam do lock.
@_spi(SealboxInternal) public final class ReentrantLockingFileSystem: AppGroupFileSystem {
    /// O prazo de espera pela outra thread do processo: 150 ms, mais que os 100 ms do `flock` (três tentativas, duas pausas de 50 ms, §19.11).
    static let waitLimit: TimeInterval = 0.15

    private let inner: any AppGroupFileSystem
    private let threadLock = NSRecursiveLock()
    /// Quantas seções críticas aninhadas a thread dona abriu; só muda com o `threadLock` na mão.
    private var depth = 0

    @_spi(SealboxInternal) public init(inner: any AppGroupFileSystem) { self.inner = inner }

    @_spi(SealboxInternal) public func read(_ filename: String) -> Data? { inner.read(filename) }

    /// O prefixo atravessa o decorador sem virar leitura do arquivo inteiro (o padrão do protocolo leria tudo pelo `read`).
    @_spi(SealboxInternal) public func readPrefix(_ filename: String, count: Int) -> Data? { inner.readPrefix(filename, count: count) }

    /// A leitura tipada atravessa o decorador com o tipo da falha (o padrão do protocolo a fundiria em «ausente» pelo `read`).
    @_spi(SealboxInternal) public func readTyped(_ filename: String) -> StoredRead { inner.readTyped(filename) }

    @_spi(SealboxInternal) public func write(_ data: Data, to filename: String) throws { try inner.write(data, to: filename) }

    @_spi(SealboxInternal) public func delete(_ filename: String) throws { try inner.delete(filename) }

    @_spi(SealboxInternal) public func rootFilenames() throws -> [String] { try inner.rootFilenames() }

    @_spi(SealboxInternal) public func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }

    @_spi(SealboxInternal) public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        if !threadLock.lock(before: Date(timeIntervalSinceNow: Self.waitLimit)) { try waitServingPersonAction() }   // outra thread segura: concorrência de verdade
        defer { threadLock.unlock() }
        if depth > 0 { return try nested(body) }
        // a profundidade só sobe com o lock de dentro já adquirido: a falha de aquisição não a deixa presa
        return try inner.withExclusiveLock { try nested(body) }
    }

    /// §36 — a thread atual está dentro de uma seção crítica? O `try()` só adquire se ninguém segura ou se a dona é esta thread (o
    /// lock é recursivo); outra thread segurando responde falso sem esperar — e esta, então, não está numa seção. É o que o gancho
    /// do cache-miss da SUK consulta para recusar a busca com o lock na mão (a Face ID nunca dentro, §20.6).
    @_spi(SealboxInternal) public var isHeldByCurrentThread: Bool {
        guard threadLock.try() else { return false }
        defer { threadLock.unlock() }
        return depth > 0
    }

    /// TASK-116 (spec §3.1): a 1.ª espera falhou. Só a ação pedida pela pessoa espera mais — guarda (a): com escopo, na thread do `run` que o abriu
    /// (o `run` não abre escopo na main), com orçamento restante e a sessão aberta —, até o que resta do orçamento da ação; o tempo esperando soma nele (E1). Guarda (b):
    /// obtido o lock, a condição é reconferida antes do `flock` e do corpo; falsa, o lock volta e nada roda. Volta com o lock de thread na mão, ou lança
    /// o mesmo ocupado de hoje. Só a aquisição se repete: o corpo nunca.
    private func waitServingPersonAction() throws {
        guard let scope = LockWaitScope.current, let rest = scope.remaining(), rest > 0, scope.mayProceed() else {
            throw AppGroupLockBusy(contended: true)
        }
        scope.onWait(.began)
        let start = ProcessInfo.processInfo.systemUptime
        let acquired = threadLock.lock(before: Date(timeIntervalSinceNow: rest))
        scope.add(waited: ProcessInfo.processInfo.systemUptime - start)
        guard acquired else {
            scope.onWait(.ended(sessionOpen: scope.mayProceed()))
            throw AppGroupLockBusy(contended: true)
        }
        guard scope.mayProceed() else {
            threadLock.unlock()
            scope.onWait(.ended(sessionOpen: false))
            throw AppGroupLockBusy(contended: true)
        }
        scope.onWait(.ended(sessionOpen: true))
    }

    private func nested<T>(_ body: () throws -> T) throws -> T {
        depth += 1
        defer { depth -= 1 }
        return try body()
    }
}
