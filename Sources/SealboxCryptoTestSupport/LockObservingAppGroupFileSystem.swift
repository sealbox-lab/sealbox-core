@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// Sistema de arquivos do App Group que registra, a cada gravação, se o lock do de dentro estava na mão (§20.3): a régua de que
/// toda leitura-alteração-gravação roda sob o lock. `onRead` deixa o teste agir no meio de uma alteração (outra operação).
/// Os registros ficam sob um lock: a fila do backup automático grava daqui ao mesmo tempo que a thread do teste (auditoria de 26/09).
@_spi(TestSupport) public final class LockObservingAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    public let inner: InMemoryAppGroupFileSystem
    private let lock = NSLock()
    private var recordedWrites: [(name: String, locked: Bool)] = []
    private var recordedDeletes: [(name: String, locked: Bool)] = []
    private var readHook: ((String) -> Void)?
    private var sharedLog: SharedWriteLog?
    private var failingNext: Set<String> = []

    public var writes: [(name: String, locked: Bool)] { lock.withLock { recordedWrites } }
    public var deletes: [(name: String, locked: Bool)] { lock.withLock { recordedDeletes } }
    public var onRead: ((String) -> Void)? {
        get { lock.withLock { readHook } }
        set { lock.withLock { readHook = newValue } }
    }
    /// Opcional: as gravações e as leituras entram também numa sequência compartilhada com outro armazenamento (§20.13b).
    public var log: SharedWriteLog? {
        get { lock.withLock { sharedLog } }
        set { lock.withLock { sharedLog = newValue } }
    }

    public init(inner: InMemoryAppGroupFileSystem = InMemoryAppGroupFileSystem()) { self.inner = inner }

    /// A próxima gravação do arquivo lança, uma vez só — o disco que falha no meio de uma seção crítica, sem derrubar as seguintes.
    public func failNextWrite(to filename: String) { lock.withLock { _ = failingNext.insert(filename) } }

    /// O gancho roda DEPOIS da leitura: quem leu tem o conteúdo de agora, e outra operação age antes de ele gravar.
    public func read(_ filename: String) -> Data? {
        let data = inner.read(filename)
        log?.append("file.read", filename, locked: inner.isLocked)
        onRead?(filename)
        return data
    }

    public func write(_ data: Data, to filename: String) throws {
        if lock.withLock({ failingNext.remove(filename) != nil }) { throw CocoaError(.fileWriteUnknown) }
        let locked = inner.isHeldByCurrentThread
        lock.withLock { recordedWrites.append((filename, locked)) }
        log?.append("file", filename, locked: locked)
        try inner.write(data, to: filename)
    }

    public func delete(_ filename: String) throws {
        let locked = inner.isHeldByCurrentThread
        lock.withLock { recordedDeletes.append((filename, locked)) }
        try inner.delete(filename)
    }

    public func rootFilenames() throws -> [String] { try inner.rootFilenames() }

    /// Entra em `deletes` como o `delete`: a régua de que o triturador apaga sob o lock quando dá (§20.6, §21.1).
    public func deleteReporting(_ filename: String) throws {
        let locked = inner.isHeldByCurrentThread
        lock.withLock { recordedDeletes.append((filename, locked)) }
        try inner.deleteReporting(filename)
    }

    /// TASK-146 (emenda E-A): enquanto armado, todo pedido do lock lança este erro CRU, sem rodar o corpo (o `LAError(.biometryLockout)` que a purga antes de
    /// decifrar repassa como veio); `nil`, o padrão: o lock de dentro. `lockRefusals` conta os pedidos recusados.
    public var failLockWith: (any Error)? {
        get { lock.withLock { lockFailure } }
        set { lock.withLock { lockFailure = newValue } }
    }
    public var lockRefusals: Int { lock.withLock { refusedLocks } }
    private var lockFailure: (any Error)?
    private var refusedLocks = 0

    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        if let failure = lock.withLock({ () -> (any Error)? in if let f = lockFailure { refusedLocks += 1; return f }; return nil }) { throw failure }
        return try inner.withExclusiveLock(body)
    }
}
