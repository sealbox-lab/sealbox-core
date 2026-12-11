@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// TASK-67 (§9, o Mundo S) — o 2.º domínio de lock sobre o MESMO armazenamento: lê, escreve, apaga e lista no de dentro, e o `withExclusiveLock` é o
/// dele, sem pedir o lock do de dentro (o G do mundo segue sendo o do de dentro). É o D da produção (o `Real` com o sentinela `drafts.lock` sobre os mesmos
/// arquivos) no modelo: o mundo o embrulha numa 2.ª `ReentrantLockingFileSystem`. `busy` liga o ocupado: o `withExclusiveLock` lança `AppGroupLockBusy`,
/// como o `flock` de outro processo (R31).
@_spi(TestSupport) public final class SeparateLockAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    private let inner: any AppGroupFileSystem
    private let stateLock = NSLock()
    private var held = 0
    private var occupied = false

    public init(inner: any AppGroupFileSystem) { self.inner = inner }

    /// O ocupado ligável: enquanto verdadeiro, toda aquisição lança `AppGroupLockBusy(contended: true)`.
    public var busy: Bool {
        get { stateLock.withLock { occupied } }
        set { stateLock.withLock { occupied = newValue } }
    }

    /// A seção deste domínio está aberta (o `isHeld…` próprio; o reentrante de fora pede este lock só na profundidade 0).
    public var isHeld: Bool { stateLock.withLock { held > 0 } }

    public func read(_ filename: String) -> Data? { inner.read(filename) }
    public func readPrefix(_ filename: String, count: Int) -> Data? { inner.readPrefix(filename, count: count) }
    public func write(_ data: Data, to filename: String) throws { try inner.write(data, to: filename) }
    public func delete(_ filename: String) throws { try inner.delete(filename) }
    public func rootFilenames() throws -> [String] { try inner.rootFilenames() }
    public func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }

    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        try stateLock.withLock {
            if occupied { throw AppGroupLockBusy(contended: true) }
            held += 1
        }
        defer { stateLock.withLock { held -= 1 } }
        return try body()
    }
}
