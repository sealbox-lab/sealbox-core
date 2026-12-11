import Foundation
import Security

/// Decorador de `AppGroupFileSystem` que submete `write` e `delete` comuns à porta de escrita do grafo
/// (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §B.2–§B.4, §C.6–§C.7, Decisões 07 e 15, TASK-35).
///
/// - Fica **por dentro** do `ReentrantLockingFileSystem` (ordem G/D → porta, §11.3).
/// - `write`: exceção por nome para `exemptNames` (as 4 marcas do automático — nunca `keep`, que inclui `wipe.pending`);
///   os demais rodam `creating` com `undoOnThrow: true`, desfazendo no adaptador cru e tratando ausência
///   (`ShredderFileErrors.isMissing`) como desfeito (Decisão 02(b)).
/// - `delete`: mesma exceção por nome para `exemptNames`; os demais rodam `deleting` (§B.4).
/// - `deleteReporting`: repassado direto ao adaptador cru, sem passar pela porta (§B.4).
/// - Todas as leituras (`read`, `readPrefix`, `readTyped`, `rootFilenames`) e `withExclusiveLock` são repassadas por nome (§C.7).
@_spi(SealboxInternal) public struct FencedAppGroupFileSystem: AppGroupFileSystem {
    private let inner: any AppGroupFileSystem
    private let fence: WriteFence
    private let exemptNames: Set<String>

    @_spi(SealboxInternal) public init(inner: any AppGroupFileSystem, fence: WriteFence, exemptNames: Set<String>) {
        self.inner = inner
        self.fence = fence
        self.exemptNames = exemptNames
    }

    @_spi(SealboxInternal) public func read(_ filename: String) -> Data? {
        inner.read(filename)
    }

    @_spi(SealboxInternal) public func readPrefix(_ filename: String, count: Int) -> Data? {
        inner.readPrefix(filename, count: count)
    }

    @_spi(SealboxInternal) public func readTyped(_ filename: String) -> StoredRead {
        inner.readTyped(filename)
    }

    @_spi(SealboxInternal) public func write(_ data: Data, to filename: String) throws {
        if exemptNames.contains(filename) {
            try inner.write(data, to: filename)
            return
        }
        let outcome = try fence.creating(
            stamp: OperationStamp.current,
            undoOnThrow: true,
            body: { try inner.write(data, to: filename) },
            undo: {
                do {
                    try inner.delete(filename)
                    return true
                } catch {
                    return ShredderFileErrors.isMissing(error)
                }
            }
        )
        if case .refused = outcome {
            throw SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)
        }
    }

    @_spi(SealboxInternal) public func delete(_ filename: String) throws {
        if exemptNames.contains(filename) {
            try inner.delete(filename)
            return
        }
        let outcome = try fence.deleting(stamp: OperationStamp.current) {
            try inner.delete(filename)
        }
        if case .refused = outcome {
            throw SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)
        }
    }

    @_spi(SealboxInternal) public func rootFilenames() throws -> [String] {
        try inner.rootFilenames()
    }

    @_spi(SealboxInternal) public func deleteReporting(_ filename: String) throws {
        try inner.deleteReporting(filename)
    }

    @_spi(SealboxInternal) public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        try inner.withExclusiveLock(body)
    }
}
