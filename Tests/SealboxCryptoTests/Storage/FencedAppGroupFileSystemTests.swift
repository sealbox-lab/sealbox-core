import Foundation
import Security
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-35 (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §H.2 — T5, T6 e T16 arquivo):
/// prova `FencedAppGroupFileSystem` em `write`, `delete`, exceção por nome das 4 marcas (nunca `wipe.pending`),
/// `deleteReporting` fora da porta, repasse de `readPrefix`/`readTyped` e `undo` falho vs ausente.
@Suite("TASK-35 — FencedAppGroupFileSystem (T5, T6, T16)")
struct FencedAppGroupFileSystemTests {
    private enum TestIOError: Error { case diskFull }

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: T
        init(_ value: T) { _value = value }
        var value: T {
            get { lock.withLock { _value } }
            set { lock.withLock { _value = newValue } }
        }
    }

    private final class HookedFileSystem: AppGroupFileSystem, @unchecked Sendable {
        let inner = InMemoryAppGroupFileSystem()
        private let lock = NSLock()
        var onWriteAfter: ((String) -> Void)?
        var deleteErrorFor: ((String) -> Error?)?
        var readPrefixCalled = 0
        var readTypedReturn: StoredRead?

        func read(_ filename: String) -> Data? { inner.read(filename) }

        func readPrefix(_ filename: String, count: Int) -> Data? {
            lock.withLock { readPrefixCalled += 1 }
            return inner.readPrefix(filename, count: count)
        }

        func readTyped(_ filename: String) -> StoredRead {
            if let override = lock.withLock({ readTypedReturn }) { return override }
            return inner.readTyped(filename)
        }

        func write(_ data: Data, to filename: String) throws {
            try inner.write(data, to: filename)
            let hook = lock.withLock { onWriteAfter }
            hook?(filename)
        }

        func delete(_ filename: String) throws {
            if let err = lock.withLock({ deleteErrorFor })?(filename) { throw err }
            try inner.delete(filename)
        }

        func rootFilenames() throws -> [String] { try inner.rootFilenames() }

        func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }

        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
    }

    @Test("T5/T6: write parado no meio é desfeito na porta; vida nova grava e não se perde")
    func writeInFlightUndoesAndNewLifePersists() throws {
        let raw = HookedFileSystem()
        let fence = WriteFence(drainLimit: 0.02)
        let fs = FencedAppGroupFileSystem(inner: raw, fence: fence, exemptNames: ["config.autobackup.state"])

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let done = DispatchSemaphore(value: 0)

        raw.onWriteAfter = { name in
            guard name == "blob.contacts" else { return }
            entered.signal()
            _ = release.wait(timeout: .now() + .seconds(5))
        }

        let caught = Box<Error?>(nil)
        Thread {
            OperationStamp.isolated(fresh: true) {
                do { try fs.write(Data("velho".utf8), to: "blob.contacts") } catch { caught.value = error }
            }
            done.signal()
        }.start()

        try #require(entered.wait(timeout: .now() + .seconds(5)) == .success)
        fence.close()
        fence.drain()
        fence.finishDestroying()
        fence.reopen()

        OperationStamp.isolated(fresh: true) {
            #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) {
                try fs.write(Data("novo".utf8), to: "blob.contacts")
            }
        }

        raw.onWriteAfter = nil
        release.signal()
        try #require(done.wait(timeout: .now() + .seconds(5)) == .success)

        #expect(caught.value as? SessionUnlock.Failure == .keychainFailed(errSecInteractionNotAllowed))
        #expect(raw.inner.read("blob.contacts") == nil, "undo devia ter apagado o arquivo velho")

        try OperationStamp.isolated(fresh: true) {
            try fs.write(Data("novo".utf8), to: "blob.contacts")
        }
        #expect(raw.inner.read("blob.contacts") == Data("novo".utf8))
    }

    @Test("T6/T13 (iv): exceção por nome vale em write e delete só para as marcas; wipe.pending NÃO é isento; deleteReporting fica fora da porta")
    func exemptNamesAndDeleteReporting() throws {
        let raw = HookedFileSystem()
        let fence = WriteFence()
        let exempt: Set<String> = ["config.autobackup.state", "config.autobackup.sent"]
        let fs = FencedAppGroupFileSystem(inner: raw, fence: fence, exemptNames: exempt)

        let oldStamp = OperationStamp.captured()
        fence.close()

        // Com porta fechada: marca isenta grava e apaga; wipe.pending recusa no write
        OperationStamp.resuming(oldStamp) {
            #expect(throws: Never.self) { try fs.write(Data([1]), to: "config.autobackup.state") }
            #expect(throws: Never.self) { try fs.delete("config.autobackup.state") }
            #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) {
                try fs.write(Data([1]), to: "config.wipe.pending")
            }
        }

        // deleteReporting passa direto mesmo com porta aberta e carimbo velho
        try raw.inner.write(Data([9]), to: "blob.draft.1")
        fence.finishDestroying()
        fence.reopen()
        OperationStamp.resuming(oldStamp) {
            // delete comum com carimbo velho e porta aberta recusa
            #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) {
                try fs.delete("blob.draft.1")
            }
            #expect(raw.inner.read("blob.draft.1") != nil)
            // deleteReporting passa fora da porta
            #expect(throws: Never.self) { try fs.deleteReporting("blob.draft.1") }
            #expect(raw.inner.read("blob.draft.1") == nil)
        }
    }

    @Test("T6: readPrefix e readTyped atravessam o decorador por nome")
    func readPrefixAndReadTypedForward() throws {
        let raw = HookedFileSystem()
        let fs = FencedAppGroupFileSystem(inner: raw, fence: WriteFence(), exemptNames: [])
        try raw.inner.write(Data([1, 2, 3, 4]), to: "a")
        #expect(fs.readPrefix("a", count: 2) == Data([1, 2]))
        #expect(raw.readPrefixCalled == 1, "readPrefix devia ter sido repassado ao inner por nome")
        let transient = StoredRead.failed(StoredReadFailure(kind: .transient, domain: NSCocoaErrorDomain, code: 1))
        raw.readTypedReturn = transient
        #expect(fs.readTyped("a") == transient, "readTyped devia preservar o erro tipado do inner")
    }

    @Test("T16 (arquivo): erro não-ausência no undo prende seção; CocoaError.fileNoSuchFile libera seção")
    func t16FileUndoFailureVsMissing() throws {
        // Caso 1: erro não-ausência prende seção
        do {
            let raw = HookedFileSystem()
            let fence = WriteFence(drainLimit: 0.02)
            let fs = FencedAppGroupFileSystem(inner: raw, fence: fence, exemptNames: [])
            let entered = DispatchSemaphore(value: 0)
            let release = DispatchSemaphore(value: 0)
            let done = DispatchSemaphore(value: 0)
            raw.onWriteAfter = { _ in entered.signal(); _ = release.wait(timeout: .now() + .seconds(5)) }
            raw.deleteErrorFor = { _ in TestIOError.diskFull }
            Thread {
                OperationStamp.isolated(fresh: true) { _ = try? fs.write(Data([1]), to: "x") }
                done.signal()
            }.start()
            try #require(entered.wait(timeout: .now() + .seconds(5)) == .success)
            fence.close(); fence.drain(); fence.finishDestroying(); fence.reopen()
            raw.onWriteAfter = nil; release.signal()
            try #require(done.wait(timeout: .now() + .seconds(5)) == .success)
            OperationStamp.isolated(fresh: true) {
                #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) {
                    try fs.write(Data([2]), to: "y")
                }
            }
        }

        // Caso 2 (contraprova): fileNoSuchFile conta como desfeito e vida nova grava
        do {
            let raw = HookedFileSystem()
            let fence = WriteFence(drainLimit: 0.02)
            let fs = FencedAppGroupFileSystem(inner: raw, fence: fence, exemptNames: [])
            let entered = DispatchSemaphore(value: 0)
            let release = DispatchSemaphore(value: 0)
            let done = DispatchSemaphore(value: 0)
            raw.onWriteAfter = { _ in entered.signal(); _ = release.wait(timeout: .now() + .seconds(5)) }
            raw.deleteErrorFor = { _ in CocoaError(.fileNoSuchFile) }
            Thread {
                OperationStamp.isolated(fresh: true) { _ = try? fs.write(Data([1]), to: "x") }
                done.signal()
            }.start()
            try #require(entered.wait(timeout: .now() + .seconds(5)) == .success)
            fence.close(); fence.drain(); fence.finishDestroying(); fence.reopen()
            raw.onWriteAfter = nil; release.signal()
            try #require(done.wait(timeout: .now() + .seconds(5)) == .success)
            OperationStamp.isolated(fresh: true) {
                #expect(throws: Never.self) { try fs.write(Data([2]), to: "y") }
            }
        }
    }
}
