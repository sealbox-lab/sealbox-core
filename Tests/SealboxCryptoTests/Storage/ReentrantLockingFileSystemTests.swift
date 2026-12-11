import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §20.2 — o decorador reentrante do lock do App Group. O de dentro é o primitivo (o `flock` cru, aqui o dublê em memória, que
/// recusa o aninhamento); o decorador deixa a mesma thread reentrar, faz a outra thread do processo esperar até o prazo, e só
/// pega o lock de dentro na profundidade 0.
@Suite("ReentrantLockingFileSystem — o lock do App Group reentrante no processo (§20.2)")
struct ReentrantLockingFileSystemTests {
    struct BodyFailure: Error {}

    @Test("repassa leitura, gravação e remoção ao de dentro")
    func forwardsFileOperations() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        try fs.write(Data([1, 2, 3]), to: "blob.x")
        #expect(inner.files["blob.x"] == Data([1, 2, 3]))
        #expect(fs.read("blob.x") == Data([1, 2, 3]))
        try fs.delete("blob.x")
        #expect(inner.files["blob.x"] == nil && fs.read("blob.x") == nil)
    }

    @Test("aninhado na mesma thread roda, e o de dentro é adquirido uma vez só")
    func nestedOnSameThreadRuns() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        var trail: [String] = []
        try fs.withExclusiveLock {
            trail.append("fora")
            try fs.withExclusiveLock {
                trail.append("dentro")
                try fs.withExclusiveLock { trail.append("mais dentro") }
            }
        }
        #expect(trail == ["fora", "dentro", "mais dentro"])
        #expect(inner.lockAcquisitions == 1 && !inner.isLocked)
    }

    @Test("o valor do corpo volta pelo decorador, também aninhado")
    func returnsBodyValue() throws {
        let fs = ReentrantLockingFileSystem(inner: InMemoryAppGroupFileSystem())
        let value = try fs.withExclusiveLock { try fs.withExclusiveLock { 42 } }
        #expect(value == 42)
    }

    @Test("de dentro ocupado na profundidade 0: AppGroupLockBusy sem rodar o corpo, e a chamada seguinte adquire de novo")
    func innerBusyAtDepthZeroResetsDepth() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        inner.holdsLockExternally = true
        var ran = false
        #expect(throws: AppGroupLockBusy.self) { try fs.withExclusiveLock { ran = true } }
        #expect(!ran && inner.lockAcquisitions == 0)
        inner.holdsLockExternally = false
        try fs.withExclusiveLock { ran = true }
        #expect(ran && inner.lockAcquisitions == 1 && !inner.isLocked)
    }

    @Test("erro no corpo: o erro sai, o de dentro é liberado, e a chamada seguinte adquire de novo")
    func bodyErrorReleases() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        #expect(throws: BodyFailure.self) {
            try fs.withExclusiveLock { try fs.withExclusiveLock { throw BodyFailure() } }
        }
        #expect(!inner.isLocked && inner.lockAcquisitions == 1)
        try fs.withExclusiveLock {}
        #expect(!inner.isLocked && inner.lockAcquisitions == 2)
    }

    @Test("outra thread do processo espera até o prazo e recebe AppGroupLockBusy, sem tocar o de dentro (T70 T19 (d): a espera vencida é conflito de verdade, contended: true)")
    func otherThreadTimesOut() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let holderDone = DispatchSemaphore(value: 0)
        Thread {
            try? fs.withExclusiveLock {
                entered.signal()
                release.waitOrRecord("a soltura da dona do lock")
            }
            holderDone.signal()
        }.start()
        try entered.waitOrFail("a dona dentro do lock")

        let start = Date()
        var ran = false
        #expect(throws: AppGroupLockBusy(contended: true)) { try fs.withExclusiveLock { ran = true } }
        let waited = Date().timeIntervalSince(start)
        #expect(!ran)
        #expect(waited >= ReentrantLockingFileSystem.waitLimit * 0.9)
        #expect(inner.lockAcquisitions == 1)

        release.signal()
        try holderDone.waitOrFail("a saída da dona do lock")
        try fs.withExclusiveLock { ran = true }
        #expect(ran && inner.lockAcquisitions == 2)
    }

    @Test("§36 — isHeldByCurrentThread: falso fora, verdadeiro dentro e aninhado, falso na thread que não segura enquanto outra segura, e o lock livre depois de cada consulta")
    func isHeldByCurrentThread() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        #expect(!fs.isHeldByCurrentThread)
        try fs.withExclusiveLock {
            #expect(fs.isHeldByCurrentThread)
            try fs.withExclusiveLock { #expect(fs.isHeldByCurrentThread) }
            #expect(fs.isHeldByCurrentThread)
        }
        #expect(!fs.isHeldByCurrentThread)
        try fs.withExclusiveLock {}   // a consulta de fora não deixou o lock preso

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let holderDone = DispatchSemaphore(value: 0)
        let heldInside = Locked(false)
        Thread {
            try? fs.withExclusiveLock {
                heldInside.value = fs.isHeldByCurrentThread
                entered.signal()
                release.waitOrRecord("a soltura da dona do lock")
            }
            holderDone.signal()
        }.start()
        try entered.waitOrFail("a dona dentro do lock")
        #expect(heldInside.value, "a thread dona não se viu dentro")
        #expect(!fs.isHeldByCurrentThread, "a thread que não segura se viu dentro")
        release.signal()
        try holderDone.waitOrFail("a saída da dona do lock")
        try fs.withExclusiveLock {}   // a consulta com outra dona não deixou o lock preso
        #expect(inner.lockAcquisitions == 4)
    }

    @Test("T25 (b) — o decorador repassa o readPrefix ao de dentro: chega UMA vez, com 34, e nenhum read chega (mutante: M-reentrant-sem-repasse)")
    func forwardsReadPrefixWithoutReadingTheWholeFile() throws {
        let inner = PrefixRecordingAppGroupFileSystem()
        let fs = ReentrantLockingFileSystem(inner: inner)
        let bytes = Data((0..<4_096).map { UInt8(truncatingIfNeeded: $0) })
        try fs.write(bytes, to: "blob.x")
        #expect(fs.readPrefix("blob.x", count: 34) == Data(bytes.prefix(34)))
        #expect(inner.prefixRequests.map(\.filename) == ["blob.x"])
        #expect(inner.prefixRequests.map(\.count) == [34])
        #expect(inner.fullReads.isEmpty, "o decorador leu o arquivo inteiro pelo read: \(inner.fullReads)")
    }

    /// Um valor trocado entre as threads do teste, sob lock.
    final class Locked<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: T
        init(_ value: T) { stored = value }
        var value: T {
            get { lock.withLock { stored } }
            set { lock.withLock { stored = newValue } }
        }
    }
}
