import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §20.3 — `AppGroupStore.updateBlob`: o único caminho de ler → alterar → gravar um blob cifrado. A chave de metadados é aquecida
/// fora do lock (a Face ID nunca acontece com o lock na mão); a leitura, a alteração e a gravação rodam dentro dele.
@Suite("AppGroupStore.updateBlob — ler, alterar e gravar sob o lock do App Group (§20.3)")
struct AppGroupStoreUpdateBlobTests {
    /// A chave de metadados que registra se cada pedido aconteceu com o lock na mão (o primeiro pedido é o que pede a Face ID).
    final class ObservingKey: SessionKeyProviding {
        let real = SessionKeyProvider(itemStore: InMemoryKeychainItemStore())
        let fs: InMemoryAppGroupFileSystem
        var requestsLocked: [Bool] = []
        init(fs: InMemoryAppGroupFileSystem) { self.fs = fs }
        func metadataKey() throws -> SymmetricKey { requestsLocked.append(fs.isLocked); return try real.metadataKey() }
        func lock() { real.lock() }
        func dataKey(id: Data) throws -> SymmetricKey? { try real.dataKey(id: id) }
        func mintDataKey() throws -> (id: Data, key: SymmetricKey) { try real.mintDataKey() }
        func retireDataKey(id: Data) throws { try real.retireDataKey(id: id) }
    }

    private func append(_ byte: UInt8) -> (Data?) throws -> Data { { ($0 ?? Data()) + Data([byte]) } }

    @Test("a chave é pedida primeiro fora do lock; a gravação acontece com o lock na mão")
    func keyOutsideWriteInside() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = LockObservingAppGroupFileSystem(inner: inner)
        let key = ObservingKey(fs: inner)
        let store = AppGroupStore(fileSystem: fs, sessionKey: key)
        try store.updateBlob(named: "grafo", append(7))
        #expect(key.requestsLocked.first == false)
        #expect(fs.writes.map(\.name) == ["blob.grafo"] && fs.writes.allSatisfy(\.locked))
        #expect(try store.readBlob(named: "grafo") == Data([7]))
    }

    @Test("a alteração recebe o conteúdo decifrado de agora (nil se ausente) e o novo sai cifrado")
    func transformSeesCurrent() throws {
        let inner = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: inner, sessionKey: SessionKeyProvider(itemStore: InMemoryKeychainItemStore()))
        var seen: [Data?] = []
        try store.updateBlob(named: "grafo") { seen.append($0); return Data("um".utf8) }
        try store.updateBlob(named: "grafo") { seen.append($0); return ($0 ?? Data()) + Data(" dois".utf8) }
        #expect(seen == [nil, Data("um".utf8)])
        #expect(try store.readBlob(named: "grafo") == Data("um dois".utf8))
        #expect(inner.files["blob.grafo"]?.range(of: Data("um dois".utf8)) == nil)
    }

    @Test("a alteração que devolve nil não grava nada")
    func nilWritesNothing() throws {
        let inner = InMemoryAppGroupFileSystem()
        let fs = LockObservingAppGroupFileSystem(inner: inner)
        let store = AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: InMemoryKeychainItemStore()))
        try store.updateBlob(named: "grafo") { _ in Data([1]) }
        let before = inner.files["blob.grafo"]
        var seen: Data??
        try store.updateBlob(named: "grafo") { seen = $0; return nil }
        #expect(seen == .some(Data([1])))
        #expect(fs.writes.count == 1 && inner.files["blob.grafo"] == before)
    }

    @Test("lock ocupado: AppGroupLockBusy, a alteração não roda e nada é gravado")
    func busyWritesNothing() throws {
        let inner = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: inner, sessionKey: SessionKeyProvider(itemStore: InMemoryKeychainItemStore()))
        inner.holdsLockExternally = true
        var ran = false
        #expect(throws: AppGroupLockBusy.self) { try store.updateBlob(named: "grafo") { _ in ran = true; return Data([1]) } }
        #expect(!ran && inner.files["blob.grafo"] == nil)
    }

    @Test("dois processos: o que tenta alterar no meio da alteração do outro recebe ocupado e, repetindo, nenhuma alteração se perde")
    func noLostUpdateAcrossProcesses() throws {
        let shared = InMemoryAppGroupFileSystem()
        let key = SessionKeyProvider(itemStore: InMemoryKeychainItemStore())
        let observed = LockObservingAppGroupFileSystem(inner: shared)
        let app = AppGroupStore(fileSystem: ReentrantLockingFileSystem(inner: observed), sessionKey: key)
        let ext = AppGroupStore(fileSystem: ReentrantLockingFileSystem(inner: shared), sessionKey: key)
        try app.updateBlob(named: "grafo", append(0))

        var extOutcome: Result<Void, Error>?
        observed.onRead = { name in
            guard name == "blob.grafo", extOutcome == nil else { return }
            extOutcome = Result { try ext.updateBlob(named: "grafo", self.append(2)) }
        }
        try app.updateBlob(named: "grafo", append(1))
        observed.onRead = nil

        #expect(throws: AppGroupLockBusy.self) { try extOutcome?.get() }
        try ext.updateBlob(named: "grafo", append(2))
        #expect(try app.readBlob(named: "grafo") == Data([0, 1, 2]))
    }

    /// §22.14.1 (T5, o controle) — só o `rotation.state` regrava por cima do blob que não abre (o `mutateState` passa `true`); os outros
    /// escritores (o grafo, o cofre) não passam o parâmetro e seguem lançando, sem gravar.
    @Test("§22.14.1 (T5, o controle) — o blob que não abre: sem o parâmetro, corruptedBlob e nada gravado; com overwritingUnreadable: true, a alteração o vê ausente e grava por cima")
    func unreadableBlobThrowsUnlessOverwriting() throws {
        let inner = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: inner, sessionKey: SessionKeyProvider(itemStore: InMemoryKeychainItemStore()))
        try store.updateBlob(named: "grafo") { _ in Data([1]) }
        let garbage = Data(repeating: 0xA5, count: 96)
        try inner.write(garbage, to: "blob.grafo")

        var ran = false
        #expect(throws: AppGroupStore.Failure.corruptedBlob) { try store.updateBlob(named: "grafo") { _ in ran = true; return Data([2]) } }
        #expect(!ran && inner.files["blob.grafo"] == garbage, "o escritor sem o parâmetro gravou por cima do blob que não abre")

        var seen: Data??
        try store.updateBlob(named: "grafo", overwritingUnreadable: true) { seen = $0; return Data([3]) }
        #expect(seen == .some(nil), "com o parâmetro, a alteração devia ver o blob ilegível como ausente")
        #expect(try store.readBlob(named: "grafo") == Data([3]))
    }
}
