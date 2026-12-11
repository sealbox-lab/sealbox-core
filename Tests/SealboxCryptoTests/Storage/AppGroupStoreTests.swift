import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.2 — `AppGroupStore` (modelo-de-seguranca "Cobertura do endpoint"): DUAS superfícies
/// distintas — (a) config NÃO-sensível em CLARO (`NSFileProtectionComplete` é a camada, no FS
/// real) e (b) blobs SENSÍVEIS cifrados pela metadataKey de sessão (AES-GCM, AAD = nome do blob
/// — anti-swap, mesma família do keyId-na-AAD do §12.5). O grafo do ContactStore (F4.3) usa (b).
@Suite("AppGroupStore — config em claro + blob cifrado pela metadataKey")
struct AppGroupStoreTests {
    private func make() -> (store: AppGroupStore, fs: InMemoryAppGroupFileSystem, session: SessionKeyProvider) {
        let fs = InMemoryAppGroupFileSystem()
        let session = SessionKeyProvider(itemStore: InMemoryKeychainItemStore())
        return (AppGroupStore(fileSystem: fs, sessionKey: session), fs, session)
    }

    @Test("G4 r23 (KS1) — a SUK que não abre agora (o Face ID cancelado) na leitura de um blob sobe como a falha da sessão, nunca como blob corrompido")
    func lockedSessionIsNotCorruption() throws {
        let items = InMemoryKeychainItemStore(), fs = InMemoryAppGroupFileSystem()
        try AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: items))
            .writeBlob(named: "contacts.graph", plaintext: Data("grafo".utf8))
        let canceled = ReadHookKeychainItemStore(inner: items, account: "session.unlock")
        canceled.failWith = errSecUserCanceled
        let reader = AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: canceled))
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecUserCanceled)) { _ = try reader.readBlob(named: "contacts.graph") }
    }

    @Test("config — round-trip em CLARO (o FS guarda exatamente o que foi escrito); inexistente nil")
    func configPlain() throws {
        let (store, fs, _) = make()
        #expect(store.readConfig("activeMode") == nil)
        try store.writeConfig("activeMode", Data("quantum".utf8))
        #expect(store.readConfig("activeMode") == Data("quantum".utf8))
        #expect(fs.files["config.activeMode"] == Data("quantum".utf8))   // superfície (a): em claro, legível
    }

    @Test("blob — persiste CIFRADO (o FS nunca vê o plaintext) e o round-trip decifra; inexistente nil")
    func blobEncrypted() throws {
        let (store, fs, _) = make()
        let grafo = Data("contatos sensíveis do grafo".utf8)
        #expect(try store.readBlob(named: "grafo") == nil)
        try store.writeBlob(named: "grafo", plaintext: grafo)

        let onDisk = try #require(fs.files["blob.grafo"])
        #expect(onDisk != grafo)                                          // superfície (b): só ciphertext no disco
        #expect(onDisk.range(of: grafo) == nil)                           // nem como substring
        #expect(try store.readBlob(named: "grafo") == grafo)
    }

    @Test("blob sobrevive ao lock() da sessão — a metadataKey é estável; só o CACHE morre (§13)")
    func blobSurvivesLock() throws {
        let (store, _, session) = make()
        try store.writeBlob(named: "grafo", plaintext: Data("estado".utf8))
        session.lock()                                                    // background (§13)
        #expect(try store.readBlob(named: "grafo") == Data("estado".utf8))   // relê a chave (biometria no device) e decifra
    }

    @Test("tamper no blob → .corruptedBlob (falha fechada; AEAD pega)")
    func tamperFails() throws {
        let (store, fs, _) = make()
        try store.writeBlob(named: "grafo", plaintext: Data("estado".utf8))
        fs.files["blob.grafo"]![20] ^= 0xFF
        #expect(throws: AppGroupStore.Failure.corruptedBlob) {
            _ = try store.readBlob(named: "grafo")
        }
    }

    @Test("anti-swap — ciphertext de A servido como B falha (o nome do blob está na AAD)")
    func swapFails() throws {
        let (store, fs, _) = make()
        try store.writeBlob(named: "grafoA", plaintext: Data("conteúdo A".utf8))
        fs.files["blob.grafoB"] = fs.files["blob.grafoA"]                 // o swap no disco
        #expect(throws: AppGroupStore.Failure.corruptedBlob) {
            _ = try store.readBlob(named: "grafoB")
        }
        #expect(try store.readBlob(named: "grafoA") == Data("conteúdo A".utf8))   // o original segue ok
    }

    @Test("deleteBlob remove; config e blob são NAMESPACES distintos (não colidem)")
    func namespacesAndDelete() throws {
        let (store, _, _) = make()
        try store.writeConfig("x", Data("config".utf8))
        try store.writeBlob(named: "x", plaintext: Data("blob".utf8))
        #expect(store.readConfig("x") == Data("config".utf8))
        #expect(try store.readBlob(named: "x") == Data("blob".utf8))
        try store.deleteBlob(named: "x")
        #expect(try store.readBlob(named: "x") == nil)
        #expect(store.readConfig("x") == Data("config".utf8))             // a outra superfície intacta
    }

    /// O Keychain em memória com o apagar que falha (errSecIO) nas contas escolhidas — o `SecItemDelete` que não conclui.
    private final class FailingDeleteItemStore: KeychainItemStore {
        let inner = InMemoryKeychainItemStore()
        var failing: Set<String> = []
        func add(_ attributes: [String: Any]) -> OSStatus { inner.add(attributes) }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { inner.copyMatching(query, under: context) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(query, attributesToUpdate, under: context) }
        func delete(_ query: [String: Any]) -> OSStatus {
            if let account = query[kSecAttrAccount as String] as? String, failing.contains(account) { return errSecIO }
            return inner.delete(query)
        }
        func exists(_ id: Data) -> Bool {
            inner.copyMatching(SecretItemAttributes.query(service: SessionUnlock.service,
                                                          account: SessionKeyProvider.rotatingAccount(base: "metadata.key", id: id)), under: .absent).status
                == errSecSuccess
        }
    }

    private func headerID(_ fs: InMemoryAppGroupFileSystem) throws -> Data {
        try #require(fs.files["blob.session.state"].flatMap(AppGroupStore.rotatingHeader)).id
    }

    @Test("G4 r23 (KS2) — apagar um blob rotativo: a chave que não sai do Keychain sobe o erro ANTES de o arquivo sair (a chave morre primeiro; nunca uma viva sem cabeçalho que a cite)")
    func deleteKeepsTheFileWhenTheKeyWontDie() throws {
        let items = FailingDeleteItemStore(), fs = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: items))
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("estado".utf8))
        let id = try headerID(fs)
        items.failing = [SessionKeyProvider.rotatingAccount(base: "metadata.key", id: id)]
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try store.deleteRotatingBlob(named: "session.state") }
        #expect(fs.files["blob.session.state"] != nil && items.exists(id))
        items.failing = []
        try store.deleteRotatingBlob(named: "session.state")
        #expect(fs.files["blob.session.state"] == nil && !items.exists(id))
    }

    @Test("G4 r23 (KS2) — a chave anterior que não saiu numa gravação segue citada e sai na gravação seguinte, antes de o cabeçalho novo deixar de citá-la: nenhuma chave de gravação fica viva sem cabeçalho")
    func aFailedRetireIsCollectedByTheNextWrite() throws {
        let items = FailingDeleteItemStore(), fs = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: items))
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("1".utf8))
        let first = try headerID(fs)
        items.failing = [SessionKeyProvider.rotatingAccount(base: "metadata.key", id: first)]
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("2".utf8))   // a aposentadoria da primeira falha
        let second = try headerID(fs)
        #expect(items.exists(first), "o dublê não falhou: o teste não prova nada")
        items.failing = []
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("3".utf8))
        let third = try headerID(fs)
        #expect(!items.exists(first) && !items.exists(second) && items.exists(third))
        #expect(try store.readRotatingBlob(named: "session.state") == Data("3".utf8))
    }

    /// G4 r33 (K2-2) — a chave de sessão que delega a uma real, conta os `metadataKey()` e roda um gancho de uso único no começo do
    /// próximo `dataKey(id:)` ou `metadataKey()`: é onde outra operação passa no meio de uma leitura sem o lock.
    private final class RacingKey: SessionKeyProviding {
        let real = SessionKeyProvider(itemStore: InMemoryKeychainItemStore())
        var metadataKeyCalls = 0
        var onDataKey: (() throws -> Void)?
        var onMetadataKey: (() throws -> Void)?
        func metadataKey() throws -> SymmetricKey {
            metadataKeyCalls += 1
            if let hook = onMetadataKey { onMetadataKey = nil; try hook() }
            return try real.metadataKey()
        }
        func lock() { real.lock() }
        func dataKey(id: Data) throws -> SymmetricKey? {
            if let hook = onDataKey { onDataKey = nil; try hook() }
            return try real.dataKey(id: id)
        }
        func mintDataKey() throws -> (id: Data, key: SymmetricKey) { try real.mintDataKey() }
        func retireDataKey(id: Data) throws { try real.retireDataKey(id: id) }
    }

    private func racing() -> (store: AppGroupStore, fs: InMemoryAppGroupFileSystem, key: RacingKey) {
        let fs = InMemoryAppGroupFileSystem(), key = RacingKey()
        return (AppGroupStore(fileSystem: fs, sessionKey: key), fs, key)
    }

    @Test("G4 r33 (K2-2) — a leitura sem o lock que pegou o arquivo de antes de uma gravação rotativa (a chave do id já aposentada) relê o arquivo uma vez e abre os bytes novos")
    func rotatingReadSurvivesARotatingWriteInTheMiddle() throws {
        let (store, _, key) = racing()
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        key.metadataKeyCalls = 0
        key.onDataKey = { try store.writeRotatingBlob(named: "session.state", plaintext: Data("v2".utf8)) }
        #expect(try store.readRotatingBlob(named: "session.state") == Data("v2".utf8))
        #expect(key.metadataKeyCalls == 1, "só a 1ª tentativa (os bytes velhos) cai no formato antigo; a releitura abre pelo rotativo")
    }

    @Test("G4 r33 (K2-2) — a leitura sem o lock que pegou o arquivo no formato antigo, e a migração o regravou no rotativo e destruiu a chave antiga (§21.6), relê e abre os bytes novos")
    func legacyReadSurvivesTheMigrationInTheMiddle() throws {
        let (store, _, key) = racing()
        try store.writeBlob(named: "session.state", plaintext: Data("v1".utf8))
        key.metadataKeyCalls = 0
        key.onMetadataKey = {
            try store.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
            try key.real.shred()
        }
        #expect(try store.readRotatingBlob(named: "session.state") == Data("v1".utf8))
    }

    @Test("G4 r33 (K2-2) — controle: a chave do id aposentada sem gravação nenhuma (os bytes não mudaram) segue corruptedBlob, sem uma 2ª abertura")
    func retiredKeyWithUnchangedBytesIsStillCorrupted() throws {
        let (store, fs, key) = racing()
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        let id = try #require(fs.files["blob.session.state"].flatMap(AppGroupStore.rotatingHeader)).id
        key.metadataKeyCalls = 0
        key.onDataKey = { try key.real.retireDataKey(id: id) }
        #expect(throws: AppGroupStore.Failure.corruptedBlob) { _ = try store.readRotatingBlob(named: "session.state") }
        #expect(key.metadataKeyCalls == 1, "os bytes não mudaram: nenhuma 2ª abertura")
    }

    @Test("G4 r33 (K2-2) — controle: o blob apagado no meio da leitura é ausente (nil), não corrupção")
    func deletedInTheMiddleIsNil() throws {
        let (store, _, key) = racing()
        try store.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        key.onDataKey = { try store.deleteRotatingBlob(named: "session.state") }
        #expect(try store.readRotatingBlob(named: "session.state") == nil)
    }
}
