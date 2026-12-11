import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// G4 r25 K2-4 — o ramo `previous` do `deleteRotatingBlob(named:)`: um blob cujo cabeçalho ainda cita a chave anterior (a
/// aposentadoria que uma queda ou uma falha deixou para trás) apaga as DUAS chaves de dados antes do arquivo. Sem o ramo, a anterior
/// ficaria viva no Keychain sem nada que a achasse (o cabeçalho que a cita saiu junto com o arquivo).
@Suite("AppGroupStore — apagar um blob rotativo com `previous` vivo (G4 r25 K2-4)")
struct DeleteRotatingPreviousR25Tests {
    private let name = "session.state"

    private func keyExists(_ items: any KeychainItemStore, _ id: Data) -> Bool {
        items.copyMatching(SecretItemAttributes.query(
            service: SessionUnlock.service,
            account: SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: id)), under: .absent).status == errSecSuccess
    }

    /// Copiado do `ExpiryShredderTests.writeWithOrphanedPrevious` (lá é `private`): o envelope novo cita a anterior, e a anterior NÃO é
    /// aposentada — o resíduo de uma queda entre gravar e aposentar.
    private func writeWithOrphanedPrevious(_ fs: InMemoryAppGroupFileSystem, provider: SessionKeyProvider, previous: Data,
                                           plaintext: Data) throws -> Data {
        let minted = try provider.mintDataKey()
        let box = try AES.GCM.seal(plaintext, using: minted.key, authenticating: Data(name.utf8) + minted.id)
        let combined = try #require(box.combined)
        var envelope = Data([AppGroupStore.rotatingVersion])
        envelope.append(minted.id)
        envelope.append(previous)
        envelope.append(combined)
        try fs.write(envelope, to: "blob.\(name)")
        return minted.id
    }

    @Test("o cabeçalho cita uma anterior viva: apagar o blob aposenta a chave corrente E a anterior, e o arquivo sai")
    func deleteRetiresThePreviousKeyToo() throws {
        let items = InMemoryKeychainItemStore(), fs = InMemoryAppGroupFileSystem()
        let provider = SessionKeyProvider(itemStore: items)
        let store = AppGroupStore(fileSystem: fs, sessionKey: provider)
        try store.writeRotatingBlob(named: name, plaintext: Data("v1".utf8))
        let previousID = try #require(fs.files["blob.\(name)"].flatMap(AppGroupStore.rotatingHeader)).id
        let currentID = try writeWithOrphanedPrevious(fs, provider: provider, previous: previousID, plaintext: Data("v2".utf8))

        // a montagem forjou a queda: o cabeçalho cita a anterior, e as duas chaves estão vivas (sem leitura normal, que a recolheria)
        let header = try #require(fs.files["blob.\(name)"].flatMap(AppGroupStore.rotatingHeader))
        #expect(header.id == currentID && header.previous == previousID)
        #expect(keyExists(items, currentID) && keyExists(items, previousID))

        try store.deleteRotatingBlob(named: name)

        #expect(!keyExists(items, previousID), "a chave anterior que o cabeçalho citava ficou viva depois do apagar")
        #expect(!keyExists(items, currentID))
        #expect(fs.files["blob.\(name)"] == nil)
    }

    @Test("sem `previous` no cabeçalho, o apagar aposenta a corrente e deixa as chaves de OUTRO blob (controle: o ramo só mexe no que o cabeçalho cita)")
    func deleteWithoutPreviousTouchesOnlyItsOwnKey() throws {
        let items = InMemoryKeychainItemStore(), fs = InMemoryAppGroupFileSystem()
        let store = AppGroupStore(fileSystem: fs, sessionKey: SessionKeyProvider(itemStore: items))
        try store.writeRotatingBlob(named: "drafts.index", plaintext: Data("outro".utf8))
        let otherID = try #require(fs.files["blob.drafts.index"].flatMap(AppGroupStore.rotatingHeader)).id
        try store.writeRotatingBlob(named: name, plaintext: Data("v1".utf8))
        let header = try #require(fs.files["blob.\(name)"].flatMap(AppGroupStore.rotatingHeader))
        #expect(header.previous == nil)

        try store.deleteRotatingBlob(named: name)

        #expect(!keyExists(items, header.id))
        #expect(fs.files["blob.\(name)"] == nil)
        #expect(keyExists(items, otherID))
    }
}
