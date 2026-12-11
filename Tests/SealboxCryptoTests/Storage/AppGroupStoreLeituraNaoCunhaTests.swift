import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-139, U5 (`spec-t139-chave-de-sessao-sem-orfaos.md` v1.1, §2 item 5, T12): a leitura nunca cunha, e a 1ª vez da vida de uma base segue
/// nascendo na gravação. A regressão do lado que NÃO muda: o `writeBlob` (o escritor) continua cunhando a chave da base pelo `metadataKey()`.
@Suite("TASK-139 U5 — a chave de uma base nasce na gravação, não na leitura")
struct AppGroupStoreLeituraNaoCunhaTests {
    private func hasWrapped(_ items: InMemoryKeychainItemStore) -> Bool {
        items.inventory.contains { $0.service == SessionUnlock.service && $0.account == "metadata.key.wrapped" }
    }

    @Test("T12 — uma base sem chave nenhuma: o writeBlob cunha a metadata.key.wrapped e o blob se relê, como antes")
    func writeMintsTheBaseKey() throws {
        let items = InMemoryKeychainItemStore()
        let store = AppGroupStore(fileSystem: InMemoryAppGroupFileSystem(), sessionKey: SessionKeyProvider(itemStore: items))
        try #require(!hasWrapped(items))

        try store.writeBlob(named: "probe", plaintext: Data("conteúdo".utf8))
        #expect(hasWrapped(items), "a gravação não cunhou a chave da base")
        #expect(try store.readBlob(named: "probe") == Data("conteúdo".utf8))
    }
}
