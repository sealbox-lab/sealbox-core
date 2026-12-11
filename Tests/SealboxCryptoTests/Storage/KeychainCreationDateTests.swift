import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §22.1 — o dublê do Keychain ganha data de criação por item (o relógio injetado) e a consulta de atributos por conta exata,
/// para o passo de destruição sem SUK decidir o vencido sem ler o segredo. Sem isso o dublê não modela o que a régua precisa —
/// ela usa `SecretItemAttributes.attributesQuery`, a mesma consulta que o G-D1/G-D3 medem no aparelho.
@Suite("InMemoryKeychainItemStore — data de criação por item (§22.1)")
struct KeychainCreationDateTests {

    @Test("add grava a data de criação (o relógio injetado); attributesQuery a devolve, sem o segredo")
    func creationDateRecordedAndReadable() throws {
        var now = Date(timeIntervalSince1970: 1_000)
        let store = InMemoryKeychainItemStore(clock: { now })
        let add = SecretItemAttributes.addWrapped(service: "svc", account: "acc", data: Data([9, 9]))   // sem controle de acesso: o item que o aparelho data (H4, §22.14.5)
        #expect(store.add(add) == errSecSuccess)

        now = Date(timeIntervalSince1970: 2_000)   // o relógio anda; a data de criação já gravada não muda
        let (status, result) = store.copyMatching(SecretItemAttributes.attributesQuery(service: "svc", account: "acc"), under: .absent)
        #expect(status == errSecSuccess)
        let attrs = try #require(result.attributes())
        #expect(attrs[kSecAttrCreationDate as String] as? Date == Date(timeIntervalSince1970: 1_000))
        #expect(attrs[kSecValueData as String] == nil)   // nunca o segredo — a consulta não lê conteúdo
    }

    @Test("conta ausente: errSecItemNotFound, sem data")
    func missingAccountNotFound() {
        let store = InMemoryKeychainItemStore()
        let (status, result) = store.copyMatching(SecretItemAttributes.attributesQuery(service: "svc", account: "acc"), under: .absent)
        #expect(status == errSecItemNotFound)
        #expect(result.take() == nil && result.attributes() == nil && result.attributeList() == nil)
    }
}
