import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// R27-V, V1b-1 (G4 r27) — o dublê do Keychain recusa a consulta por conta que o SecItemCopyMatching REAL recusa: sem NENHUMA chave de retorno
/// verdadeira (`kSecReturnData`, `kSecReturnAttributes`, `kSecReturnRef`). Foi o incidente de 11/07 (commit d45c54e2): a consulta de existência
/// com `returnData = false` e nenhuma outra chave devolvia sucesso aqui e falhava no aparelho. O código exato que o Keychain real devolve
/// NESSE caso não foi medido: o `errSecParam` é a escolha do dublê. O `update` e o `delete` do dublê seguem como estão (não medido no aparelho).
@Suite("InMemoryKeychainItemStore — a consulta sem chave de retorno (R27-V, V1b-1)")
struct InMemoryKeychainReturnKeyTests {

    private func store(with account: String) throws -> InMemoryKeychainItemStore {
        let items = InMemoryKeychainItemStore()
        let add = try SecretItemAttributes.add(service: "svc", account: account, data: Data([1, 2]))
        #expect(items.add(add) == errSecSuccess)
        return items
    }

    @Test("sem chave de retorno: errSecParam, com o item presente e com ele ausente")
    func queryWithoutReturnKeyIsRefused() throws {
        let items = try store(with: "acc")
        let bare = SecretItemAttributes.baseQuery(service: "svc", account: "acc")
        #expect(items.copyMatching(bare, under: .absent).status == errSecParam)
        var onlyFalse = bare
        onlyFalse[kSecReturnData as String] = false   // a forma do incidente de 11/07: returnData = false sem nenhuma outra chave
        #expect(items.copyMatching(onlyFalse, under: .absent).status == errSecParam)
        let absent = SecretItemAttributes.baseQuery(service: "svc", account: "ausente")
        #expect(items.copyMatching(absent, under: .absent).status == errSecParam)   // a ausência sem chave de retorno também é erro de parâmetro
    }

    @Test("com kSecReturnAttributes (ou kSecReturnData): sucesso no item presente, errSecItemNotFound no ausente")
    func queryWithAReturnKeyIsAccepted() throws {
        let items = try store(with: "acc")
        var attributes = SecretItemAttributes.baseQuery(service: "svc", account: "acc")
        attributes[kSecReturnAttributes as String] = true
        #expect(items.copyMatching(attributes, under: .absent).status == errSecSuccess)
        var data = SecretItemAttributes.baseQuery(service: "svc", account: "acc")
        data[kSecReturnData as String] = true
        #expect(items.copyMatching(data, under: .absent).status == errSecSuccess)
        var absent = SecretItemAttributes.baseQuery(service: "svc", account: "ausente")
        absent[kSecReturnAttributes as String] = true
        #expect(items.copyMatching(absent, under: .absent).status == errSecItemNotFound)
        // a consulta que o produto monta para a existência (returnData = false) já carrega o return key
        #expect(items.copyMatching(SecretItemAttributes.query(service: "svc", account: "acc", returnData: false), under: .absent).status == errSecSuccess)
    }
}
