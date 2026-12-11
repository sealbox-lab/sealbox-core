import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.3b — meta-teste do DUBLÊ (`InMemoryKeychainItemStore`): os blocos F3.3d/e dependem dele;
/// dublê quebrado = depuração fantasma. A semântica emulada é a do contrato SecItem* que o
/// `KeychainEnclaveKeyStore` usa. (O `SystemKeychainItemStore` real é 1:1 sem lógica — conferível
/// por leitura; não roda no runner [-34018, probe F3.0]; Fase 5 orgânica + Fase 7 formal.)
@Suite("KeychainItemStore — semântica do dublê em memória (infra dos F3.3d/e)")
struct KeychainItemStoreTests {

    private func attrs(_ service: String, _ account: String, _ data: Data) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecValueData as String: data]
    }
    private func query(_ service: String, _ account: String, returnData: Bool = true) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecReturnData as String: returnData]
    }

    @Test("add/copy/update/delete round-trip + duplicata + not-found (a semântica que o KeyStore usa)")
    func semantics() {
        let store = InMemoryKeychainItemStore()
        let d1 = Data("um".utf8), d2 = Data("dois".utf8)

        #expect(store.add(attrs("svc", "a", d1)) == errSecSuccess)
        #expect(store.add(attrs("svc", "a", d2)) == errSecDuplicateItem)          // duplicata
        #expect(store.copyMatching(query("svc", "a"), under: .absent).result.take() == d1)      // round-trip
        #expect(store.copyMatching(query("svc", "x"), under: .absent).status == errSecItemNotFound)

        #expect(store.update(query("svc", "a", returnData: false),
                             [kSecValueData as String: d2], under: .absent) == errSecSuccess)
        #expect(store.copyMatching(query("svc", "a"), under: .absent).result.take() == d2)      // update mutou

        #expect(store.delete(query("svc", "a", returnData: false)) == errSecSuccess)
        #expect(store.delete(query("svc", "a", returnData: false)) == errSecItemNotFound)
        #expect(store.copyMatching(query("svc", "a"), under: .absent).status == errSecItemNotFound)
    }

    @Test("itens distinguem-se por (service, account) — sem colisão cruzada")
    func identity() {
        let store = InMemoryKeychainItemStore()
        #expect(store.add(attrs("svc", "a", Data("A".utf8))) == errSecSuccess)
        #expect(store.add(attrs("svc", "b", Data("B".utf8))) == errSecSuccess)
        #expect(store.add(attrs("outro", "a", Data("C".utf8))) == errSecSuccess)
        #expect(store.copyMatching(query("svc", "a"), under: .absent).result.take() == Data("A".utf8))
        #expect(store.copyMatching(query("svc", "b"), under: .absent).result.take() == Data("B".utf8))
        #expect(store.copyMatching(query("outro", "a"), under: .absent).result.take() == Data("C".utf8))
    }

    /// Um serviço com um item COM controle de acesso ("guarded") e um embrulhado (sem), como a sonda do §30 semeia.
    private func seededWithGuarded(_ store: InMemoryKeychainItemStore) throws {
        #expect(store.add(try SecretItemAttributes.add(service: "svc", account: "guarded", data: Data([1]))) == errSecSuccess)
        #expect(store.add(SecretItemAttributes.addWrapped(service: "svc", account: "wrapped", data: Data([2]))) == errSecSuccess)
    }

    private func accounts(_ result: (status: OSStatus, result: KeychainResult)) -> [String] {
        (result.result.attributeList() ?? []).compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    @Test("§30 G-lista: a listagem com kSecUseAuthenticationUISkip PULA o item com controle de acesso e não conta pedido de Face ID")
    func listingWithUISkipSkipsGuardedItems() throws {
        let store = InMemoryKeychainItemStore()
        try seededWithGuarded(store)
        let listed = store.copyMatching(SecretItemAttributes.serviceListQuery(service: "svc"), under: .absent)
        #expect(listed.status == errSecSuccess)
        #expect(accounts(listed) == ["wrapped"])
        #expect(store.wouldPrompt == 0)
    }

    @Test("§30 G-lista: sem o UISkip a listagem inclui o item com controle de acesso e conta UM pedido de Face ID por listagem")
    func listingWithoutUISkipIncludesGuardedAndCountsPrompt() throws {
        let store = InMemoryKeychainItemStore()
        try seededWithGuarded(store)
        var query = SecretItemAttributes.serviceListQuery(service: "svc")
        query.removeValue(forKey: kSecUseAuthenticationUI as String)
        #expect(accounts(store.copyMatching(query, under: .absent)) == ["guarded", "wrapped"])
        #expect(store.wouldPrompt == 1)
        _ = store.copyMatching(query, under: .absent)
        #expect(store.wouldPrompt == 2)
    }

    @Test("§30 G-lista: o UISkip vale só como VALOR de kSecUseAuthenticationUI — a chave antiga (kSecUseAuthenticationUISkip = true) não pula nada")
    func listingIgnoresUISkipUsedAsKey() throws {
        let store = InMemoryKeychainItemStore()
        try seededWithGuarded(store)
        var query = SecretItemAttributes.serviceListQuery(service: "svc")
        query.removeValue(forKey: kSecUseAuthenticationUI as String)
        query[kSecUseAuthenticationUISkip as String] = true
        #expect(accounts(store.copyMatching(query, under: .absent)) == ["guarded", "wrapped"])
        #expect(store.wouldPrompt == 1)
    }

    @Test("§30 G-lista: só embrulhado no serviço, sem UISkip: lista e NÃO conta pedido; só com controle de acesso + UISkip: not found")
    func listingPromptOnlyWhenAGuardedItemWouldBeIncluded() throws {
        let plain = InMemoryKeychainItemStore()
        #expect(plain.add(SecretItemAttributes.addWrapped(service: "svc", account: "w", data: Data([2]))) == errSecSuccess)
        var noSkip = SecretItemAttributes.serviceListQuery(service: "svc")
        noSkip.removeValue(forKey: kSecUseAuthenticationUI as String)
        #expect(accounts(plain.copyMatching(noSkip, under: .absent)) == ["w"])
        #expect(plain.wouldPrompt == 0)

        let onlyGuarded = InMemoryKeychainItemStore()
        #expect(onlyGuarded.add(try SecretItemAttributes.add(service: "svc", account: "g", data: Data([1]))) == errSecSuccess)
        #expect(onlyGuarded.copyMatching(SecretItemAttributes.serviceListQuery(service: "svc"), under: .absent).status == errSecItemNotFound)
        #expect(onlyGuarded.wouldPrompt == 0)
    }
}
