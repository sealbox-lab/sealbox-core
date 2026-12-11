import Testing
import Foundation
import Security
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §22.1 — o Keychain do passo de destruição sem SUK: a data de criação por conta exata, sem nunca ler o segredo
/// (`copyMatching` com `attributesQuery`, sem `kSecReturnData`), e o apagar por conta — o burn sem SUK, que só engole o ausente (KR9).
@Suite("KeychainAttributeStore — o ExpiryKeychain do passo (§22.1)")
struct KeychainAttributeStoreTests {

    @Test("age devolve a data de criação da conta exata; a conta ausente é .absent")
    func ageReadsExactAccount() throws {
        var now = Date(timeIntervalSince1970: 5_000)
        let items = InMemoryKeychainItemStore(clock: { now })
        let store = KeychainAttributeStore(store: items)
        #expect(store.age(service: "svc", account: "acc") == .absent)   // ausente

        let add = SecretItemAttributes.addWrapped(service: "svc", account: "acc", data: Data([1]))   // sem controle de acesso: o que o aparelho data (§22.14.5)
        #expect(items.add(add) == errSecSuccess)
        now = Date(timeIntervalSince1970: 9_999)   // o relógio anda depois — a data gravada não muda
        #expect(store.age(service: "svc", account: "acc") == .created(Date(timeIntervalSince1970: 5_000)))
    }

    @Test("delete apaga a conta; o ausente não lança; outra recusa do Keychain lança com o status, e o item fica (G4 r23, KR9: antes, o `_ =` engolia tudo)")
    func deleteRemovesAccountAndReportsRefusal() throws {
        let items = InMemoryKeychainItemStore()
        let store = KeychainAttributeStore(store: items)
        let add = SecretItemAttributes.addWrapped(service: "svc", account: "acc", data: Data([1]))   // sem controle: o `age` o vê (§22.14.5)
        #expect(items.add(add) == errSecSuccess)

        try store.delete(service: "svc", account: "acc")
        #expect(store.age(service: "svc", account: "acc") == .absent)
        try store.delete(service: "svc", account: "acc")   // de novo: o ausente não lança

        #expect(items.add(add) == errSecSuccess)
        let refusing = ReadHookKeychainItemStore(inner: items, account: "acc")
        refusing.failDeleteWith = errSecInteractionNotAllowed
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) {
            try KeychainAttributeStore(store: refusing).delete(service: "svc", account: "acc")
        }
        #expect(store.age(service: "svc", account: "acc") != .absent)
    }

    /// §22.14.5 (T4) — o dublê é o aparelho: a F37 mediu `-25300` na consulta de atributos por conta exata com `UISkip` num item com
    /// controle de acesso (H4, "V4 conta exata UISkip — retained"), e a data no embrulhado. O `age` usa o `attributesQuery`, que leva o `UISkip`.
    @Test("§22.14.5 (T4) — a consulta de idade por conta exata com UISkip: .absent no item com controle de acesso, .created no embrulhado")
    func ageOfAGuardedItemIsAbsentLikeTheDevice() throws {
        let items = InMemoryKeychainItemStore(clock: { Date(timeIntervalSince1970: 5_000) })
        let store = KeychainAttributeStore(store: items)
        #expect(items.add(try SecretItemAttributes.add(service: "svc", account: "guarded", data: Data([1]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: "svc", account: "wrapped", data: Data([2]))) == errSecSuccess)

        #expect(store.age(service: "svc", account: "guarded") == .absent, "o dublê datou o item com controle de acesso, que o aparelho nega")
        #expect(store.age(service: "svc", account: "wrapped") == .created(Date(timeIntervalSince1970: 5_000)))
    }

    /// Só o `errSecItemNotFound` é ausente: a consulta que falha por outro motivo (o aparelho trancado, a interação negada) não
    /// diz nada, e o passo não apaga por ela (a revisão da §22, achado 4).
    @Test("a consulta que falha por outro motivo é .unknown, nunca .absent")
    func otherFailureIsUnknown() throws {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: "svc", account: "acc", data: Data([1]))) == errSecSuccess)
        let failing = ReadHookKeychainItemStore(inner: items, account: "acc")
        failing.failWith = errSecInteractionNotAllowed
        #expect(KeychainAttributeStore(store: failing).age(service: "svc", account: "acc") == .unknown)
    }

    // MARK: - o órfão rotativo (spec A, §6.2) — as contas do serviço, só por atributos

    /// Um Keychain que devolve à LISTAGEM do serviço (a consulta sem conta) o status e o resultado escolhidos — o `errSecIO`, ou o sucesso com
    /// um resultado que não é a lista de atributos que o `attributeList()` aceita. O resto não importa a estes casos.
    private final class ListingResultItemStore: KeychainItemStore {
        let status: OSStatus
        let platform: CFTypeRef?
        init(status: OSStatus, platform: CFTypeRef? = nil) { self.status = status; self.platform = platform }
        func add(_ attributes: [String: Any]) -> OSStatus { errSecUnimplemented }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { (status, KeychainResult(platform)) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { errSecUnimplemented }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { errSecUnimplemented }
        func delete(_ query: [String: Any]) -> OSStatus { errSecUnimplemented }
    }

    @Test("T11 — accounts(service:) lista só as contas do serviço, pela serviceListQuery (UISkip): a SUK, com controle de acesso, não vem, e o wouldPrompt fica 0 (mutante: M-sem-UISkip)")
    func accountsListsTheServiceByAttributesOnly() throws {
        let items = InMemoryKeychainItemStore()
        let store = KeychainAttributeStore(store: items)
        #expect(items.add(try SecretItemAttributes.add(service: "svc", account: "session.unlock", data: Data([1]))) == errSecSuccess)   // a SUK: com controle de acesso
        #expect(items.add(SecretItemAttributes.addWrapped(service: "svc", account: "metadata.key.rot.A", data: Data([2]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: "svc", account: "metadata.key.rot.B", data: Data([3]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: "outro", account: "alheia", data: Data([4]))) == errSecSuccess)

        #expect(try store.accounts(service: "svc").sorted() == ["metadata.key.rot.A", "metadata.key.rot.B"], "só as contas do serviço, sem a SUK")
        #expect(items.wouldPrompt == 0, "a listagem sem o UISkip pediria Face ID por causa da SUK")

        let query = try #require(items.copyQueries.last)
        let expected = SecretItemAttributes.serviceListQuery(service: "svc")
        #expect(Set(query.keys) == Set(expected.keys), "a consulta não é a serviceListQuery")
        #expect((query[kSecUseAuthenticationUI as String] as? String) == (kSecUseAuthenticationUISkip as String))
        #expect((query[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String))
        #expect((query[kSecReturnAttributes as String] as? Bool) == true && query[kSecReturnData as String] == nil && query[kSecAttrAccount as String] == nil)
    }

    @Test("T11 — o serviço sem item visível é [] (errSecItemNotFound), inclusive quando só a SUK existe (o UISkip a pula)")
    func accountsOfAnEmptyOrGuardedOnlyServiceIsEmpty() throws {
        let items = InMemoryKeychainItemStore()
        let store = KeychainAttributeStore(store: items)
        #expect(try store.accounts(service: "svc") == [])
        #expect(items.add(try SecretItemAttributes.add(service: "svc", account: "session.unlock", data: Data([1]))) == errSecSuccess)
        #expect(try store.accounts(service: "svc") == [])
        #expect(items.wouldPrompt == 0)
    }

    @Test("T11 — outro status do Keychain lança keychainFailed com o status, e nunca vale lista vazia", arguments: [errSecIO, errSecInteractionNotAllowed, errSecAuthFailed])
    func accountsThrowsOnAnyOtherStatus(status: OSStatus) {
        let store = KeychainAttributeStore(store: ListingResultItemStore(status: status))
        #expect(throws: SessionUnlock.Failure.keychainFailed(status)) { try store.accounts(service: "svc") }
    }

    @Test("T11 — o sucesso com um resultado que o attributeList() recusa (um dicionário, não a lista; um item que traz o valor) lança, e nunca vale lista vazia ou parcial")
    func accountsThrowsWhenTheResultIsNotAnAttributeList() throws {
        let single = [kSecAttrAccount as String: "metadata.key.rot.A"] as CFDictionary
        let value = try #require(CFDataCreate(nil, [9], 1))   // o `CFData` próprio, como no KeychainResultTests: o resultado recusado o zera
        let withValue = [[kSecAttrAccount as String: "metadata.key.rot.A", kSecValueData as String: value] as CFDictionary] as CFArray
        for platform in [single as CFTypeRef, withValue as CFTypeRef] {
            let store = KeychainAttributeStore(store: ListingResultItemStore(status: errSecSuccess, platform: platform))
            #expect(throws: (any Error).self) { try store.accounts(service: "svc") }
        }
    }
}
