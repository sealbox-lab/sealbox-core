import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §55.7 (D1 e D3) — o dublê do Keychain modela, sobre o item COM controle de acesso (`guarded`), o que a A8 mediu no iPhone18,3 (iOS 26.7.1, itens
/// `.biometryCurrentSet`; a fonte de cada medida está em `SPEC-55`, 55.1): a consulta só de atributos sem `UISkip` e sem contexto pede Face ID (P-b, A8 c1);
/// o `update` sem contexto pede (P-d) e com contexto não (P-f). Cada teste de pedido reprova o dublê de antes. NÃO prova o Keychain real: o dublê imita o
/// que foi medido num aparelho e numa versão. O contexto sem interação (D2) e a contagem de avaliações (D4) NÃO estão aqui: a spec os redesenha.
@Suite("InMemoryKeychainItemStore — o controle de acesso medido no aparelho (§55.7, D1 e D3)")
struct InMemoryKeychainAccessControlTests {

    private let service = "svc"

    /// Um dublê com um item COM controle de acesso (`guarded`) e outro SEM (o embrulhado): a distinção de que cada regra depende.
    private func seeded() throws -> InMemoryKeychainItemStore {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "guarded", data: Data([1, 2, 3]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "plain", data: Data([4, 5, 6]))) == errSecSuccess)
        return items
    }

    /// A consulta só de atributos por conta exata, SEM `UISkip` e (por padrão) sem contexto: a forma da consulta de existência da K antes da §55, `cachedKeyExists` (P-b).
    private func attributesQuery(_ account: String) -> [String: Any] {
        SecretItemAttributes.query(service: service, account: account, returnData: false)
    }

    // MARK: D1 — atributos sem UISkip e sem contexto

    @Test("D1 — a consulta só de atributos, por conta exata, sem UISkip e sem contexto, sobre item com controle de acesso conta UM pedido de Face ID; sobre item sem controle, não")
    func attributesWithoutUISkipNorContextPromptOnGuardedItem() throws {
        let items = try seeded()
        #expect(items.wouldPrompt == 0)
        #expect(items.copyMatching(attributesQuery("guarded"), under: .absent).status == errSecSuccess)
        #expect(items.wouldPrompt == 1)
        #expect(items.copyMatching(attributesQuery("guarded"), under: .absent).status == errSecSuccess)
        #expect(items.wouldPrompt == 2)   // sem contexto, cada consulta pede de novo
        #expect(items.copyMatching(attributesQuery("plain"), under: .absent).status == errSecSuccess)
        #expect(items.wouldPrompt == 2)   // o item sem controle de acesso não pede nada
        // a condição da D1 é «sem contexto»: sob um passe presente (um ato) a consulta de atributos não conta (o caso com contexto avaliado não foi medido)
        let underContext = AuthContextScope.run(.counted(by: AuthBook())) { grant in   // o ato: passe presente, sem `LAContext`
            items.copyMatching(attributesQuery("guarded"), under: grant)
        }
        #expect(underContext.status == errSecSuccess)
        #expect(items.wouldPrompt == 2)
        // com o UISkip não pede (e o item com controle sai como ausente, P-c): a forma da passada de destruição sem SUK segue sem prompt
        #expect(items.copyMatching(SecretItemAttributes.attributesQuery(service: service, account: "guarded"), under: .absent).status == errSecItemNotFound)
        #expect(items.wouldPrompt == 2)
    }

    // MARK: D3 — update

    @Test("D3 — o update de item com controle de acesso SEM contexto conta UM pedido de Face ID; o de item sem controle, não")
    func updateWithoutContextPromptsOnGuardedItem() throws {
        let items = try seeded()
        #expect(items.update(SecretItemAttributes.baseQuery(service: service, account: "guarded"), [kSecValueData as String: Data([9])], under: .absent) == errSecSuccess)
        #expect(items.wouldPrompt == 1)
        #expect(items.update(SecretItemAttributes.baseQuery(service: service, account: "plain"), [kSecValueData as String: Data([9])], under: .absent) == errSecSuccess)
        #expect(items.wouldPrompt == 1)
    }

    @Test("D3 — o update de item com controle de acesso sob um passe presente (um ato) não conta pedido")
    func updateWithContextDoesNotPrompt() throws {
        let items = try seeded()
        let query = SecretItemAttributes.baseQuery(service: service, account: "guarded")
        let updated = AuthContextScope.run(.counted(by: AuthBook())) { grant in   // o ato: passe presente, sem `LAContext`
            items.update(query, [kSecValueData as String: Data([9])], under: grant)
        }
        #expect(updated == errSecSuccess)
        #expect(items.wouldPrompt == 0)
    }
}
