import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §55.7.1 (Q1) — a existência QUIETA do dublê do Keychain (`copyMatchingQuiet`, §55.4.1): a consulta de existência de uma conta, por uma query que o chamador monta e SEM nenhum
/// contexto do chamador (o adaptador real cria o `LAContext` que não permite interação e o invalida; no dublê não há `LAContext`). Responde pelo que a T22 mediu (M3: ausente `-25300`,
/// presente com controle de acesso `-25308`, sem prompt) e pela regra de `UISkip` da A8 (P-c). Grava a query num registro À PARTE (`quietQueries`), nunca em `copyQueries`: os testes que
/// contam `copyQueries` e `wouldPrompt` não se alteram. Prende o R55-3 e o R55-4 no que eles dependem do dublê. NÃO prova o adaptador real (não roda no runner: -34018); o dublê imita o que
/// foi medido num aparelho e numa versão.
@Suite("InMemoryKeychainItemStore — a existência quieta (§55.4.1, §55.7.1 Q1)")
struct InMemoryKeychainQuietTests {

    private let service = "svc"

    /// Um dublê com um item COM controle de acesso (`guarded`) e outro SEM (o embrulhado): a classificação de que a resposta depende.
    private func seeded() throws -> InMemoryKeychainItemStore {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "guarded", data: Data([1, 2, 3]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "plain", data: Data([4, 5, 6]))) == errSecSuccess)
        return items
    }

    /// A query de existência de produção: `kSecReturnData = false` (a chave presente com o valor `false`) e `kSecReturnAttributes = true`, sem `UISkip` e sem contexto.
    private func existence(_ account: String) -> [String: Any] {
        SecretItemAttributes.query(service: service, account: account, returnData: false)
    }

    @Test("Q1 (R55-3, R55-4, M3) — a existência quieta: ausente é -25300; item com controle de acesso é -25308 (presente, sem Face ID não se lê); item sem controle é sucesso")
    func statusFollowsTheClassification() throws {
        let items = try seeded()
        #expect(items.copyMatchingQuiet(existence("ausente")) == errSecItemNotFound)
        #expect(items.copyMatchingQuiet(existence("guarded")) == errSecInteractionNotAllowed)
        #expect(items.copyMatchingQuiet(existence("plain")) == errSecSuccess)
    }

    @Test("Q1 (P-c) — com UISkip, o item com controle de acesso presente sai como ausente (-25300), igual ao ausente: o desenho que usasse o UISkip daria «ausente» para a K viva (o mutante I do R55-4)")
    func uiSkipHidesTheGuardedItem() throws {
        let items = try seeded()
        #expect(items.copyMatchingQuiet(SecretItemAttributes.attributesQuery(service: service, account: "guarded")) == errSecItemNotFound)
        #expect(items.copyMatchingQuiet(SecretItemAttributes.attributesQuery(service: service, account: "plain")) == errSecSuccess)
    }

    @Test("Q1 (decisão 7 da v2.1) — a consulta sem nenhum return key é errSecParam, ausente ou presente (a regra de IMK:169-170: kSecReturnData = false sozinho não conta); a de existência passa")
    func noReturnKeyIsAParameterError() throws {
        let items = try seeded()
        let bare = SecretItemAttributes.baseQuery(service: service, account: "guarded")
        #expect(items.copyMatchingQuiet(bare) == errSecParam)
        #expect(items.copyMatchingQuiet(SecretItemAttributes.baseQuery(service: service, account: "ausente")) == errSecParam)
        var dataFalseOnly = bare
        dataFalseOnly[kSecReturnData as String] = false
        #expect(items.copyMatchingQuiet(dataFalseOnly) == errSecParam)
        #expect(items.copyMatchingQuiet(existence("guarded")) == errSecInteractionNotAllowed)   // a de existência tem o attributes true: passa e classifica
    }

    @Test("Q1 — cada consulta quieta vai a `quietQueries`, em ordem, e NUNCA a `copyQueries` nem ao `wouldPrompt` (os testes que os contam não se alteram)")
    func quietQueriesAreRecordedApart() throws {
        let items = try seeded()
        #expect(items.quietQueries.isEmpty)
        _ = items.copyMatchingQuiet(existence("guarded"))
        _ = items.copyMatchingQuiet(existence("ausente"))
        _ = items.copyMatchingQuiet(existence("plain"))
        #expect(items.quietQueries.compactMap { $0[kSecAttrAccount as String] as? String } == ["guarded", "ausente", "plain"])
        #expect(items.copyQueries.isEmpty, "a consulta quieta não é um `copyMatching`")
        #expect(items.wouldPrompt == 0, "a consulta quieta nunca pede Face ID")
    }
}
