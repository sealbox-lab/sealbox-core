import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §55.7.1 (Q5) — os wrappers do dublê do Keychain seguem a existência quieta (`copyMatchingQuiet`) como seguem o `copyMatching`, com UMA exceção decidida (`DECISOES-P13-v1.md`, «sobre o RED da U2», 10/11 19:00): o
/// `ReadHookKeychainItemStore` honra o MESMO `failWith` (o item que lê `-25300`: R55-4, R55-10 (v), R55-14) mas a consulta quieta NÃO dispara o `onRead` (o gancho que segura a leitura da K: o boot, que consulta a existência
/// na `queue`, o prenderia, e o `finishes { close }` do `AutoBackupHaltDuringExportR26Tests` penduraria); a consulta quieta tem o contador próprio (`quietReads`), que é a regra do gancho para os caminhos que só a existência percorre.
/// O `MortalKeychainItemStore` devolve `errSecIO` depois da morte sem contar a consulta como tick (só `add`, `update` e `delete` são ticks).
@Suite("Os ganchos do Keychain dublê seguem a existência quieta (§55.7.1 Q5)")
struct KeychainWrappersQuietTests {

    private let service = "svc"

    private func existence(_ account: String) -> [String: Any] {
        SecretItemAttributes.query(service: service, account: account, returnData: false)
    }

    /// Um dublê com a conta vigiada COM controle de acesso (a existência dela é -25308) e outra SEM (sucesso).
    private func seeded() throws -> InMemoryKeychainItemStore {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "watched", data: Data([1, 2, 3]))) == errSecSuccess)
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "other", data: Data([4, 5, 6]))) == errSecSuccess)
        return items
    }

    @Test("Q5 — o ReadHook honra o failWith na consulta quieta da conta vigiada, e só nela, e a conta própria dela é o `quietReads`: a quieta NÃO dispara o `onRead` da leitura; as outras contas passam direto ao de dentro")
    func theReadHookFollowsTheQuietQuery() throws {
        let inner = try seeded()
        let hook = ReadHookKeychainItemStore(inner: inner, account: "watched")
        var fired = 0
        hook.onRead = { fired += 1 }
        #expect(hook.copyMatchingQuiet(existence("watched")) == errSecInteractionNotAllowed)
        #expect(hook.quietReads == 1)
        #expect(hook.copyMatchingQuiet(existence("other")) == errSecSuccess)
        #expect(hook.quietReads == 1, "outra conta não conta como consulta da conta vigiada")
        hook.failWith = errSecItemNotFound
        #expect(hook.copyMatchingQuiet(existence("watched")) == errSecItemNotFound)
        #expect(hook.quietReads == 2)
        #expect(fired == 0, "a consulta quieta disparou o `onRead` da leitura (decisão de 10/11 19:00: só a leitura com dado o dispara)")
        #expect(inner.quietQueries.count == 2, "o failWith devolve antes de o de dentro ver a consulta")
        _ = hook.copyMatching(SecretItemAttributes.query(service: service, account: "watched", returnData: true), under: .absent)
        #expect(fired == 1, "o controle: a leitura com dado dispara o `onRead` (sem ele o `fired == 0` acima seria vazio)")
    }

    @Test("Q5 — o Mortal encaminha a consulta quieta enquanto o processo vive e devolve errSecIO depois da morte, como o copyMatching; a consulta NÃO é um tick do relógio")
    func theMortalStoreAnswersTheQuietQueryWithoutTicking() throws {
        let clock = DeathClock(deathAt: 2)
        let items = MortalKeychainItemStore(inner: try seeded(), clock: clock)
        #expect(items.copyMatchingQuiet(existence("watched")) == errSecInteractionNotAllowed)
        #expect(clock.callCount == 0, "a consulta não é mutação: nenhum tick")
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "a", data: Data([1]))) == errSecSuccess)   // tick 1
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "b", data: Data([2]))) == errSecIO)       // tick 2: a morte
        #expect(clock.isDead)
        #expect(items.copyMatchingQuiet(existence("other")) == errSecIO, "o processo que morreu não lê")
        #expect(clock.callCount == 2, "a consulta de depois da morte também não é tick")
    }
}
