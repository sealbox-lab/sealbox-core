import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §22.2 — o gancho obrigatório da SUK: o passo de destruição sem a SUK (§22.1) roda ANTES de toda abertura dela — o único
/// instante em que o Sealbox pede a biometria da SUK. Aqui só o MECANISMO do gancho (chamado 1× no cache-miss, antes do
/// `copyMatching`, e nunca no cache-cheio); o passo de verdade entra pela SUK real através do grafo (§22.8).
@Suite("SessionUnlock.beforeFetch — o gancho obrigatório antes do copyMatching")
struct SessionUnlockBeforeFetchTests {

    @Test("cache vazio: o gancho roda 1×, ANTES do copyMatching")
    func hookRunsOnceBeforeCopyMatching() throws {
        var order: [String] = []
        let inner = InMemoryKeychainItemStore()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: "session.unlock")
        hooked.onRead = { order.append("copyMatching") }
        let suk = SessionUnlock(itemStore: hooked, beforeFetch: { order.append("beforeFetch") })

        _ = try suk.key()

        #expect(order == ["beforeFetch", "copyMatching"])
    }

    @Test("cache cheio: o gancho NÃO roda de novo (nem o copyMatching)")
    func hookDoesNotRunAgainOnCacheHit() throws {
        var calls = 0
        let inner = InMemoryKeychainItemStore()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: "session.unlock")
        hooked.onRead = { calls += 1 }
        let suk = SessionUnlock(itemStore: hooked, beforeFetch: { calls += 1 })

        _ = try suk.key()   // aquece o cache — 1 beforeFetch + 1 copyMatching
        let warmedCalls = calls
        _ = try suk.key()   // cache cheio — nenhum dos dois roda de novo

        #expect(warmedCalls == 2)
        #expect(calls == warmedCalls)
    }
}
