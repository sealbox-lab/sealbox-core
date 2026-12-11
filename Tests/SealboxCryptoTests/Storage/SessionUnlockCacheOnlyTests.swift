import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §37.2 — o embrulho pela SUK SÓ do cache (`wrapFromCache`/`unwrapFromCache`): o selo em repouso roda no `lockForIdle`, e ali buscar
/// a SUK seria Face ID fora de gesto. Com o cache frio devolvem nil, e NUNCA chamam `key()` nem o `copyMatching` (o dublê conta).
@Suite("SessionUnlock.wrapFromCache / unwrapFromCache — só o cache, nunca a busca (§37.2)")
struct SessionUnlockCacheOnlyTests {
    private let secret = Data((0..<32).map { UInt8(0xC0 &+ $0) })

    @Test("cache frio: as duas devolvem nil e NÃO chamam o copyMatching (nem criam a SUK)")
    func coldCacheIsNilWithoutFetching() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})

        #expect(try suk.wrapFromCache(secret, aad: "atrest.wrap") == nil)
        #expect(try suk.unwrapFromCache(Data(repeating: 0x07, count: 60), aad: "atrest.wrap") == nil)

        #expect(items.copyQueries.isEmpty, "uma das duas buscou a SUK no Keychain com o cache frio")
        #expect(items.addedAttributes.isEmpty, "uma das duas criou a SUK com o cache frio")
    }

    @Test("cache quente: embrulha e desembrulha sem novo copyMatching, e o blob é o mesmo formato do wrap/unwrap")
    func warmCacheRoundtripsWithoutFetching() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        _ = try suk.key()   // aquece: a única busca
        let fetches = items.copyQueries.count

        let blob = try #require(try suk.wrapFromCache(secret, aad: "atrest.wrap"))

        #expect(blob.range(of: secret) == nil, "o embrulho guarda o segredo em claro")
        #expect(try suk.unwrapFromCache(blob, aad: "atrest.wrap") == secret)
        #expect(try suk.unwrap(blob, aad: "atrest.wrap") == secret, "o formato difere do wrap/unwrap")
        #expect(items.copyQueries.count == fetches, "o embrulho pelo cache buscou de novo")
    }

    @Test("o trancar esfria: depois do lock() as duas voltam a nil")
    func lockMakesItCold() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        _ = try suk.key()
        let blob = try #require(try suk.wrapFromCache(secret, aad: "a"))

        suk.lock()

        #expect(try suk.wrapFromCache(secret, aad: "a") == nil)
        #expect(try suk.unwrapFromCache(blob, aad: "a") == nil)
    }

    @Test("TASK-129: a leitura do cache (isCached) é falsa com a SUK ausente e depois do lock(), verdadeira depois da busca, e nunca chama o copyMatching")
    func isCachedReadsOnlyTheCache() throws {
        let items: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
        let suk: SessionUnlock = SessionUnlock(itemStore: items, beforeFetch: {})

        #expect(suk.isCached == false, "a SUK ausente leu como em cache")
        #expect(items.copyQueries.isEmpty, "a leitura do cache buscou a SUK no Keychain")
        #expect(items.addedAttributes.isEmpty, "a leitura do cache criou a SUK")

        _ = try suk.key()   // a única busca
        let fetches: Int = items.copyQueries.count
        #expect(suk.isCached == true, "a SUK recém-buscada não leu como em cache")

        suk.lock()
        #expect(suk.isCached == false, "depois do lock() a SUK ainda leu como em cache")
        #expect(items.copyQueries.count == fetches, "a leitura do cache buscou de novo")
    }

    @Test("o embrulho que não confere (AAD de outro, 1 bit virado) lança corruptedKey — nil é só o cache frio")
    func mismatchThrowsInsteadOfNil() throws {
        let suk = SessionUnlock(itemStore: InMemoryKeychainItemStore(), beforeFetch: {})
        _ = try suk.key()
        let blob = try #require(try suk.wrapFromCache(secret, aad: "dono.A"))

        #expect(throws: SessionUnlock.Failure.corruptedKey) { _ = try suk.unwrapFromCache(blob, aad: "dono.B") }
        var flipped = [UInt8](blob)
        flipped[flipped.count / 2] ^= 0x01
        #expect(throws: SessionUnlock.Failure.corruptedKey) { _ = try suk.unwrapFromCache(Data(flipped), aad: "dono.A") }
    }
}
