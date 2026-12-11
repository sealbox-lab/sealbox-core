import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Chave de sessão (13/06) — a metadataKey/draftKey não têm mais biometria PRÓPRIA: são embrulhadas
/// por UMA `SessionUnlock` (a SUK, `.biometryCurrentSet`). 1 biometria/sessão abre as duas; cofres/
/// compartilhadas/identidade NÃO compartilham a SUK (têm `.biometryCurrentSet` próprio — items de
/// OUTROS stores, cada uso). No runner o dublê não impõe o AC (cláusula 3a); os testes provam a
/// ESTRUTURA (1 leitura da SUK, gate só na SUK, migração, ciclo de lock) — o gate vivo é device/F7.
@Suite("SessionKeyProvider — chave de sessão: 1 biometria abre contatos+drafts, alto valor isolado")
struct SessionKeyProviderTests {
    private static let service = "io.sealbox.session.v1"
    private func sukReads(_ items: InMemoryKeychainItemStore) -> Int {
        items.copyQueries.filter { ($0[kSecAttrAccount as String] as? String) == "session.unlock" }.count
    }

    @Test("1 SUK COMPARTILHADA abre metadataKey E draftKey — a SUK é lida 1× (1 biometria/sessão)")
    func oneSukOpensBothKeys() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        let meta = SessionKeyProvider(itemStore: items, unlock: suk)
        let draft = SessionKeyProvider(itemStore: items, unlock: suk, account: "draft.key")

        let m = try meta.metadataKey(), d = try draft.metadataKey()
        #expect(m.bitCount == 256 && d.bitCount == 256)
        #expect(m.withUnsafeBytes { Data($0) } != d.withUnsafeBytes { Data($0) })   // chaves de dados DISTINTAS
        #expect(sukReads(items) == 1)                                               // 1 toque abriu as duas
    }

    @Test("o gate biométrico é SÓ na SUK — as chaves de dados (wrapped) não têm AC próprio")
    func onlySukHasBiometricGate() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        _ = try SessionKeyProvider(itemStore: items, unlock: suk).metadataKey()
        _ = try SessionKeyProvider(itemStore: items, unlock: suk, account: "draft.key").metadataKey()

        let withAC = items.addedAttributes.filter { $0[kSecAttrAccessControl as String] != nil }
        let wrapped = items.addedAttributes.filter { ($0[kSecAttrAccount as String] as? String)?.hasSuffix(".wrapped") == true }
        #expect(withAC.count == 1)                                                  // SÓ a SUK = .biometryCurrentSet
        #expect((withAC.first?[kSecAttrAccount as String] as? String) == "session.unlock")
        #expect(wrapped.count == 2)                                                 // as 2 chaves de dados, sem gate próprio
        // isolamento: cofres/shared/identidade são items de OUTROS stores (AC próprio), nunca tocados
        // pela SUK — o provider só desembrulha o SEU `<account>.wrapped`.
    }

    @Test("migração — item ANTIGO .biometryCurrentSet vira embrulhado, o antigo é apagado, a MESMA chave é preservada")
    func migratesOldUnwrappedItem() throws {
        let items = InMemoryKeychainItemStore()
        let oldData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        _ = items.add([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: Self.service,
                       kSecAttrAccount as String: "metadata.key",          // formato ANTIGO (pré-chave-de-sessão)
                       kSecValueData as String: oldData])

        let migrated = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey()
        #expect(migrated.withUnsafeBytes { Data($0) } == oldData)                   // dados preservados
        let old = items.copyMatching([kSecClass as String: kSecClassGenericPassword,
                                      kSecAttrService as String: Self.service,
                                      kSecAttrAccount as String: "metadata.key",
                                      kSecReturnData as String: true], under: .absent)
        #expect(old.status == errSecItemNotFound)                                   // o antigo SUMIU
        // e relê estável do EMBRULHADO numa sessão nova:
        let again = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey()
        #expect(again.withUnsafeBytes { Data($0) } == oldData)
    }

    @Test("lock() zera o cache E a SUK — o próximo acesso RELÊ a SUK (re-pede biometria) e devolve a MESMA chave")
    func lockDropsCacheAndSuk() throws {
        let items = InMemoryKeychainItemStore()
        let meta = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}))
        let before = try meta.metadataKey().withUnsafeBytes { Data($0) }

        meta.lock()
        let readsBefore = sukReads(items)
        let after = try meta.metadataKey()
        #expect(sukReads(items) == readsBefore + 1)                                 // a SUK foi RELIDA
        #expect(after.withUnsafeBytes { Data($0) } == before)                       // a chave é ESTÁVEL
    }

    @Test("G0155 — o lock() de UM provider tranca a SUK e o cache DELE; o cache do outro segue respondendo até o lock() dele (por isso o Sealbox.lockSession() chama os dois)")
    func lockOfOneProviderLeavesTheOthersCacheUntilItsOwnLock() throws {
        let items = InMemoryKeychainItemStore()
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        let meta = SessionKeyProvider(itemStore: items, unlock: suk)
        let draft = SessionKeyProvider(itemStore: items, unlock: suk, account: "draft.key")
        let draftBefore = try draft.metadataKey().withUnsafeBytes { Data($0) }
        _ = try meta.metadataKey()

        meta.lock()
        let reads = sukReads(items)
        #expect(try draft.metadataKey().withUnsafeBytes { Data($0) } == draftBefore)
        #expect(sukReads(items) == reads, "a outra chave de dados reabriu pela SUK: o lock() de um passou a trancar o cache do outro")
        _ = try meta.metadataKey()
        #expect(sukReads(items) == reads + 1, "o lock() não trancou a SUK desta chave")

        draft.lock()
        #expect(try draft.metadataKey().withUnsafeBytes { Data($0) } == draftBefore)
        #expect(sukReads(items) == reads + 2, "depois do lock() dela, a outra chave também pede a SUK")
    }

    /// O Keychain em memória que recusa apagar as contas listadas (o `delete` devolve o status dado), sem gravar nada.
    private final class RefusingDeleteKeychainItemStore: KeychainItemStore {
        let inner = InMemoryKeychainItemStore()
        var refusing: Set<String> = []
        func add(_ attributes: [String: Any]) -> OSStatus { inner.add(attributes) }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { inner.copyMatching(query, under: context) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(query, attributesToUpdate, under: context) }
        func delete(_ query: [String: Any]) -> OSStatus {
            if let account = query[kSecAttrAccount as String] as? String, refusing.contains(account) { return errSecInteractionNotAllowed }
            return inner.delete(query)
        }
    }

    @Test("G0155 — o shred que falha no item antigo (a janela da migração: o antigo e o `.wrapped` juntos) deixa a chave inteira e a repetição fecha: o `.wrapped` já ausente é aceito, e a chave seguinte é NOVA")
    func shredFailingOnTheLegacyItemLeavesTheKeyWholeAndTheRetryCloses() throws {
        let store = RefusingDeleteKeychainItemStore()
        let unlock = SessionUnlock(itemStore: store, beforeFetch: {})
        let kOld = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        _ = store.inner.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                             kSecAttrAccount as String: "draft.key", kSecValueData as String: kOld])
        let provider = SessionKeyProvider(itemStore: store, unlock: unlock, account: "draft.key")
        #expect(try provider.metadataKey().withUnsafeBytes { Data($0) } == kOld)   // migra: grava o `.wrapped`, apaga o antigo
        _ = store.inner.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                             kSecAttrAccount as String: "draft.key", kSecValueData as String: kOld])   // a janela: os dois coexistem

        store.refusing = ["draft.key"]
        #expect(throws: SessionKeyProvider.Failure.keychainFailed(errSecInteractionNotAllowed)) { try provider.shred() }
        let other = SessionKeyProvider(itemStore: store, unlock: unlock, account: "draft.key")   // outra instância, cache frio
        #expect(try other.metadataKey().withUnsafeBytes { Data($0) } == kOld, "a falha do shred deixou a chave meio apagada")
        store.refusing = []
        try provider.shred()   // o `.wrapped` que a migração do outro reabriu: a repetição apaga os dois, e o antigo ausente é aceito
        #expect(try provider.metadataKey().withUnsafeBytes { Data($0) } != kOld, "a repetição do shred não apagou a chave")
    }

    // Mutante de operador sobrevivente (auditoria de 26/09): o shred() sem o cache.clear() seguia usando, da memória, a chave
    // triturada — o que se gravasse depois do "apagar tudo" sairia sob a chave destruída, e ela ficava viva no processo.
    @Test("shred() — a chave triturada sai também da memória: o próximo acesso gera uma chave NOVA")
    func shredDropsTheCachedKey() throws {
        let items = InMemoryKeychainItemStore()
        let drafts = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}), account: "draft.key")
        let before = try drafts.metadataKey().withUnsafeBytes { Data($0) }
        try drafts.shred()
        let after = try drafts.metadataKey().withUnsafeBytes { Data($0) }
        #expect(after != before, "o shred deixou a chave triturada no cache")
    }

    @Test("G4 r23 (KS2) — o shred apaga também o item antigo (pré-embrulho): a chave triturada não volta pela migração no acesso seguinte")
    func shredKillsTheLegacyItemToo() throws {
        let items = InMemoryKeychainItemStore()
        let oldData = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        _ = items.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                       kSecAttrAccount as String: "metadata.key", kSecValueData as String: oldData])
        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}))
        try provider.shred()
        #expect(try provider.metadataKey().withUnsafeBytes { Data($0) } != oldData, "a migração ressuscitou a chave triturada")
    }

    @Test("sessão nova (instância nova, mesmo keychain) → a MESMA chave — o grafo reabre entre boots")
    func stableAcrossSessions() throws {
        let items = InMemoryKeychainItemStore()
        let k1 = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey().withUnsafeBytes { Data($0) }
        let k2 = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey().withUnsafeBytes { Data($0) }
        #expect(k1 == k2)
    }

    @Test("falha fechada — item antigo corrompido (≠32B) na migração → erro tipado")
    func failsClosed() throws {
        let items = InMemoryKeychainItemStore()
        _ = items.add([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: Self.service,
                       kSecAttrAccount as String: "metadata.key",
                       kSecValueData as String: Data(count: 7)])
        #expect(throws: SessionKeyProvider.Failure.corruptedKey) {
            _ = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey()
        }
    }

    // MARK: - o cache entre threads (revisão completa de 25/09): a fila do backup lê a chave; a main (ida ao fundo) e a thread do
    // intent (pânico) trancam. A tranca tem de pegar mesmo com uma leitura em curso, e o cache não pode ser corrida de dados.

    @Test("§13 — a tranca pega com uma leitura em curso: a chave aberta antes do lock() não volta ao cache depois dele")
    func lockSticksDuringAnInFlightRead() throws {
        let inner = InMemoryKeychainItemStore()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: "metadata.key.wrapped")
        let provider = SessionKeyProvider(itemStore: hooked, unlock: SessionUnlock(itemStore: hooked, beforeFetch: {}))
        _ = try provider.metadataKey()   // cria e embrulha a chave
        provider.lock()
        hooked.onRead = { provider.lock() }   // a outra thread tranca no meio da leitura (aqui, na mesma, pelo gancho)
        _ = try provider.metadataKey()
        #expect(!provider.isUnlocked)
    }

    @Test("§13 — a tranca da SUK pega com uma leitura dela em curso: o próximo pedido volta ao Keychain")
    func sukLockSticksDuringAnInFlightRead() throws {
        let inner = InMemoryKeychainItemStore()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: "session.unlock")
        let suk = SessionUnlock(itemStore: hooked, beforeFetch: {})
        _ = try suk.key()   // cria a SUK
        suk.lock()
        hooked.onRead = { suk.lock() }
        _ = try suk.key()
        hooked.onRead = nil
        let before = sukReads(inner)
        _ = try suk.key()
        #expect(sukReads(inner) == before + 1)
    }

    // Revisão dos consertos (26/09): a leitura da chave pedia a SUK duas vezes — uma no começo e outra dentro do desembrulho, que
    // descartava a SUK já aberta. Um lock() entre as duas fazia a segunda reler o Keychain (no aparelho, um Face ID a mais) e
    // repor a SUK no cache depois da tranca.
    @Test("§13 — uma leitura da chave de metadados em curso usa a SUK que já abriu: não relê nem repõe a SUK depois do lock()")
    func lockDuringInFlightReadKeepsSukLocked() throws {
        let inner = InMemoryKeychainItemStore()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: "metadata.key.wrapped")
        let suk = SessionUnlock(itemStore: hooked, beforeFetch: {})
        let provider = SessionKeyProvider(itemStore: hooked, unlock: suk)
        _ = try provider.metadataKey()
        provider.lock()
        let before = sukReads(inner)
        hooked.onRead = { provider.lock() }
        _ = try provider.metadataKey()
        hooked.onRead = nil
        #expect(sukReads(inner) == before + 1, "a SUK foi relida no meio da leitura")
        _ = try suk.key()
        #expect(sukReads(inner) == before + 2, "a SUK voltou ao cache depois do lock()")
    }

    @Test("§13 — o mesmo na chave de uma gravação (dataKey): a leitura em curso não relê nem repõe a SUK depois do lock()")
    func lockDuringInFlightDataKeyKeepsSukLocked() throws {
        let inner = InMemoryKeychainItemStore()
        let minted = try SessionKeyProvider(itemStore: inner, unlock: SessionUnlock(itemStore: inner, beforeFetch: {})).mintDataKey()
        let hooked = ReadHookKeychainItemStore(inner: inner, account: SessionKeyProvider.rotatingAccount(base: "metadata.key", id: minted.id))
        let suk = SessionUnlock(itemStore: hooked, beforeFetch: {})
        let provider = SessionKeyProvider(itemStore: hooked, unlock: suk)
        let before = sukReads(inner)
        hooked.onRead = { provider.lock() }
        let key = try provider.dataKey(id: minted.id)
        hooked.onRead = nil
        #expect(key?.withUnsafeBytes { Data($0) } == minted.key.withUnsafeBytes { Data($0) })
        #expect(sukReads(inner) == before + 1, "a SUK foi relida no meio da leitura")
        _ = try suk.key()
        #expect(sukReads(inner) == before + 2, "a SUK voltou ao cache depois do lock()")
    }

    @Test("o cache das duas chaves aguenta ler e trancar de threads diferentes — sem o lock, este teste derrubava o processo (EXC_BAD_ACCESS, 25/09); com o Thread Sanitizer, confere que não sobrou corrida")
    func cacheIsSafeAcrossThreads() throws {
        let items = InMemoryKeychainItemStore()
        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}))
        let expected = try provider.metadataKey().withUnsafeBytes { Data($0) }
        DispatchQueue.concurrentPerform(iterations: 600) { i in
            if i % 3 == 0 { provider.lock() } else { _ = try? provider.metadataKey() }
        }
        #expect(try provider.metadataKey().withUnsafeBytes { Data($0) } == expected)   // a mesma chave, reaberta
    }

    // MARK: - a corrida do primeiro acesso (G4 r29, K2-1): dois acessos frios criam a `.wrapped` ao mesmo tempo

    /// O Keychain em memória em que OUTRA operação ganha a corrida: antes da PRIMEIRA chamada que muta a `.wrapped` (um `delete` ou um
    /// `add`, o que vier primeiro) o gancho grava ali a chave do vencedor, e só então a chamada passa. `duplicateOnWrappedAdd` faz o
    /// `add` da `.wrapped` devolver `errSecDuplicateItem` sem que ninguém tenha gravado nada (o vencedor que sumiu antes da releitura).
    private final class RacingKeychainItemStore: KeychainItemStore {
        let inner = InMemoryKeychainItemStore()
        var beforeFirstWrappedMutation: (() -> Void)?
        var duplicateOnWrappedAdd = false
        private func isWrapped(_ account: Any?) -> Bool { (account as? String) == "metadata.key.wrapped" }
        private func race() { let hook = beforeFirstWrappedMutation; beforeFirstWrappedMutation = nil; hook?() }
        func add(_ attributes: [String: Any]) -> OSStatus {
            if isWrapped(attributes[kSecAttrAccount as String]) {
                race()
                if duplicateOnWrappedAdd { return errSecDuplicateItem }
            }
            return inner.add(attributes)
        }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { inner.copyMatching(query, under: context) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(query, attributesToUpdate, under: context) }
        func delete(_ query: [String: Any]) -> OSStatus {
            if isWrapped(query[kSecAttrAccount as String]) { race() }
            return inner.delete(query)
        }
    }

    private func randomKey32() -> Data { SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }

    private func plantWinner(_ kW: Data, in store: RacingKeychainItemStore, unlock: SessionUnlock) throws {
        let blob = try unlock.wrap(kW, aad: SessionKeyProvider.metadataAccountBase)
        store.beforeFirstWrappedMutation = {
            _ = store.inner.add(SecretItemAttributes.addWrapped(service: SessionUnlock.service, account: "metadata.key.wrapped", data: blob))
        }
    }

    @Test("K2-1 — 1ª vez da vida: outra operação grava a `.wrapped` no meio; o perdedor devolve a chave do VENCEDOR, e quem abre depois lê a mesma")
    func firstCreationLosesTheRaceAndAdoptsTheWinnersKey() throws {
        let store = RacingKeychainItemStore()
        let unlock = SessionUnlock(itemStore: store, beforeFetch: {})
        let kW = randomKey32()
        try plantWinner(kW, in: store, unlock: unlock)

        let loser = try SessionKeyProvider(itemStore: store, unlock: unlock).metadataKey().withUnsafeBytes { Data($0) }
        #expect(loser == kW)                                                        // a chave do vencedor, não a gerada pelo perdedor
        let later = try SessionKeyProvider(itemStore: store, unlock: SessionUnlock(itemStore: store, beforeFetch: {})).metadataKey()
        #expect(later.withUnsafeBytes { Data($0) } == kW)                           // e a `.wrapped` do vencedor segue no Keychain
    }

    @Test("K2-1 — migração: outra operação grava a `.wrapped` no meio; a `.wrapped` é a verdade, e o item antigo sai do mesmo jeito")
    func migrationLosesTheRaceAndAdoptsTheWinnersKey() throws {
        let store = RacingKeychainItemStore()
        let unlock = SessionUnlock(itemStore: store, beforeFetch: {})
        _ = store.inner.add([kSecClass as String: kSecClassGenericPassword,
                             kSecAttrService as String: Self.service,
                             kSecAttrAccount as String: "metadata.key",          // o ANTIGO, com a K_old
                             kSecValueData as String: randomKey32()])
        let kW = randomKey32()   // ≠ K_old, de propósito: a `.wrapped` que já estava lá é a verdade
        try plantWinner(kW, in: store, unlock: unlock)

        let key = try SessionKeyProvider(itemStore: store, unlock: unlock).metadataKey()
        #expect(key.withUnsafeBytes { Data($0) } == kW)
        let old = store.inner.copyMatching(SecretItemAttributes.query(service: Self.service, account: "metadata.key"), under: .absent)
        #expect(old.status == errSecItemNotFound)                                   // o antigo foi apagado
        let later = try SessionKeyProvider(itemStore: store, unlock: SessionUnlock(itemStore: store, beforeFetch: {})).metadataKey()
        #expect(later.withUnsafeBytes { Data($0) } == kW)
    }

    @Test("K2-1 — o `add` da `.wrapped` dá duplicado e a releitura não acha nada: lança keychainFailed(errSecDuplicateItem), sem devolver a chave gerada")
    func duplicateWithoutAWinnerThrows() throws {
        let store = RacingKeychainItemStore()
        store.duplicateOnWrappedAdd = true
        let provider = SessionKeyProvider(itemStore: store, unlock: SessionUnlock(itemStore: store, beforeFetch: {}))
        #expect(throws: SessionKeyProvider.Failure.keychainFailed(errSecDuplicateItem)) { try provider.metadataKey() }
    }

    @Test("R14 — warmUnlock() com a SUK fria abre SÓ a SUK: o Keychain, que estava vazio, fica com `session.unlock` e mais nada (nenhum `draft.key*`: nem `.wrapped`, nem `.rot.*`)")
    func warmUnlockOpensOnlyTheSuk() throws {
        let items = InMemoryKeychainItemStore()
        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}), account: "draft.key")
        #expect(items.inventory.isEmpty, "a premissa do mundo falhou: o Keychain da SUK fria já tinha um item antes do warmUnlock")

        try provider.warmUnlock()

        // IGUALDADE com a SUK (não «nenhum draft.key*»): um `warmUnlock` de corpo vazio também não cunha `draft.key*`, e só a igualdade o reprova
        #expect(items.inventory.map(\.account) == ["session.unlock"], "o warmUnlock não abriu a SUK, ou cunhou item além dela")
        #expect(sukReads(items) == 1)   // abriu a SUK por uma leitura (a que, no aparelho, é a Face ID)
    }
}
