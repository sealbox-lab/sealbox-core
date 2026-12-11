import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §58 — a recolha do que uma criação ou um restore que não terminou deixou no serviço da identidade (o A1 da queda). Sem o bundle,
/// o marco de commit (§20.13 item 2), tudo no serviço é sobra e sai; com o bundle, nada, e o lock nem é pego. Sob o lock, a guarda
/// estrita decide de novo: só o `errSecItemNotFound` da consulta do bundle apaga.
@Suite("KeychainEnclaveKeyStore — a recolha das sementes de uma criação que não terminou (§58, K1–K7)")
struct UncommittedIdentitySweepTests {
    private typealias ObservingItemStore = KeychainIndexLockTests.ObservingItemStore

    private func keyStore(_ items: any KeychainItemStore, lock: InMemoryAppGroupFileSystem) -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                certEpoch: 1, notAfter: 1_820_000_000)
    }

    /// Os itens do serviço da identidade, guardados inclusive (o inventário não passa pelo `copyMatching`).
    private func identityItems(_ keychain: InMemoryKeychainItemStore) -> [InMemoryKeychainItemStore.InventoryEntry] {
        keychain.inventory.filter { $0.service == KeychainEnclaveKeyStore.service }
    }

    /// Sementes de uma criação que caiu antes do bundle: segredos no serviço da identidade, sem o bundle.
    private func plantSeeds(_ items: any KeychainItemStore) throws {
        for account in ["root.ed.seed", "root.mldsa.seed", "op.kemCompact.raw"] {
            let status = items.add(try SecretItemAttributes.add(service: KeychainEnclaveKeyStore.service, account: account,
                                                                data: Data(repeating: 7, count: 32)))
            try #require(status == errSecSuccess)
        }
    }

    @Test("K1 — a morte em cada tick da criação, nos dois modos: sem bundle a recolha esvazia o serviço; com bundle não muda nada; nenhuma consulta que pediria Face ID (mutantes M1: corpo vazio; M3: apagar sem a guarda)",
          .timeLimit(.minutes(1)))
    func deathAtEveryCreationTick() throws {
        for mode in [HardwareMode.software, .hardware] {
            var seedsWithoutBundle = 0
            var n = 1
            while true {
                let keychain = InMemoryKeychainItemStore()
                let lock = InMemoryAppGroupFileSystem()
                let clock = DeathClock(deathAt: n)
                _ = try? keyStore(MortalKeychainItemStore(inner: keychain, clock: clock), lock: lock)
                    .generateIdentity(name: "Ana", hardwareMode: mode)
                let completed = !clock.isDead
                let before = identityItems(keychain)
                let hasBundle = before.contains { $0.account == KeychainEnclaveKeyStore.bundleAccount }
                if !hasBundle && !before.isEmpty { seedsWithoutBundle += 1 }
                let prompts = keychain.wouldPrompt
                let sweeper = keyStore(keychain, lock: lock)
                try sweeper.sweepUncommittedIdentity()
                if hasBundle {
                    #expect(identityItems(keychain) == before, "\(mode), n = \(n): a recolha mexeu numa identidade com bundle")
                    #expect((try? sweeper.currentBundle()) != nil, "\(mode), n = \(n): o bundle não se lê depois da recolha")
                } else {
                    #expect(identityItems(keychain).isEmpty, "\(mode), n = \(n): sobrou no serviço \(identityItems(keychain).map(\.account))")
                }
                #expect(keychain.wouldPrompt == prompts, "\(mode), n = \(n): a recolha fez uma consulta que pediria Face ID")
                if completed { break }
                n += 1
                try #require(n < 100, "\(mode): a criação não completou em 100 ticks")
            }
            #expect(seedsWithoutBundle > 0, "\(mode): nenhum tick deixou segredo sem bundle (o teste seria vazio)")
        }
    }

    @Test("K2 — a identidade inteira, depois de uma rotação, fica: o inventário não muda e a recolha não lança (mutante M3: apagar sem a guarda)",
          .timeLimit(.minutes(1)))
    func committedIdentityAfterRotationStays() throws {
        let keychain = InMemoryKeychainItemStore()
        let ks = keyStore(keychain, lock: InMemoryAppGroupFileSystem())
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        _ = try ks.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let before = identityItems(keychain)
        try ks.sweepUncommittedIdentity()
        #expect(identityItems(keychain) == before)
    }

    @Test("K3 — o status inesperado (-25308) na consulta do bundle falha fechado, sem apagar: com sementes sem bundle e com a identidade inteira (mutante M4: todo não-sucesso como ausência)",
          .timeLimit(.minutes(1)))
    func unexpectedStatusFailsClosed() throws {
        // (a) sementes sem bundle
        let seeded = InMemoryKeychainItemStore()
        try plantSeeds(seeded)
        let seededHook = ReadHookKeychainItemStore(inner: seeded, account: KeychainEnclaveKeyStore.bundleAccount)
        seededHook.failWith = errSecInteractionNotAllowed
        let seedsBefore = identityItems(seeded)
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecInteractionNotAllowed)) {
            try keyStore(seededHook, lock: InMemoryAppGroupFileSystem()).sweepUncommittedIdentity()
        }
        #expect(identityItems(seeded) == seedsBefore, "apagou as sementes com o status inesperado")
        // (b) a identidade inteira
        let whole = InMemoryKeychainItemStore()
        let lock = InMemoryAppGroupFileSystem()
        _ = try keyStore(whole, lock: lock).generateIdentity(name: "Ana", hardwareMode: .software)
        let wholeHook = ReadHookKeychainItemStore(inner: whole, account: KeychainEnclaveKeyStore.bundleAccount)
        wholeHook.failWith = errSecInteractionNotAllowed
        let wholeBefore = identityItems(whole)
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecInteractionNotAllowed)) {
            try keyStore(wholeHook, lock: lock).sweepUncommittedIdentity()
        }
        #expect(identityItems(whole) == wholeBefore, "apagou a identidade com o status inesperado")
    }

    @Test("K4 — a corrida: a identidade gravada por outro entre o portão barato e o lock fica, bundle e segredos (mutante M5: só o portão barato, sem a guarda de dentro do lock)",
          .timeLimit(.minutes(1)))
    func identityCreatedBetweenGateAndLockStays() throws {
        let lock = InMemoryAppGroupFileSystem()
        let items = ObservingItemStore(lock: lock)
        let other = keyStore(items, lock: lock)
        var afterOther: [InMemoryKeychainItemStore.InventoryEntry] = []
        items.onUnlockedBundleRead = {
            _ = try? other.generateIdentity(name: "Outro", hardwareMode: .software)
            afterOther = self.identityItems(items.inner)
        }
        try keyStore(items, lock: lock).sweepUncommittedIdentity()
        #expect(afterOther.contains { $0.account == KeychainEnclaveKeyStore.bundleAccount }, "o gancho não criou a identidade (o teste seria vazio)")
        #expect(identityItems(items.inner) == afterOther, "a recolha apagou a identidade gravada no meio")
        #expect((try? other.currentBundle()) != nil)
    }

    @Test("K5 — o apagar do serviço acontece com o lock na mão; com o lock ocupado, lança AppGroupLockBusy e nada sai (mutante M6: o apagar fora do withExclusiveLock)",
          .timeLimit(.minutes(1)))
    func deleteUnderLockAndBusyDeletesNothing() throws {
        // (a) sob o lock
        let lock = InMemoryAppGroupFileSystem()
        let items = ObservingItemStore(lock: lock)
        try plantSeeds(items)
        let before = items.writes.count
        try keyStore(items, lock: lock).sweepUncommittedIdentity()
        let writes = items.writes.dropFirst(before)
        #expect(writes.map(\.account) == [""], "a recolha não fez exatamente o apagar do serviço: \(writes.map(\.account))")
        #expect(writes.allSatisfy { $0.locked }, "apagou fora do lock")
        #expect(identityItems(items.inner).isEmpty)
        // (b) ocupado
        let busyLock = InMemoryAppGroupFileSystem()
        let keychain = InMemoryKeychainItemStore()
        try plantSeeds(keychain)
        let seeds = identityItems(keychain)
        busyLock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { try keyStore(keychain, lock: busyLock).sweepUncommittedIdentity() }
        #expect(identityItems(keychain) == seeds, "apagou com o lock ocupado")
    }

    @Test("K6 — o apagar recusado pelo Keychain sobe tipado (mutante M7: try? no apagar)", .timeLimit(.minutes(1)))
    func refusedDeleteThrowsTyped() throws {
        let lock = InMemoryAppGroupFileSystem()
        let items = ObservingItemStore(lock: lock)
        try plantSeeds(items)
        items.failWrite(at: 1)   // o apagar do serviço é a primeira escrita da recolha
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecIO)) {
            try keyStore(items, lock: lock).sweepUncommittedIdentity()
        }
    }

    @Test("K7 — o custo: com o bundle, o lock não é pego (com ele ocupado por fora, a recolha não lança) (mutante M8: sem o portão barato)",
          .timeLimit(.minutes(1)))
    func committedIdentitySkipsTheLock() throws {
        let keychain = InMemoryKeychainItemStore()
        let lock = InMemoryAppGroupFileSystem()
        let ks = keyStore(keychain, lock: lock)
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        let before = identityItems(keychain)
        lock.holdsLockExternally = true
        try ks.sweepUncommittedIdentity()
        #expect(identityItems(keychain) == before)
    }
}
