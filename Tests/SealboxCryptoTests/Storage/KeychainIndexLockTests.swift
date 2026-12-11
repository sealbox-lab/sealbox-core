import Testing
import Foundation
import Security
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §20.3–§20.4 — o índice de rotação e os itens `retained.*` do Keychain só se alteram sob o lock do App Group, que o
/// `KeychainEnclaveKeyStore` recebe no `init`.
@Suite("KeychainEnclaveKeyStore — o índice de rotação sob o lock do App Group (§20.3, §20.4)")
struct KeychainIndexLockTests {
    /// O Keychain em memória que registra, a cada escrita, a conta e se o lock estava na mão.
    final class ObservingItemStore: KeychainItemStore {
        static let publicAccounts: Set<String> = [KeychainEnclaveKeyStore.bundleAccount, KeychainEnclaveKeyStore.rotationIndexAccount]
        let inner = InMemoryKeychainItemStore()
        let lock: InMemoryAppGroupFileSystem
        var writes: [(account: String, locked: Bool)] = []
        /// Cada leitura de conta secreta (a que pede Face ID no aparelho) e se o lock estava na mão.
        var secretReads: [(account: String, locked: Bool)] = []
        /// As contas presentes, pelos `add` e `delete` que deram certo (o `delete` sem conta varre o serviço).
        var present: Set<String> = []
        /// Roda uma vez logo depois de o índice ser lido com o lock na mão: outra operação age no meio da seção crítica deste.
        var onLockedIndexRead: (() -> Void)?
        /// Roda uma vez na primeira leitura de segredo com o lock livre (outra operação no meio da fase 1 deste).
        var onUnlockedSecretRead: (() -> Void)?
        /// Roda uma vez logo depois de o bundle ser consultado com o lock livre (o gate barato da criação e do restore já leu).
        var onUnlockedBundleRead: (() -> Void)?
        /// O próximo `add` de conta com este prefixo devolve `errSecIO` sem gravar (a queda injetada; o padrão do `failNextUpload`).
        var failAddPrefix: String?
        func failAdd(accountPrefix: String) { failAddPrefix = accountPrefix }
        /// A próxima ESCRITA (`add` ou `update`) de conta com este prefixo devolve `errSecIO` sem gravar: a rotação parada antes do bundle
        /// (§39.8), que desde a TASK-114 (U7) grava o bundle por `update` (`updatePublic`) e o `failAdd` sozinho não para mais.
        private var failWritePrefix: String?
        func failWrite(accountPrefix: String) { failWritePrefix = accountPrefix }
        private func failsWrite(_ query: [String: Any]) -> Bool {
            guard let prefix = failWritePrefix, account(query).hasPrefix(prefix) else { return false }
            failWritePrefix = nil
            return true
        }
        /// A próxima leitura de conta com este prefixo devolve o status, sem o item (o Face ID cancelado, ou o app em segundo plano, na
        /// leitura de um segredo com controle biométrico; o status exato no aparelho é do G-face-id, §39.10).
        private var failReadPrefix: (prefix: String, status: OSStatus)?
        func failRead(accountPrefix: String, status: OSStatus) { failReadPrefix = (accountPrefix, status) }
        /// A n-ésima escrita daqui em diante (todo `add`, `update` e `delete` conta) devolve `errSecIO` sem efeito (§20.14: o índice
        /// e o bundle, que já existem, são gravados por `update`).
        private var writeCountdown: Int?
        func failWrite(at n: Int) { writeCountdown = n }
        private func injectedWriteFailure() -> Bool {
            guard let n = writeCountdown else { return false }
            if n <= 1 { writeCountdown = nil; return true }
            writeCountdown = n - 1
            return false
        }
        /// Roda uma vez logo depois de o índice ser lido com o lock livre (o leitor sem lock no meio, §20.14).
        var onUnlockedIndexRead: (() -> Void)?
        /// Roda depois de cada escrita que deu certo, com a conta (o leitor sem lock em cada janela da fase 2, §20.13b).
        var afterWrite: ((String) -> Void)?
        /// Os atos distintos (pelo número de série do passe) que as leituras de segredo carregaram (o export = uma biometria, §20.13b item 6).
        var authenticationContexts: Set<UInt64> = []
        private func wrote(_ name: String, _ status: OSStatus) {
            guard status == errSecSuccess else { return }
            afterWrite?(name)
        }
        init(lock: InMemoryAppGroupFileSystem) { self.lock = lock }
        private func account(_ query: [String: Any]) -> String { query[kSecAttrAccount as String] as? String ?? "" }
        func add(_ attributes: [String: Any]) -> OSStatus {
            if injectedWriteFailure() { return errSecIO }
            if let prefix = failAddPrefix, account(attributes).hasPrefix(prefix) {
                failAddPrefix = nil
                return errSecIO
            }
            if failsWrite(attributes) { return errSecIO }
            writes.append((account(attributes), lock.isLocked))
            let status = inner.add(attributes)
            if status == errSecSuccess { present.insert(account(attributes)) }
            wrote(account(attributes), status)
            return status
        }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
            let name = account(query)
            if !Self.publicAccounts.contains(name) {
                secretReads.append((name, lock.isLocked))
                if let serial = context.serial {   // TASK-134: o ato se reconhece pelo número de série do passe
                    authenticationContexts.insert(serial)
                }
                if !lock.isLocked, let hook = onUnlockedSecretRead {
                    onUnlockedSecretRead = nil
                    hook()
                }
                if let failure = failReadPrefix, name.hasPrefix(failure.prefix) {
                    failReadPrefix = nil
                    return (failure.status, KeychainResult(nil))
                }
            }
            let result = inner.copyMatching(query, under: context)
            if name == KeychainEnclaveKeyStore.bundleAccount, !lock.isLocked, let hook = onUnlockedBundleRead {
                onUnlockedBundleRead = nil
                hook()
            }
            // depois da leitura: quem leu tem o índice de agora, e outra operação age antes de ele gravar
            if name == KeychainEnclaveKeyStore.rotationIndexAccount, lock.isLocked, let hook = onLockedIndexRead {
                onLockedIndexRead = nil
                hook()
            }
            if name == KeychainEnclaveKeyStore.rotationIndexAccount, !lock.isLocked, let hook = onUnlockedIndexRead {
                onUnlockedIndexRead = nil
                hook()
            }
            return result
        }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
            if injectedWriteFailure() { return errSecIO }
            if failsWrite(query) { return errSecIO }
            writes.append((account(query), lock.isLocked))
            let status = inner.update(query, attributesToUpdate, under: context)
            wrote(account(query), status)
            return status
        }
        func delete(_ query: [String: Any]) -> OSStatus {
            if injectedWriteFailure() { return errSecIO }
            writes.append((account(query), lock.isLocked))
            let status = inner.delete(query)
            if status == errSecSuccess {
                if let name = query[kSecAttrAccount as String] as? String { present.remove(name) } else { present.removeAll() }
            }
            wrote(account(query), status)
            return status
        }
        var retainedAccounts: Set<String> { present.filter { $0.hasPrefix("retained.") } }
    }

    private func make(_ mode: HardwareMode = .software) throws
        -> (keyStore: KeychainEnclaveKeyStore, items: ObservingItemStore, lock: InMemoryAppGroupFileSystem) {
        let lock = InMemoryAppGroupFileSystem()
        let items = ObservingItemStore(lock: lock)
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: mode)
        return (keyStore, items, lock)
    }

    @Test("deleteOldKEMKey: apagar a retida e gravar o índice acontecem com o lock na mão")
    func deleteUnderLock() throws {
        let (keyStore, items, _) = try make()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let retained = try #require(try keyStore.retainedOldKEMKeys().first)
        let before = items.writes.count
        try keyStore.deleteOldKEMKey(retained.id)
        let writes = items.writes.dropFirst(before)
        #expect(writes.map(\.account).contains("retained.\(retained.id.uuidString)"))
        #expect(writes.map(\.account).contains(KeychainEnclaveKeyStore.rotationIndexAccount))
        #expect(!writes.isEmpty && writes.allSatisfy(\.locked))
        #expect(try keyStore.retainedOldKEMKeys().isEmpty)
    }

    @Test("deleteOldKEMKey com o lock ocupado: AppGroupLockBusy, e a retida e o índice ficam")
    func deleteBusyKeepsEverything() throws {
        let (keyStore, items, lock) = try make()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let retained = try #require(try keyStore.retainedOldKEMKeys().first)
        let before = items.writes.count
        lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { try keyStore.deleteOldKEMKey(retained.id) }
        lock.holdsLockExternally = false
        #expect(items.writes.count == before)
        #expect(try keyStore.retainedOldKEMKeys().map(\.id) == [retained.id])
    }

    private func indexAccounts(_ keyStore: KeychainEnclaveKeyStore) throws -> Set<String> {
        Set(try keyStore.retainedOldKEMKeys().map { "retained.\($0.id.uuidString)" })
    }

    /// Roda a rotação e confere as duas fases: toda leitura de segredo com o lock livre, toda escrita com ele na mão.
    private func expectTwoPhases(_ mode: HardwareMode, _ keys: Set<RotatableKey>) throws {
        let (keyStore, items, _) = try make(mode)
        let reads = items.secretReads.count, writes = items.writes.count
        _ = try AuthContextScope.run(.counted(by: AuthBook())) { grant in   // o ato do teste: passe presente, sem `LAContext`
            try keyStore.rotate(keys, certEpoch: 2, notAfter: 1_830_000_000, context: grant)
        }
        let newReads = items.secretReads.dropFirst(reads), newWrites = items.writes.dropFirst(writes)
        #expect(!newReads.isEmpty && newReads.allSatisfy { !$0.locked }, "leitura de segredo com o lock na mão: \(newReads.filter(\.locked).map(\.account))")
        #expect(!newWrites.isEmpty && newWrites.allSatisfy(\.locked), "escrita sem o lock: \(newWrites.filter { !$0.locked }.map(\.account))")
        #expect(try keyStore.currentCertEpoch() == 2)
        #expect(items.retainedAccounts == (try indexAccounts(keyStore)))
    }

    @Test("rotate (software, todas as chaves): a Face ID fora do lock, a gravação dentro dele")
    func rotateSoftwareTwoPhases() throws {
        try expectTwoPhases(.software, [.kemClassic, .kemCompact, .kemQuantum, .signClassic, .signQuantum])
    }

    @Test("rotate (hardware: kemQuantumHW, assinatura no chip, P-256 e X-Wing): a Face ID fora do lock, a gravação dentro dele")
    func rotateHardwareTwoPhases() throws {
        try expectTwoPhases(.hardware, [.kemClassic, .kemQuantum, .kemQuantumHW, .signQuantum])
    }

    @Test("rotate com o lock ocupado na fase 2: AppGroupLockBusy, nada gravado, a época não sobe")
    func rotateBusyWritesNothing() throws {
        let (keyStore, items, lock) = try make()
        let writes = items.writes.count
        lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { _ = try keyStore.rotate([.kemCompact, .kemQuantum], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        lock.holdsLockExternally = false
        #expect(items.writes.count == writes)
        #expect(try keyStore.currentCertEpoch() == 1 && keyStore.retainedOldKEMKeys().isEmpty)
    }

    @Test("a rotação no meio da purga de outra instância sobre o mesmo Keychain não deixa retida fora do índice (cenário (a) da §20.11)")
    func rotationDuringPurgeLeavesNoOrphan() throws {
        let (app, items, lock) = try make()
        let other = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                          certEpoch: 1, notAfter: 1_820_000_000)
        _ = try app.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let old = try #require(try app.retainedOldKEMKeys().first)

        var appOutcome: Result<Void, Error>?
        items.onLockedIndexRead = {
            appOutcome = Result { _ = try app.rotate([.kemCompact], certEpoch: 3, notAfter: 1_840_000_000, context: .absent) }
        }
        try other.deleteOldKEMKey(old.id)

        #expect(throws: AppGroupLockBusy.self) { try appOutcome?.get() }
        #expect(items.retainedAccounts == (try indexAccounts(app)), "retida fora do índice (ou índice sem a retida)")
        _ = try app.rotate([.kemCompact], certEpoch: try app.currentCertEpoch() + 1, notAfter: 1_840_000_000, context: .absent)
        #expect(items.retainedAccounts == (try indexAccounts(app)) && items.retainedAccounts.count == 1)
    }

    @Test("o passo do plano da rotação zera, no lugar, o material que se aposenta e o segredo novo")
    func rotationStepScrubs() {
        var step = KeychainEnclaveKeyStore.RotationStep(
            key: .kemCompact, account: "op.kemCompact.raw", retiring: Data(repeating: 7, count: 32),
            secret: Data(repeating: 9, count: 32), publicKey: .kemCompact(Curve25519.KeyAgreement.PrivateKey().publicKey))
        step.scrub()
        #expect(step.retiring?.count == 32 && step.retiring?.allSatisfy { $0 == 0 } == true)
        #expect(step.secret.count == 32 && step.secret.allSatisfy { $0 == 0 })
    }

    @Test("reissue: a raiz (Face ID) é carregada com o lock livre, e o bundle e o índice (o renewedAt, §32.2 passo 3) são gravados com ele na mão")
    func reissueTwoPhases() throws {
        let (keyStore, items, _) = try make()
        let reads = items.secretReads.count, writes = items.writes.count
        _ = try keyStore.reissueCertificate(notAfter: 1_830_000_000, context: .absent, renewedAt: 0)
        let newReads = items.secretReads.dropFirst(reads), newWrites = items.writes.dropFirst(writes)
        #expect(!newReads.isEmpty && newReads.allSatisfy { !$0.locked })
        #expect(Set(newWrites.map(\.account)) == [KeychainEnclaveKeyStore.bundleAccount, KeychainEnclaveKeyStore.rotationIndexAccount])
        #expect(newWrites.allSatisfy { $0.locked })
        #expect(try keyStore.currentBundle().notAfter == 1_830_000_000 && keyStore.renewedAt() == Date(timeIntervalSince1970: 0))
    }

    @Test("reissue com o lock ocupado: AppGroupLockBusy e o bundle não muda")
    func reissueBusyWritesNothing() throws {
        let (keyStore, items, lock) = try make()
        let writes = items.writes.count, before = try keyStore.currentBundle()
        lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { _ = try keyStore.reissueCertificate(notAfter: 1_830_000_000, context: .absent, renewedAt: 0) }
        lock.holdsLockExternally = false
        let after = try keyStore.currentBundle()
        #expect(items.writes.count == writes && after.notAfter == before.notAfter)
    }

    @Test("reissue com o bundle mudado entre as fases (outra rotação): bundleChanged, e a rotação não é desfeita")
    func reissueRefusesChangedBundle() throws {
        let (keyStore, items, lock) = try make()
        let other = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                            certEpoch: 1, notAfter: 1_820_000_000)
        items.onUnlockedSecretRead = { _ = try? other.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(throws: KeychainEnclaveKeyStoreError.bundleChanged) { _ = try keyStore.reissueCertificate(notAfter: 1_840_000_000, context: .absent, renewedAt: 0) }
        let now = try keyStore.currentBundle()
        #expect(now.certEpoch == 2 && now.notAfter == 1_830_000_000)
    }

    private func makeEmpty() -> (keyStore: KeychainEnclaveKeyStore, items: ObservingItemStore, lock: InMemoryAppGroupFileSystem) {
        let lock = InMemoryAppGroupFileSystem()
        let items = ObservingItemStore(lock: lock)
        return (KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                        certEpoch: 1, notAfter: 1_820_000_000), items, lock)
    }

    private func backupMaterial() throws -> ExportableKeyMaterial {
        let src = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                          lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try src.generateIdentity(name: "Eu", hardwareMode: .software)
        _ = try src.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        return try src.exportableForBackup(context: .absent)
    }

    @Test("generateIdentity e restoreIdentity gravam tudo com o lock na mão")
    func identityPersistenceUnderLock() throws {
        let gen = makeEmpty()
        _ = try gen.keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(!gen.items.writes.isEmpty && gen.items.writes.allSatisfy(\.locked))
        let res = makeEmpty()
        _ = try res.keyStore.restoreIdentity(from: try backupMaterial(), notAfter: 1_840_000_000, restoringData: {})
        #expect(!res.items.writes.isEmpty && res.items.writes.allSatisfy(\.locked))
        #expect(res.items.retainedAccounts == (try indexAccounts(res.keyStore)) && res.items.retainedAccounts.count == 1)
    }

    @Test("criação e restore com o lock ocupado: AppGroupLockBusy, nada gravado, e a nova tentativa sai limpa")
    func identityBusyWritesNothingAndRetries() throws {
        let gen = makeEmpty()
        gen.lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { _ = try gen.keyStore.generateIdentity(name: "Eu", hardwareMode: .software) }
        #expect(gen.items.present.isEmpty)
        gen.lock.holdsLockExternally = false
        _ = try gen.keyStore.generateIdentity(name: "Eu", hardwareMode: .software)

        let material = try backupMaterial()
        let res = makeEmpty()
        res.lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { _ = try res.keyStore.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: {}) }
        #expect(res.items.present.isEmpty)
        res.lock.holdsLockExternally = false
        _ = try res.keyStore.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: {})
    }

    @Test("criação concorrente: a identidade gravada entre o gate barato e o lock é recusada lá dentro (identityExists), e a do outro fica intacta")
    func concurrentCreationRefusedInside() throws {
        let (keyStore, items, lock) = makeEmpty()
        let other = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                            certEpoch: 1, notAfter: 1_820_000_000)
        var otherBundle: KeyBundle?
        items.onUnlockedBundleRead = { otherBundle = try? other.generateIdentity(name: "Outro", hardwareMode: .software) }
        let before = items.writes.count
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) {
            _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        }
        let written = try #require(otherBundle)
        #expect(try keyStore.currentBundle().certificate == written.certificate)
        #expect(items.writes.count > before)
    }

    @Test("restore concorrente: a identidade gravada entre o gate barato e o lock é recusada lá dentro (identityExists), e a do outro fica intacta, com os dados do restore não gravados (mutante: o guard de dentro do restore tirado)")
    func concurrentRestoreRefusedInside() throws {
        let material = try backupMaterial()
        let (keyStore, items, lock) = makeEmpty()
        let other = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                            certEpoch: 1, notAfter: 1_820_000_000)
        var otherBundle: KeyBundle?
        var presentAfterOther: Set<String> = []
        items.onUnlockedBundleRead = {
            otherBundle = try? other.generateIdentity(name: "Outro", hardwareMode: .software)
            presentAfterOther = items.present
        }
        var restoringDataRan = false
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) {
            _ = try keyStore.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: { restoringDataRan = true })
        }
        let written = try #require(otherBundle)
        #expect(try keyStore.currentBundle().certificate == written.certificate)
        #expect(!presentAfterOther.isEmpty && items.present == presentAfterOther, "o restore mexeu no Keychain da identidade do outro")
        #expect(!restoringDataRan, "o restore gravou os dados dele por cima da identidade do outro")
    }

    @Test("renameIdentity: ler e regravar o bundle acontecem com o lock na mão; ocupado ⇒ AppGroupLockBusy e o nome fica")
    func renameUnderLock() throws {
        let (keyStore, items, lock) = try make()
        let writes = items.writes.count
        try keyStore.renameIdentity(to: "Novo")
        let newWrites = items.writes.dropFirst(writes)
        #expect(!newWrites.isEmpty && newWrites.allSatisfy { $0.account == KeychainEnclaveKeyStore.bundleAccount && $0.locked })
        lock.holdsLockExternally = true
        #expect(throws: AppGroupLockBusy.self) { try keyStore.renameIdentity(to: "Outro") }
        lock.holdsLockExternally = false
        #expect(try keyStore.currentBundle().name == "Novo")
    }
}


#if DEBUG
/// A sonda da §20 (só em DEBUG): o instrumento que o teste no aparelho lê — retidas no Keychain × no índice, e a espera que
/// segura o lock na fase 2 da rotação para o cruzamento com outra instância ser provocado à mão.
@Suite("Sonda da §20 — contagem das retidas e a espera na rotação (DEBUG)")
struct LockProbeKitTests {
    @Test("a contagem separa o Keychain do índice: retida e conta op.* sem dono aparecem em unowned, a de orphans em orphans; nada é apagado")
    func countsSeparateKeychainFromIndex() throws {
        let lock = InMemoryAppGroupFileSystem()
        let items = InMemoryKeychainItemStore()
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(try keyStore.debugRetainedCounts() == .init(keychain: 0, indexed: 0, orphans: 0, unowned: 0))
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        _ = items.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                       kSecAttrAccount as String: "retained.\(UUID().uuidString)", kSecValueData as String: Data(repeating: 5, count: 32)])
        _ = items.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                       kSecAttrAccount as String: "op.kemCompact.raw.\(UUID().uuidString)", kSecValueData as String: Data(repeating: 6, count: 32)])
        #expect(try keyStore.debugRetainedCounts() == .init(keychain: 2, indexed: 1, orphans: 0, unowned: 2))
        #expect(try keyStore.debugRetainedCounts() == .init(keychain: 2, indexed: 1, orphans: 0, unowned: 2))   // ler não apaga
    }

    @Test("a espera da fase 2 é zero por padrão, e quando ligada roda com o lock na mão")
    func phaseTwoHoldRunsUnderTheLock() throws {
        let lock = InMemoryAppGroupFileSystem()
        let keyStore = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                               lock: lock, certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(keyStore.debugPhaseTwoHold.current.seconds == 0)
        var lockedDuringHold = false
        keyStore.debugPhaseTwoHold.set(0.05, onHold: { lockedDuringHold = lock.isLocked })
        let start = Date()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(lockedDuringHold)
        #expect(Date().timeIntervalSince(start) >= 0.05)
    }

    @Test("a espera ligada numa montagem não vaza para outra: a de uma instância não segura a rotação de outra (nada global)")
    func phaseTwoHoldDoesNotLeakAcrossInstances() throws {
        func make() throws -> KeychainEnclaveKeyStore {
            let ks = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                             lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
            _ = try ks.generateIdentity(name: "Eu", hardwareMode: .software)
            return ks
        }
        let a = try make(), b = try make()
        var heldInB = false
        a.debugPhaseTwoHold.set(5, onHold: { heldInB = true })   // se vazasse, a rotação de B chamaria isto e dormiria 5 s
        defer { a.debugPhaseTwoHold.set(0) }
        let start = Date()
        _ = try b.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(!heldInB)
        #expect(Date().timeIntervalSince(start) < 1)
    }
}
#endif

/// §20.13 — as sobras no Keychain da identidade, sem listar: o índice antes da retida na rotação, e o bundle como marco de
/// commit na criação e no restore (o K2 da revisão do projeto).
@Suite("KeychainEnclaveKeyStore — sobras no Keychain da identidade sem listar (§20.13)")
struct KeychainLeftoverTests {
    typealias Observing = KeychainIndexLockTests.ObservingItemStore

    private func make(generate: Bool = true) throws -> (keyStore: KeychainEnclaveKeyStore, items: Observing) {
        let lock = InMemoryAppGroupFileSystem()
        let items = Observing(lock: lock)
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        if generate { _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software) }
        return (keyStore, items)
    }

    private func backupMaterial() throws -> ExportableKeyMaterial {
        let src = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                          lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try src.generateIdentity(name: "Eu", hardwareMode: .software)
        _ = try src.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        return try src.exportableForBackup(context: .absent)
    }

    @Test("rotação: o índice com as entradas novas é gravado antes de qualquer item retained.*")
    func rotationWritesIndexBeforeRetained() throws {
        let (keyStore, items) = try make()
        let before = items.writes.count
        _ = try keyStore.rotate([.kemCompact, .kemQuantum], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let names = items.writes.dropFirst(before).map(\.account)
        let firstRetained = try #require(names.firstIndex { $0.hasPrefix("retained.") })
        let firstIndex = try #require(names.firstIndex(of: KeychainEnclaveKeyStore.rotationIndexAccount))
        #expect(firstIndex < firstRetained, "um item retained.* foi gravado antes do índice: \(names)")
    }

    @Test("queda entre o índice e a retida: fica a entrada sem item, a corrente ainda abre a época antiga, e o apagamento pelo nome a tira")
    func crashBetweenIndexAndRetained() throws {
        let (keyStore, items) = try make()
        var sender = try HPKE.Sender(recipientKey: try keyStore.currentBundle().kemCompact, ciphersuite: HPKEParameters.ciphersuite(for: .compact),
                                     info: Data("i".utf8))   // selada para a pública da época antiga, antes da rotação que cai
        let ct = try sender.seal(Data("m".utf8), authenticating: Data())
        items.failAdd(accountPrefix: "retained.")
        #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        let entries = try keyStore.retainedOldKEMKeys()
        #expect(entries.count == 1, "a entrada da retida não estava no índice antes do item")
        #expect(items.retainedAccounts.isEmpty)
        #expect(try keyStore.hpkeOperations(forMode: .compact, atEpoch: 1).open(ciphersuite: HPKEParameters.ciphersuite(for: .compact), encapsulatedKey: sender.encapsulatedKey,
                                                                                ciphertext: ct, info: Data("i".utf8), authenticating: Data()) == Data("m".utf8))   // a corrente cobre a época antiga
        let id = try #require(entries.first?.id)
        try keyStore.deleteOldKEMKey(id)                                   // o item ausente não é erro
        #expect(try keyStore.retainedOldKEMKeys().isEmpty)
    }

    @Test("criação e restore: o bundle é a última escrita (o marco de commit)")
    func bundleIsTheLastWrite() throws {
        let gen = try make(generate: false)
        _ = try gen.keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(gen.items.writes.last?.account == KeychainEnclaveKeyStore.bundleAccount)
        let res = try make(generate: false)
        _ = try res.keyStore.restoreIdentity(from: try backupMaterial(), notAfter: 1_840_000_000, restoringData: {})
        #expect(res.items.writes.last?.account == KeychainEnclaveKeyStore.bundleAccount)
    }

    @Test("K2 — com sobra de uma tentativa anterior no serviço (segredos sem bundle), a criação e o restore terminam")
    func leftoverDoesNotBlockCreation() throws {
        for restore in [false, true] {
            let (keyStore, items) = try make(generate: false)
            _ = items.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                           kSecAttrAccount as String: "root.mldsa.seed", kSecValueData as String: Data(repeating: 1, count: 32)])
            if restore {
                _ = try keyStore.restoreIdentity(from: try backupMaterial(), notAfter: 1_840_000_000, restoringData: {})
            } else {
                _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
            }
            _ = try keyStore.currentBundle()
        }
    }

    @Test("K2 — falha no meio da persistência não deixa item nenhum no serviço, e a nova tentativa sai limpa")
    func failureMidPersistenceLeavesNothing() throws {
        let (keyStore, items) = try make(generate: false)
        items.failAdd(accountPrefix: "op.kemCompact")
        #expect(throws: (any Error).self) { _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software) }
        #expect(items.present.isEmpty, "sobrou no serviço: \(items.present)")
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        _ = try keyStore.currentBundle()
    }
}
