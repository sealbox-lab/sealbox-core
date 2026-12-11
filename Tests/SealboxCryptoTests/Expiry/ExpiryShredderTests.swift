import Testing
import Foundation
import CryptoKit
import Security
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §22.1/§22.8 — o passo de destruição sem a SUK: DG1 comportamental (apaga o rascunho vencido e o
/// `previous` órfão, e deixa os não vencidos; a KEM retida não é dele, §22.14.3), sob o lock do App Group (reentrante, uma aquisição — o `LockObservingAppGroupFileSystem`
/// prova), e nunca toca a SUK (DG2 comportamental: um Keychain que registra toda leitura da conta dela).
@Suite("ExpiryShredder — o passo de destruição sem SUK (§22.1)")
struct ExpiryShredderTests {
    static let day: TimeInterval = 86_400
    let base = Date(timeIntervalSince1970: 1_000_000)

    /// O relógio compartilhado (uma célula mutável): os colaboradores capturam esta referência, e o teste avança `cell.now`
    /// entre as gravações — o mesmo padrão de outras suítes com relógio injetado, só que aqui o relógio MUDA no meio do teste.
    final class Clock: @unchecked Sendable {
        var now: Date
        init(_ now: Date) { self.now = now }
    }

    /// Conta toda leitura da conta da SUK (`session.unlock`) — o que o passo NUNCA deve fazer (DG2). A montagem normal (mintar
    /// chaves para escrever os cenários) toca a SUK; só o que acontece DEPOIS de `armed = true` conta.
    final class SUKReadCounter {
        var armed = false
        var count = 0
        func hook() { if armed { count += 1 } }
    }

    struct World {
        let clock: Clock
        let counter: SUKReadCounter
        let lock: ReentrantLockingFileSystem
        let observed: LockObservingAppGroupFileSystem
        /// O dublê da leitura velha uma vez (G4 N-KR1), entre o lock reentrante e o observador — só com `staleReads: true`.
        let stale: StaleReadOnceAppGroupFileSystem?
        let keyStore: KeychainEnclaveKeyStore
        /// Com o tipo concreto: o T7 e o T8 apontam `account`, `onDelete` e `failDeleteWith` nele (órfão rotativo, §3.5).
        let metadataItems: ReadHookKeychainItemStore
        /// O Keychain dos rascunhos (e da identidade), com o gancho de apagar: a ordem entre a chave e o arquivo (§22.8).
        let draftItems: ReadHookKeychainItemStore
        let metadataProvider: SessionKeyProvider
        let draftProvider: SessionKeyProvider
        let metadataStore: AppGroupStore
        let draftStore: AppGroupStore
        /// TASK-67 (§9, Mundo S): o D — com `draftDomain`, a 2.ª `ReentrantLockingFileSystem` sobre o `SeparateLockAppGroupFileSystem` (os mesmos arquivos, outro lock); sem ele,
        /// o próprio `lock` (a mesma instância para os dois domínios, como os testes de antes).
        let draftLock: ReentrantLockingFileSystem
        /// Só com `draftDomain`: o 2.º domínio, com o ocupado ligável (R31).
        let separate: SeparateLockAppGroupFileSystem?
        let expiry: ExpiryShredder
        /// Os dublês de DENTRO, os que sobrevivem à morte: o «processo novo» do §4.1 se monta sobre eles, sem as portas mortais (`reusing:`).
        let inner: Inner
        /// Só com `faulty: true`: o dublê que falha, por baixo do lock (§8.3).
        let faulty: FaultyAppGroupFileSystem?
    }

    struct Inner {
        let metadata: InMemoryKeychainItemStore
        let draft: InMemoryKeychainItemStore
        let files: InMemoryAppGroupFileSystem
    }

    /// Dois Keychains (o P2 da §22.1b: metadados e rascunhos não coincidem, de propósito) e um sistema de arquivos reentrante
    /// só (a mesma instância para files/draftFiles, como a fábrica faz quando não separa os rascunhos).
    /// Variantes do órfão rotativo (spec A, §8.1–§8.3; o padrão de cada uma deixa o mundo de hoje como está): `death` põe as portas mortais sobre os
    /// dublês (o MESMO `DeathClock` no Keychain e no arquivo; `leavesTemporary` deixa o temporário que a morte no `write` deixaria); `singleKeychain` é
    /// a forma de produção (UM Keychain, UM gancho de leitura e UMA `SessionUnlock` para os dois provedores, com o gancho da SUK vazio); `faulty` põe o
    /// `FaultyAppGroupFileSystem` por baixo do lock; `sweepOnWrite` liga o gancho da gravação (`beforeRotatingWrite`) no `metadataStore`, como o grafo; `reusing` monta o «processo novo» sobre os dublês de dentro de outro mundo.
    /// `draftDomain` (TASK-67, §9) é o Mundo S: o 2.º domínio de lock (D) sobre os mesmos arquivos, o `draftFiles` do passo e o `draftStore` sobre ele, e o
    /// gancho da gravação dos rascunhos ligado no `draftStore` (o coletor da base `draft.key`, CRU, como o do `metadataStore`).
    private func makeWorld(now start: Date, windowConfig: Data? = nil, staleReads: Bool = false, death: DeathClock? = nil,
                           leavesTemporary: Bool = false, singleKeychain: Bool = false, faulty useFaulty: Bool = false,
                           sweepOnWrite: Bool = false, draftDomain: Bool = false, reusing: Inner? = nil) -> World {
        let clock = Clock(start)
        let counter = SUKReadCounter()
        let metadataItems = reusing?.metadata ?? InMemoryKeychainItemStore(clock: { clock.now })
        let draftItems = reusing?.draft ?? (singleKeychain ? metadataItems : InMemoryKeychainItemStore(clock: { clock.now }))
        let single = draftItems === metadataItems
        func port(_ items: InMemoryKeychainItemStore) -> any KeychainItemStore {
            if let death { return MortalKeychainItemStore(inner: items, clock: death) }
            return items
        }
        let metadataPort = port(metadataItems)
        let draftPort = single ? metadataPort : port(draftItems)
        let metadataHook = ReadHookKeychainItemStore(inner: metadataPort, account: "session.unlock")
        metadataHook.onRead = counter.hook
        let draftHook = single ? metadataHook : ReadHookKeychainItemStore(inner: draftPort, account: "session.unlock")
        draftHook.onRead = counter.hook

        let observedFS = LockObservingAppGroupFileSystem(inner: reusing?.files ?? InMemoryAppGroupFileSystem())
        let stale = staleReads ? StaleReadOnceAppGroupFileSystem(inner: observedFS) : nil
        let faulty = useFaulty ? FaultyAppGroupFileSystem(inner: observedFS.inner) : nil
        var below: any AppGroupFileSystem = observedFS
        if let stale { below = stale }
        if let faulty { below = faulty }
        if let death, faulty == nil {
            let mortal = MortalAppGroupFileSystem(inner: below, clock: death)
            below = leavesTemporary ? TemporaryLeavingFiles(mortal: mortal, plain: observedFS.inner) : mortal
        }
        let lock = ReentrantLockingFileSystem(inner: below)
        let separate = draftDomain ? SeparateLockAppGroupFileSystem(inner: below) : nil
        let draftLock = separate.map { ReentrantLockingFileSystem(inner: $0) } ?? lock
        if let windowConfig { try? lock.write(windowConfig, to: "config.retention.window") }

        let keyStore = KeychainEnclaveKeyStore(itemStore: draftHook, keyFactory: SoftwareOperationKeyFactory(),
                                               lock: lock, certEpoch: 1, notAfter: 2_000_000_000)
        let metadataUnlock = SessionUnlock(itemStore: metadataHook, beforeFetch: {})
        let metadataProvider = SessionKeyProvider(itemStore: metadataHook, unlock: metadataUnlock)
        let draftProvider = SessionKeyProvider(itemStore: draftHook,
                                               unlock: single ? metadataUnlock : SessionUnlock(itemStore: draftHook, beforeFetch: {}),
                                               account: SessionKeyProvider.draftAccountBase)
        let metadataKeychain = KeychainAttributeStore(store: metadataHook)   // uma instância: o ExpiryShredder e o gancho da gravação a usam, como o grafo
        let draftKeychain = KeychainAttributeStore(store: draftHook)
        let expiry = ExpiryShredder(files: lock, draftFiles: draftLock,
                                    metadataKeychain: metadataKeychain,
                                    draftKeychain: draftKeychain,
                                    retentionWindowDays: { KeyRotation.retentionWindow(from: lock.readConfig(KeyRotation.retentionWindowConfig)) })
        let metadataStore = AppGroupStore(fileSystem: lock, sessionKey: metadataProvider,
                                          beforeRotatingWrite: sweepOnWrite ? sweepHook(expiry, files: lock, keychain: metadataKeychain) : nil)
        let draftStore = AppGroupStore(fileSystem: draftLock, sessionKey: draftProvider,
                                       beforeRotatingWrite: draftDomain ? sweepHook(expiry, base: SessionKeyProvider.draftAccountBase, files: draftLock, keychain: draftKeychain) : nil)
        return World(clock: clock, counter: counter, lock: lock, observed: observedFS, stale: stale, keyStore: keyStore,
                    metadataItems: metadataHook, draftItems: draftHook, metadataProvider: metadataProvider, draftProvider: draftProvider,
                    metadataStore: metadataStore, draftStore: draftStore, draftLock: draftLock, separate: separate, expiry: expiry,
                    inner: Inner(metadata: metadataItems, draft: draftItems, files: observedFS.inner), faulty: faulty)
    }

    /// O gancho da gravação como o grafo o monta (`SealboxGraph`), CRU: o coletor da base de metadados e nada mais, sem a tradução para o erro público, que é do
    /// fecho do grafo (T20, caso 2). Os arquivos e o Keychain entram por parâmetro: os testes da recusa passam um Keychain que falha ou que mente.
    private func sweepHook(_ expiry: ExpiryShredder, base accountBase: String = SessionKeyProvider.metadataAccountBase,
                           files: any ExpiryFiles, keychain: any ExpiryKeychain) -> () throws -> Void {
        { try expiry.collectUncitedKeys(base: accountBase, in: files, keychain: keychain) }
    }

    /// §4.1 — o temporário no modelo: a gravação que a morte recusa deixa os mesmos bytes sob o nome do temporário (`<arquivo>.sb-…`, o que o simulador
    /// mediu: «morreu depois de escrever o temporário e antes do `renameat`»). Fica FORA do `MortalAppGroupFileSystem`; o resto repassa.
    private final class TemporaryLeavingFiles: AppGroupFileSystem, @unchecked Sendable {
        let mortal: MortalAppGroupFileSystem
        let plain: InMemoryAppGroupFileSystem
        init(mortal: MortalAppGroupFileSystem, plain: InMemoryAppGroupFileSystem) { self.mortal = mortal; self.plain = plain }
        func read(_ filename: String) -> Data? { mortal.read(filename) }
        func write(_ data: Data, to filename: String) throws {
            do { try mortal.write(data, to: filename) }
            catch let died as DeathClock.ProcessDied {
                try? plain.write(data, to: filename + ".sb-1ebcf410-ElcUuj")
                throw died
            }
        }
        func delete(_ filename: String) throws { try mortal.delete(filename) }
        func deleteReporting(_ filename: String) throws { try mortal.deleteReporting(filename) }
        func rootFilenames() throws -> [String] { try mortal.rootFilenames() }
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try mortal.withExclusiveLock(body) }
    }

    /// Simula a queda entre gravar o blob novo e aposentar a chave anterior (M5, §22.1): minta uma chave nova, grava o
    /// envelope com `previous` apontando para a anterior, mas NÃO chama `retireDataKey` — a anterior fica viva, como uma
    /// queda deixaria (`writeRotatingBlob` normal já aposenta na hora; aqui o teste força o resíduo à mão).
    private func writeWithOrphanedPrevious(_ store: AppGroupStore, provider: SessionKeyProvider, lock: ReentrantLockingFileSystem,
                                           name: String, previous: Data, plaintext: Data) throws {
        let minted = try provider.mintDataKey()
        let box = try AES.GCM.seal(plaintext, using: minted.key, authenticating: Data(name.utf8) + minted.id)
        guard let combined = box.combined else { throw CocoaError(.fileWriteUnknown) }
        var envelope = Data([AppGroupStore.rotatingVersion])
        envelope.append(minted.id)
        envelope.append(previous)
        envelope.append(combined)
        try lock.write(envelope, to: "blob.\(name)")
    }

    private func firstWrittenID(_ lock: ReentrantLockingFileSystem, name: String) throws -> Data {
        let onDisk = try #require(lock.read("blob.\(name)"))
        return try #require(AppGroupStore.rotatingHeader(onDisk)).id
    }

    /// DG1 — sem janela configurada: o rascunho NÃO é tocado por idade ("só com a janela ligada", item 1); a chave anterior órfã de um blob rotativo se
    /// recolhe SEMPRE (item 3); e nada disso lê a conta da SUK (DG2) — nem a de metadados, nem a de rascunhos.
    @Test("sem janela: rascunho intocado por idade; a chave anterior órfã some; a SUK nunca é lida pelo passo")
    func withoutWindowPurgesRetainedAndOrphanedPrevious() throws {
        let world = makeWorld(now: base)

        // O «Retained» do nome da função ficou de antes da §22.14.3. A KEM retida não é deste teste (nenhuma nasce aqui): o passo não a trata (ela sai pela purga do `startSession` e pelo portão da decifra).
        _ = try world.keyStore.generateIdentity(name: "Ana", hardwareMode: .software)

        // Um rascunho: uma gravação só, sem janela — o passo não deve tocá-lo por idade.
        world.clock.now = base
        let draftName = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: draftName, plaintext: Data("conteúdo".utf8))

        // A chave anterior órfã (M5): "session.state" gravado, depois REESCRITO simulando uma queda (a anterior não foi
        // aposentada — só o passo, sem SUK, a recolhe).
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        let previousID = try firstWrittenID(world.lock, name: "session.state")
        try writeWithOrphanedPrevious(world.metadataStore, provider: world.metadataProvider, lock: world.lock,
                                     name: "session.state", previous: previousID, plaintext: Data("v2".utf8))

        // A chave anterior existe ANTES do passo rodar (a montagem forjou a queda; `readRotatingBlob` NUNCA foi chamado ainda —
        // ele mesmo já recolhe a anterior na leitura normal, e o teste tem de medir o que o PASSO faz, não o que a leitura faria).
        func previousKeyExists() -> Bool {
            world.metadataItems.copyMatching(SecretItemAttributes.query(
                service: SessionUnlock.service,
                account: SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: previousID)), under: .absent).status == errSecSuccess
        }
        #expect(previousKeyExists())

        // Da aqui em diante, qualquer leitura da conta da SUK conta (DG2) — a montagem acima já a tocou legitimamente.
        world.counter.armed = true
        world.clock.now = base + 31 * Self.day
        try world.expiry.run(now: world.clock.now)

        // A chave anterior órfã morreu — MEDIDO ANTES de qualquer leitura normal (que também a recolheria, mascarando o passo).
        #expect(!previousKeyExists())

        // O passo nunca leu a conta da SUK, em nenhum dos dois Keychains.
        #expect(world.counter.count == 0)

        // Só agora as leituras normais (que tocam a SUK, fora da medição do passo): o rascunho sobrevive (sem janela, o item 1
        // não roda), e a versão corrente de session.state continua abrindo.
        #expect(try world.draftStore.readRotatingBlob(named: draftName) == Data("conteúdo".utf8))
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v2".utf8))
    }

    /// A1 — com a janela ligada (1 dia), o rascunho vencido some (a chave, depois o arquivo); o recente, não vencido, fica.
    @Test("com janela: o rascunho vencido some (chave antes do arquivo); o recente fica")
    func withWindowPurgesExpiredDraftOnly() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia

        world.clock.now = base
        let oldDraft = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: oldDraft, plaintext: Data("velho".utf8))

        world.clock.now = base + 20 * 3_600   // 20h depois — ainda dentro do dia, no momento em que checarmos
        let recentDraft = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: recentDraft, plaintext: Data("recente".utf8))

        world.clock.now = base + 36 * 3_600   // 36h: o velho tem 36h (>1 dia); o recente, 16h (<1 dia)
        try world.expiry.run(now: world.clock.now)

        #expect(try world.draftStore.readRotatingBlob(named: oldDraft) == nil)   // o arquivo e a chave sumiram
        #expect(try world.draftStore.readRotatingBlob(named: recentDraft) == Data("recente".utf8))
    }

    /// O limite exato da janela do A1: a idade é a da chave atual do rascunho, que nasce a cada gravação.
    @Test("com janela de 1 dia: o rascunho fica com 86.400 s cravados desde a gravação e sai (arquivo e chave) com 86.401 s (mutante: o `>` do A1 virar `>=`)")
    func draftExpiresOnlyAfterTheExactWindow() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        try world.draftStore.writeRotatingBlob(named: Self.draftBlob, plaintext: Data("rascunho".utf8))
        let account: String = try liveDraftAccount(world, Self.draftBlob)

        world.clock.now = base + 86_400
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world) == [account], "a chave saiu na janela exata")
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8), "o rascunho saiu na janela exata")

        world.clock.now = base + 86_401
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world).isEmpty, "a chave ficou depois da janela")
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") == nil, "o arquivo ficou depois da janela")
    }

    /// O mesmo limite na janela de 7 dias, contado da criação da chave atual no Keychain. Bugs plantados, um por vez: o `>` do A1 virar `>=` ⇒ `✘` nos 7 dias cravados; a conta
    /// em dias arredondados para cima, ou a janela fixa em 1 dia ⇒ `✘` um segundo antes.
    @Test("com janela de 7 dias: o rascunho fica um segundo antes dos 7 dias da criação da chave e com eles cravados, e sai (arquivo e chave) um segundo depois")
    func draftExpiresOnlyAfterTheExactSevenDayWindow() throws {
        let world = makeWorld(now: base, windowConfig: Data([7]))
        try world.draftStore.writeRotatingBlob(named: Self.draftBlob, plaintext: Data("rascunho".utf8))
        let account: String = try liveDraftAccount(world, Self.draftBlob)

        for kept: TimeInterval in [7 * Self.day - 1, 7 * Self.day] {
            world.clock.now = base + kept
            try world.expiry.run(now: world.clock.now)
            #expect(draftRots(world) == [account], "a chave saiu com \(kept) s")
            #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8), "o rascunho saiu com \(kept) s")
        }

        world.clock.now = base + 7 * Self.day + 1
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world).isEmpty, "a chave ficou depois da janela")
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") == nil, "o arquivo ficou depois da janela")
    }

    /// C2c-4 (a) (G4 r26) — a janela vence só RASCUNHO: os outros blobs rotativos que o passo enxerga (o estado da sessão, o índice dos
    /// rascunhos) com a chave mais velha que a janela ficam. Sem a guarda `isDraft`, o passo apagaria o índice (a lista inteira de
    /// rascunhos some) e o estado da sessão pela idade da chave.
    @Test("C2c-4 (G4 r26) — com janela: o session.state e o drafts.index com a chave mais velha que ela ficam (a janela vence só rascunho)")
    func withWindowLeavesTheNonDraftRotatingBlobs() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("sessão".utf8))
        try world.draftStore.writeRotatingBlob(named: "drafts.index", plaintext: Data("índice".utf8))

        world.clock.now = base + 36 * 3_600   // 36h: as duas chaves têm mais que a janela
        try world.expiry.run(now: world.clock.now)

        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("sessão".utf8),
                "o passo do prazo apagou o estado da sessão pela idade da chave")
        #expect(try world.draftStore.readRotatingBlob(named: "drafts.index") == Data("índice".utf8),
                "o passo do prazo apagou o índice dos rascunhos pela idade da chave")
    }

    /// A régua de que tudo o que o passo grava/apaga acontece com o lock do App Group na mão (§22.7, §20.6): nenhuma
    /// biometria dentro dele, e nenhuma escrita fora — o `LockObservingAppGroupFileSystem` registra `isLocked` a cada uma.
    @Test("sob o lock: toda escrita e todo apagar do passo aconteceu com o lock do App Group na mão")
    func everyMutationHappensUnderTheLock() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))

        world.clock.now = base
        let draftName = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: draftName, plaintext: Data("x".utf8))
        _ = try world.keyStore.generateIdentity(name: "Ana", hardwareMode: .software)
        _ = try world.keyStore.rotate([.kemQuantum], certEpoch: 2, notAfter: 2_000_000_000, context: .absent)

        let writesBefore = world.observed.writes.count
        let deletesBefore = world.observed.deletes.count
        world.clock.now = base + 32 * Self.day
        try world.expiry.run(now: world.clock.now)

        let newDeletes = world.observed.deletes.dropFirst(deletesBefore)
        let newWrites = world.observed.writes.dropFirst(writesBefore)
        #expect(!newDeletes.isEmpty)   // o rascunho vencido apagou algo
        #expect(newDeletes.allSatisfy { $0.locked })
        #expect(newWrites.allSatisfy { $0.locked })
    }

    /// O predicado pela listagem de verdade (§22.8): um `blob.rotation.state` com o cabeçalho de uma gravação rotativa (o
    /// primeiro byte `0x02` e a chave anterior viva no Keychain) não é tocado — o passo reconhece o rotativo pelo NOME do
    /// arquivo, nunca pelo cabeçalho. Órfão rotativo (spec A, §3.5): nenhum blob reconhecido por nome cita as duas chaves dele, então o recolhimento
    /// (M6) as apaga, a anterior e a atual; o ARQUIVO segue intacto. A conta da `id` do cabeçalho entra na asserção: um M6 que lesse o cabeçalho do
    /// `rotation.state` a citaria, e ela ficaria. Perda declarada pela spec: o M5 pelo cabeçalho, sem o predicado, não se separa mais por este teste
    /// (a anterior morre pelo M6 de qualquer jeito).
    @Test("um blob.rotation.state com o cabeçalho rotativo não é tocado, mas as duas chaves que o cabeçalho cita saem: nenhum blob reconhecido por nome as cita")
    func rotationStateWithARotatingHeaderIsUntouched() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        let previousID = try firstWrittenID(world.lock, name: "session.state")
        try writeWithOrphanedPrevious(world.metadataStore, provider: world.metadataProvider, lock: world.lock,
                                      name: "session.state", previous: previousID, plaintext: Data("v2".utf8))
        // os bytes do rotativo passam a ser o rotation.state, e o session.state sai: só o rotation.state cita a anterior
        let bytes = try #require(world.lock.read("blob.session.state"))
        #expect(bytes.first == 0x02)
        try world.lock.write(bytes, to: "blob.rotation.state")
        try world.lock.delete("blob.session.state")
        let currentID = Data(bytes[1..<17])   // `0x02 ‖ id ‖ id anterior ‖ …`
        func keyExists(_ id: Data) -> Bool {
            world.metadataItems.copyMatching(SecretItemAttributes.query(
                service: SessionUnlock.service,
                account: SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: id)), under: .absent).status == errSecSuccess
        }
        #expect(keyExists(previousID) && keyExists(currentID))

        world.clock.now = base + 31 * Self.day
        try world.expiry.run(now: world.clock.now)

        #expect(world.lock.read("blob.rotation.state") == bytes, "o passo mexeu no rotation.state")
        #expect(!keyExists(previousID), "a anterior ficou: o recolhimento não a achou órfã (ou leu o cabeçalho do rotation.state)")
        #expect(!keyExists(currentID), "a atual ficou: o recolhimento citou o cabeçalho do rotation.state, que o predicado por nome não reconhece")
    }

    /// §3.5 (a revisão da U3): com a reescrita do teste acima, o mutante «o M5 pelo cabeçalho, sem o predicado» deixou de se separar por ele (a `previousID`
    /// morre pelo M6 de qualquer jeito). Este o separa: um `blob.rotation.state` — nome que o predicado não reconhece — cujo cabeçalho forjado cita como `previous`
    /// a `id` VIVA do `session.state`. O M5 só lê o cabeçalho do que o predicado reconhece; sem ele, apagaria a chave viva de outro blob.
    @Test("§3.5 — um blob.rotation.state com o previous forjado igual à id viva do session.state não mata a chave viva: o M5 só lê o cabeçalho do que o predicado reconhece (mutante: o M5 sem o predicado)")
    func aForgedPreviousInABlobTheCatalogDoesNotKnowLeavesTheLiveKeyAlone() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let liveID = try firstWrittenID(world.lock, name: "session.state")
        let liveAccount = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: liveID)
        var forged = Data([AppGroupStore.rotatingVersion])
        forged.append(Data(repeating: 0xEE, count: AppGroupStore.rotatingIDSize))   // a `id` do cabeçalho forjado: uma chave que não existe
        forged.append(liveID)                                                        // o `previous`: a chave viva de OUTRO blob
        forged.append(Data(repeating: 0xA5, count: 32))
        try world.lock.write(forged, to: "blob.rotation.state")
        #expect(metadataRots(world).contains(liveAccount))

        try world.expiry.run(now: base)

        #expect(metadataRots(world).contains(liveAccount), "o M5 leu o cabeçalho do rotation.state e apagou a chave viva do session.state")
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("vivo".utf8))
        #expect(world.lock.read("blob.rotation.state") == forged, "o passo tocou o rotation.state")
    }

    /// A1, a ordem (§22.8, o mutante "a chave apagada depois do arquivo"): no instante em que a chave do rascunho vencido morre, o
    /// arquivo ainda existe. O conteúdo morre primeiro; uma queda entre os dois deixa só um arquivo indecifrável (o teste abaixo).
    @Test("com janela: a chave do rascunho vencido morre antes do arquivo — no instante do apagar da chave, o arquivo existe")
    func theDraftKeyDiesBeforeTheFile() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        let draft = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: draft, plaintext: Data("velho".utf8))
        let keyAccount = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.draftAccountBase,
                                                            id: try firstWrittenID(world.lock, name: draft))
        var fileAtKeyDeletion: Bool?
        world.draftItems.onDelete = { account in
            if account == keyAccount { fileAtKeyDeletion = world.lock.read("blob.\(draft)") != nil }
        }

        world.clock.now = base + 36 * 3_600
        try world.expiry.run(now: world.clock.now)

        #expect(fileAtKeyDeletion == true, "a chave do rascunho morreu depois do arquivo, ou não morreu")
        #expect(world.lock.read("blob.\(draft)") == nil)
    }

    /// KR9 (G4 r23): o Keychain que recusa apagar a chave de um rascunho. A listagem que acha as chaves é a dos arquivos: se o arquivo
    /// saísse com a chave viva, ninguém a acharia de novo. O arquivo fica, o passo segue para os outros e lança a recusa no fim.
    /// Os nomes fixam a ordem da listagem (ordenada no dublê): o recusado vem antes do outro vencido.
    private func stepRefusing(_ world: World, account: String) -> ExpiryShredder {
        let refusing = ReadHookKeychainItemStore(inner: world.draftItems, account: account)
        refusing.failDeleteWith = errSecInteractionNotAllowed
        return ExpiryShredder(files: world.lock, draftFiles: world.lock,
                              metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                              draftKeychain: KeychainAttributeStore(store: refusing),
                              retentionWindowDays: { 1 })
    }

    private func draftKeyAccount(_ id: Data) -> String {
        SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.draftAccountBase, id: id)
    }

    @Test("com janela, a chave do rascunho vencido que o Keychain recusa apagar: o arquivo fica, o outro vencido sai, e o passo lança a recusa no fim (G4 r23, KR9)")
    func refusedDraftKeyKeepsTheFile() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))
        let refused = "draft.00000000-0000-0000-0000-000000000000", other = "draft.FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
        try world.draftStore.writeRotatingBlob(named: refused, plaintext: Data("velho".utf8))
        try world.draftStore.writeRotatingBlob(named: other, plaintext: Data("velho também".utf8))
        let refusedKey = draftKeyAccount(try firstWrittenID(world.lock, name: refused))
        let otherKey = draftKeyAccount(try firstWrittenID(world.lock, name: other))
        let step = stepRefusing(world, account: refusedKey)

        world.clock.now = base + 36 * 3_600
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { try step.run(now: world.clock.now) }

        let ages = KeychainAttributeStore(store: world.draftItems)
        #expect(world.lock.read("blob.\(refused)") != nil, "o arquivo saiu com a chave viva: ninguém a acha de novo")
        #expect(ages.age(service: SessionUnlock.service, account: refusedKey) != .absent)
        #expect(world.lock.read("blob.\(other)") == nil && ages.age(service: SessionUnlock.service, account: otherKey) == .absent,
                "a recusa de um parou o outro")
    }

    @Test("a chave anterior órfã que o Keychain recusa apagar: o arquivo que a cita fica, mesmo vencido, o outro vencido sai, e o passo lança a recusa no fim (G4 r23, KR9)")
    func refusedPreviousKeyKeepsTheFile() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))
        let refused = "draft.00000000-0000-0000-0000-000000000000", other = "draft.FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
        try world.draftStore.writeRotatingBlob(named: refused, plaintext: Data("v1".utf8))
        let previousID = try firstWrittenID(world.lock, name: refused)
        try writeWithOrphanedPrevious(world.draftStore, provider: world.draftProvider, lock: world.lock,
                                     name: refused, previous: previousID, plaintext: Data("v2".utf8))
        try world.draftStore.writeRotatingBlob(named: other, plaintext: Data("velho".utf8))
        let otherKey = draftKeyAccount(try firstWrittenID(world.lock, name: other))
        let step = stepRefusing(world, account: draftKeyAccount(previousID))

        world.clock.now = base + 36 * 3_600
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { try step.run(now: world.clock.now) }

        let ages = KeychainAttributeStore(store: world.draftItems)
        #expect(world.lock.read("blob.\(refused)") != nil, "o arquivo que cita a anterior saiu: ninguém a acha de novo")
        #expect(ages.age(service: SessionUnlock.service, account: draftKeyAccount(previousID)) != .absent)
        #expect(world.lock.read("blob.\(other)") == nil && ages.age(service: SessionUnlock.service, account: otherKey) == .absent,
                "a recusa de um parou o outro")
    }

    /// C2c-1 (G4 r25): o `unlink` do arquivo que falha. O molde do `refusedDraftKeyKeepsTheFile`, com o dublê dos arquivos que lança no
    /// `delete(named:)` de UM nome: o passo segue para o vencido seguinte, e a primeira recusa (a do Keychain, que vem antes na listagem)
    /// sobe no fim — nunca o erro do arquivo, que não a substitui.
    private struct FileRefused: Error, Equatable {}
    private final class FailingDeleteFiles: ExpiryFiles {
        private let inner: ReentrantLockingFileSystem
        private let failing: String
        init(_ inner: ReentrantLockingFileSystem, failingFor failing: String) { self.inner = inner; self.failing = failing }
        func rootFilenames() throws -> [String] { try inner.rootFilenames() }
        func rotatingHeader(named name: String) -> (id: Data, previous: Data?)? { inner.rotatingHeader(named: name) }
        func rotatingHeaderState(named name: String) -> AppGroupStore.RotatingHeaderState { inner.rotatingHeaderState(named: name) }
        func delete(named name: String) throws {
            if name == failing { throw FileRefused() }
            try inner.delete(named: name)
        }
        func readConfig(_ key: String) -> Data? { inner.readConfig(key) }
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
    }

    @Test("C2c-1 (G4 r25) — o apagar do ARQUIVO de um rascunho vencido que falha (a chave já morta, ou morta agora) não para a passada: o vencido seguinte sai, e o passo lança a recusa do Keychain, a primeira", arguments: [true, false])
    func failingFileDeleteDoesNotStopTheRest(keyAlreadyGone: Bool) throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        let keyRefused = "draft.00000000-0000-0000-0000-000000000000"
        let fileFails = "draft.00000000-0000-0000-0000-000000000001"
        let other = "draft.FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
        for name in [keyRefused, fileFails, other] { try world.draftStore.writeRotatingBlob(named: name, plaintext: Data("velho".utf8)) }
        if keyAlreadyGone {   // o ramo `.absent`: a queda entre os dois apagares de uma passada anterior
            let key = draftKeyAccount(try firstWrittenID(world.lock, name: fileFails))
            _ = world.draftItems.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: key))
        }
        let refusing = ReadHookKeychainItemStore(inner: world.draftItems,
                                                 account: draftKeyAccount(try firstWrittenID(world.lock, name: keyRefused)))
        refusing.failDeleteWith = errSecInteractionNotAllowed
        let files = FailingDeleteFiles(world.lock, failingFor: fileFails)
        let step = ExpiryShredder(files: files, draftFiles: files,
                                  metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                                  draftKeychain: KeychainAttributeStore(store: refusing),
                                  retentionWindowDays: { 1 })

        world.clock.now = base + 36 * 3_600
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { try step.run(now: world.clock.now) }

        #expect(world.lock.read("blob.\(keyRefused)") != nil, "o arquivo cuja chave o Keychain recusou saiu")
        #expect(world.lock.read("blob.\(fileFails)") != nil, "o arquivo que o dublê recusa saiu")
        #expect(world.lock.read("blob.\(other)") == nil, "a falha do arquivo parou a passada: o outro vencido ficou")
    }

    /// R26-K1 (C2c-4, c) — a listagem da raiz que lança: ausência só se afirma com a listagem feita (o `read` devolve nil também para o
    /// ilegível), então o passo lança, e a outra passada rodou. Mutante: engolir a listagem (`try?` e lista vazia) —
    /// o passo voltaria sem erro, e o chamador acharia que os rascunhos vencidos foram conferidos.
    private final class FailingListFiles: ExpiryFiles {
        private let inner: ReentrantLockingFileSystem
        init(_ inner: ReentrantLockingFileSystem) { self.inner = inner }
        func rootFilenames() throws -> [String] { throw FileRefused() }
        func rotatingHeader(named name: String) -> (id: Data, previous: Data?)? { inner.rotatingHeader(named: name) }
        func rotatingHeaderState(named name: String) -> AppGroupStore.RotatingHeaderState { inner.rotatingHeaderState(named: name) }
        func delete(named name: String) throws { try inner.delete(named: name) }
        func readConfig(_ key: String) -> Data? { inner.readConfig(key) }
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
    }

    @Test("R26-K1 (C2c-4) — a listagem da raiz que lança: o passo lança, e o rascunho vencido fica (nada se afirmou ausente)")
    func failingListingMakesTheStepThrow() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        _ = try world.keyStore.generateIdentity(name: "Ana", hardwareMode: .software)
        let draft = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: draft, plaintext: Data("velho".utf8))
        let files = FailingListFiles(world.lock)
        let step = ExpiryShredder(files: files, draftFiles: files,
                                  metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                                  draftKeychain: KeychainAttributeStore(store: world.draftItems),
                                  retentionWindowDays: { 1 })

        world.clock.now = base + 36 * 3_600
        #expect(throws: FileRefused()) { try step.run(now: world.clock.now) }

        #expect(world.lock.read("blob.\(draft)") != nil, "o passo apagou um rascunho sem ter listado a raiz")
    }

    /// G0149 (auditoria 19/10) — o cabeçalho malformado de um `blob.draft.<uuid>` (byte 0 ≠ 0x02, ou ≤ 33 bytes) lê como nil, o mesmo de "sem cabeçalho": o passo
    /// o deixa (o formato antigo, M4, é da migração) e a chave de gravação não tem o que apagar, porque o id dela só existe no cabeçalho. NÃO REPRODUZ: o
    /// escritor real grava sempre `0x02 ‖ id ‖ anterior ‖ AES-GCM` (≥ 61 B, o cabeçalho parseia), e a chave nasce junto do arquivo que a cita; um arquivo sem cabeçalho
    /// nunca teve chave por gravação. O teste prende as duas metades: o escritor não produz o malformado, e o passo, diante dele, não lança, não toca o arquivo e
    /// segue para o vencido seguinte.
    @Test("G0149 — o escritor real de rascunho sempre grava um cabeçalho que parseia; o arquivo de cabeçalho malformado fica como está e não para o passo")
    func malformedDraftHeaderIsLeftAloneAndNeverWritten() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]))   // 1 dia
        let expired = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: expired, plaintext: Data("velho".utf8))
        let written = try #require(world.lock.read("blob.\(expired)"))
        #expect(written.count > 1 + 2 * AppGroupStore.rotatingIDSize && AppGroupStore.rotatingHeader(written) != nil,
                "o escritor real gravou um rascunho cujo cabeçalho não parseia")

        let malformed: [(name: String, bytes: Data)] = [
            ("draft.\(UUID().uuidString)", Data([0x01]) + Data(repeating: 0xAA, count: 60)),   // a versão que não é a rotativa
            ("draft.\(UUID().uuidString)", Data([AppGroupStore.rotatingVersion]) + Data(repeating: 0xAA, count: 32)),   // 33 B: o cabeçalho inteiro (1 + 2 × 16) e nenhum texto cifrado depois
            ("draft.\(UUID().uuidString)", Data([AppGroupStore.rotatingVersion, 0x01, 0x02])),
        ]
        for file in malformed { try world.lock.write(file.bytes, to: "blob.\(file.name)") }

        world.clock.now = base + 36 * 3_600
        try world.expiry.run(now: world.clock.now)

        #expect(world.lock.read("blob.\(expired)") == nil, "o malformado parou a passada: o vencido ficou")
        for file in malformed {
            #expect(world.lock.read("blob.\(file.name)") == file.bytes, "o passo tocou um arquivo de cabeçalho que não se lê (\(file.bytes.count) B)")
        }
    }

    /// A1, a queda entre os dois apagares (a revisão da §22, achado 4): a chave do rascunho morreu e o arquivo ficou. A passada
    /// seguinte recolhe o arquivo sem chave (indecifrável), com ou sem janela — a pessoa pode tê-la desligado depois da queda.
    /// Só o "não existe" exato do Keychain decide: o rascunho cuja consulta falha por outro motivo fica.
    @Test("o rascunho cuja chave atual não existe sai na passada seguinte, mesmo sem janela; o de consulta que não se leu fica")
    func theDraftWhoseKeyIsGoneIsCollected() throws {
        let world = makeWorld(now: base)   // sem janela
        let orphan = "draft.\(UUID().uuidString)", unread = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: orphan, plaintext: Data("sem chave".utf8))
        try world.draftStore.writeRotatingBlob(named: unread, plaintext: Data("vivo".utf8))
        func keyAccount(_ name: String) throws -> String {
            SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.draftAccountBase, id: try firstWrittenID(world.lock, name: name))
        }
        // a queda: a chave do órfão foi, o arquivo ficou
        _ = world.draftItems.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: try keyAccount(orphan)))
        // a chave do outro existe, mas a consulta dela falha por outro motivo
        let failing = ReadHookKeychainItemStore(inner: world.draftItems, account: try keyAccount(unread))
        failing.failWith = errSecInteractionNotAllowed
        let step = ExpiryShredder(files: world.lock, draftFiles: world.lock,
                                  metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                                  draftKeychain: KeychainAttributeStore(store: failing),
                                  retentionWindowDays: { nil })

        try step.run(now: world.clock.now)

        #expect(world.lock.read("blob.\(orphan)") == nil, "o arquivo sem chave ficou")
        #expect(try world.draftStore.readRotatingBlob(named: unread) == Data("vivo".utf8), "a consulta que não se leu apagou um rascunho vivo")
    }

    /// LC-K3-7 (lente C, pacote 2) — o rascunho do formato antigo (AES-GCM combinado, nonce primeiro, ainda não migrado) cujo nonce começa em
    /// `0x02` e passa de 33 B parseia como cabeçalho rotativo (1 em 256): o id falso é uma conta `.absent`, e o passo apagava o arquivo antes da
    /// migração, que só roda depois da SUK. Enquanto a draftKey ANTIGA (`draft.key`, ou a `.wrapped`) existe, a migração está pendente e o
    /// arquivo fica; a consulta que não se leu também não decide. A queda entre os dois apagares (a draftKey antiga já morta) segue saindo.
    private func legacyDraftLookingRotating(_ world: World) throws -> (name: String, bytes: Data) {
        let name = "draft.\(UUID().uuidString)"
        let bytes = Data([0x02]) + Data(repeating: 0xAA, count: 60)   // o nonce legado de 1º byte 0x02: id falso 0xAA…, conta ausente
        try world.lock.write(bytes, to: "blob.\(name)")
        return (name, bytes)
    }

    /// O que este teste NÃO cobre: ele planta as duas contas com `addWrapped`, item SEM controle de acesso. Para a `.wrapped` é a forma de
    /// produção (`SessionKeyProvider.swift`, `addWrapped`); para a `draft.key` não: a antiga real é o item `.biometryCurrentSet` de antes da
    /// chave de sessão (`SessionKeyProvider.swift`, «item ANTIGO `.biometryCurrentSet`»). Com esse item, a consulta de atributos com `UISkip`
    /// do `age` devolve -25300 (iPhone, 22/11, `B.skip-presente`), o `age` dá `.absent` e o arquivo sairia. Caso fora, decidido (§22.14.10).
    @Test("LC-K3-7 — o rascunho legado de nonce 0x02 (id falso, conta .absent) fica enquanto a draftKey antiga existe como item SEM controle de acesso (addWrapped); não cobre a draft.key com Face ID, que o age lê como ausente (§22.14.10)", arguments: ["draft.key", "draft.key.wrapped"])
    func legacyDraftWithAFalseHeaderStaysWhileTheOldDraftKeyExists(oldAccount: String) throws {
        let world = makeWorld(now: base)
        let legacy = try legacyDraftLookingRotating(world)
        #expect(world.draftItems.add(SecretItemAttributes.addWrapped(service: SessionUnlock.service, account: oldAccount, data: Data(repeating: 1, count: 32))) == errSecSuccess)

        try world.expiry.run(now: base + 31 * Self.day)

        #expect(world.lock.read("blob.\(legacy.name)") == legacy.bytes, "o passo apagou o rascunho legado, cuja draftKey antiga ainda vive (a migração não rodou)")
    }

    @Test("LC-K3-7 — a draftKey antiga que a consulta não leu (.unknown) não decide nada: o rascunho de cabeçalho falso fica", arguments: ["draft.key", "draft.key.wrapped"])
    func legacyDraftWithAFalseHeaderStaysWhenTheOldDraftKeyIsUnreadable(oldAccount: String) throws {
        let world = makeWorld(now: base)
        let legacy = try legacyDraftLookingRotating(world)
        let unreadable = ReadHookKeychainItemStore(inner: world.draftItems, account: oldAccount)
        unreadable.failWith = errSecInteractionNotAllowed
        let step = ExpiryShredder(files: world.lock, draftFiles: world.lock,
                                  metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                                  draftKeychain: KeychainAttributeStore(store: unreadable),
                                  retentionWindowDays: { nil })

        try step.run(now: base + 31 * Self.day)

        #expect(world.lock.read("blob.\(legacy.name)") == legacy.bytes, "a consulta que não se leu apagou o rascunho")
    }

    @Test("LC-K3-7 (controle) — o rotativo de verdade com a chave morta e a draftKey antiga ausente (as duas contas) sai, como a queda entre os dois apagares exige")
    func rotatingDraftWithADeadKeyStillGoesOutWhenTheOldDraftKeyIsGone() throws {
        let world = makeWorld(now: base)
        let name = "draft.\(UUID().uuidString)"
        try world.draftStore.writeRotatingBlob(named: name, plaintext: Data("velho".utf8))
        let key = draftKeyAccount(try firstWrittenID(world.lock, name: name))
        _ = world.draftItems.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: key))
        for old in ["draft.key", "draft.key.wrapped"] {
            #expect(KeychainAttributeStore(store: world.draftItems).age(service: SessionUnlock.service, account: old) == .absent)
        }

        try world.expiry.run(now: base)

        #expect(world.lock.read("blob.\(name)") == nil, "o conserto travou a queda entre os dois apagares: o arquivo indecifrável ficou")
    }

    // MARK: - o órfão rotativo (spec A, §6.2) — o cabeçalho em três estados, lido pelo prefixo

    /// O formato antigo (sob a `metadataKey`, sem cabeçalho): o nonce é aleatório e 1 em 256 gravações começaria com `0x02`, que o
    /// `rotatingHeader` tomaria por cabeçalho; repete até o primeiro byte ser outro. O teto faz o nonce que não é aleatório reprovar em vez de travar.
    private func writeLegacyBlobWithoutRotatingFirstByte(_ world: World, name: String) throws -> Data {
        for _ in 0..<5_000 {
            try world.metadataStore.writeBlob(named: name, plaintext: Data("formato antigo".utf8))
            guard let bytes = world.lock.read("blob.\(name)") else { throw CocoaError(.fileReadUnknown) }
            if bytes.first != AppGroupStore.rotatingVersion { return bytes }
        }
        throw CocoaError(.fileWriteUnknown)
    }

    @Test("T21 (os estados) — o rotatingHeaderState separa os três estados dos mesmos bytes: lido sem cabeçalho (96 bytes 0xA5, o formato antigo, os 33 bytes do cabeçalho sem o 34º), ilegível (listado e não lido; o ausente) e citado (o envelope rotativo, com os 34 bytes)", arguments: ["96 bytes 0xA5", "formato antigo"])
    func rotatingHeaderStateSeparatesTheThreeStates(withoutHeader: String) throws {
        let world = makeWorld(now: base)
        let name = "session.state"
        switch withoutHeader {
        case "96 bytes 0xA5": try world.lock.write(Data(repeating: 0xA5, count: 96), to: "blob.\(name)")
        default: _ = try writeLegacyBlobWithoutRotatingFirstByte(world, name: name)
        }
        #expect(world.lock.rotatingHeaderState(named: name) == .withoutRotatingHeader, "o arquivo lido sem cabeçalho rotativo não é ilegível nem citado")

        // o limite do cabeçalho (`data.count > 1 + 2 * rotatingIDSize`): 33 bytes não são cabeçalho para o `rotatingHeader`, 34 são
        let id = Data(repeating: 0x11, count: AppGroupStore.rotatingIDSize), previous = Data(repeating: 0x22, count: AppGroupStore.rotatingIDSize)
        let header = Data([AppGroupStore.rotatingVersion]) + id + previous
        try world.lock.write(header, to: "blob.limite")
        #expect(world.lock.rotatingHeaderState(named: "limite") == .withoutRotatingHeader, "os 33 bytes do cabeçalho, sem nada depois, valeram como cabeçalho")
        try world.lock.write(header + Data([0xFF]), to: "blob.limite")
        #expect(world.lock.rotatingHeaderState(named: "limite") == .cited(id: id, previous: previous))

        // o envelope rotativo de verdade, gravado pelo escritor: citado, com a `id` que está nos bytes do arquivo (a fatia do formato, §6.2)
        try world.metadataStore.writeRotatingBlob(named: name, plaintext: Data("estado".utf8))
        let bytes = try #require(world.lock.read("blob.\(name)"))
        #expect(world.lock.rotatingHeaderState(named: name) == .cited(id: Data(bytes[1..<17]), previous: nil))

        // o ilegível: o arquivo existe e a leitura devolve `nil` (o dublê de falha); o ausente também não vale «sem cabeçalho»
        let faulty = FaultyAppGroupFileSystem()
        try faulty.write(bytes, to: "blob.\(name)")
        faulty.unreadable = ["blob.\(name)"]
        #expect(try faulty.rootFilenames().contains("blob.\(name)"))
        #expect(faulty.rotatingHeaderState(named: name) == .unreadable)
        #expect(faulty.rotatingHeaderState(named: "ausente") == .unreadable)
    }

    /// O mundo do T25 (c) e (d): o `AppGroupStore` escreve sobre o dublê que registra o que se pediu do arquivo, e o blob rotativo é o REAL, do escritor.
    private func writeRealBlobsOnARecordingFileSystem(plaintextCount: Int, writes: Int) throws -> (files: PrefixRecordingAppGroupFileSystem, blob: Data) {
        let files = PrefixRecordingAppGroupFileSystem()
        let items = InMemoryKeychainItemStore()
        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}))
        let store = AppGroupStore(fileSystem: files, sessionKey: provider)
        for _ in 0..<writes { try store.writeRotatingBlob(named: "session.state", plaintext: Data(repeating: 0x5A, count: plaintextCount)) }
        guard let blob = files.inner.read("blob.session.state") else { throw CocoaError(.fileReadUnknown) }
        return (files, blob)
    }

    @Test("T25 (c) — quem pede o prefixo: o rotatingHeaderState e o rotatingHeader(named:) pedem SÓ o readPrefix, com a constante, e nenhum read; o estado é .cited com a id do cabeçalho do arquivo; o de 20 bytes é sem cabeçalho e o ausente, ilegível (mutante: M-lê-o-arquivo-inteiro)")
    func theHeaderReadsAskOnlyForThePrefix() throws {
        let (files, blob) = try writeRealBlobsOnARecordingFileSystem(plaintextCount: 1 << 20, writes: 2)   // a 2ª grava o cabeçalho que cita a anterior
        #expect(blob.count > 1 << 20, "o blob rotativo real tem o plaintext inteiro")
        let id = Data(blob[1..<17]), previous = Data(blob[17..<33])   // `0x02 ‖ id ‖ id anterior ‖ …` (o formato, AppGroupStore.swift)
        let readsBefore = files.fullReads.count, requestsBefore = files.prefixRequests.count

        #expect(files.rotatingHeaderState(named: "session.state") == .cited(id: id, previous: previous))
        let header = files.rotatingHeader(named: "session.state")
        #expect(header?.id == id && header?.previous == previous)

        let requests = Array(files.prefixRequests.dropFirst(requestsBefore))
        #expect(requests.map(\.filename) == ["blob.session.state", "blob.session.state"], "cada uma das duas chamadas pede o prefixo UMA vez")
        #expect(requests.map(\.count) == [AppGroupStore.rotatingHeaderPrefixSize, AppGroupStore.rotatingHeaderPrefixSize])
        #expect(Array(files.fullReads.dropFirst(readsBefore)).isEmpty, "alguém leu o arquivo inteiro pelo read: \(files.fullReads.dropFirst(readsBefore))")

        try files.write(Data(repeating: 0xAA, count: 20), to: "blob.curto")
        #expect(files.rotatingHeaderState(named: "curto") == .withoutRotatingHeader)
        #expect(files.rotatingHeaderState(named: "ausente") == .unreadable)
    }

    @Test("T25 (d) — a constante é a do parse: sobre o blob real, rotatingHeader(blob.prefix(N)) parseia e rotatingHeader(blob.prefix(N - 1)) não (mutante: M-prefixo-33)")
    func thePrefixSizeIsTheBoundaryOfTheHeaderParse() throws {
        let (_, blob) = try writeRealBlobsOnARecordingFileSystem(plaintextCount: 64, writes: 1)
        let size = AppGroupStore.rotatingHeaderPrefixSize
        #expect(AppGroupStore.rotatingHeader(blob.prefix(size)) != nil, "o prefixo de \(size) bytes não é um cabeçalho para o parse")
        #expect(AppGroupStore.rotatingHeader(blob.prefix(size - 1)) == nil, "o prefixo de \(size - 1) bytes já é um cabeçalho: a constante ficou um byte a mais")
    }

    // MARK: - o órfão rotativo (spec A, §6.3) — o coletor `collectUncitedKeys`
    //
    // O cenário de DOIS blobs na mesma base é o da base `draft.key` (`drafts.index` e `draft.<uuid>`), chamado direto com o lock na mão (decisão do PARE-1,
    // ponto 1; `EMENDA-PARE-1.md`); a base `metadata.key` tem UM blob só, o `session.state`. Os casos que dependem do gancho da gravação (T1/T9/T26 com
    // o gancho ligado, T8 casos 2 e 3, T15–T20) são da U4: o gancho ainda não existe.

    private static let draftBlob = "draft.00000000-0000-0000-0000-000000000001"
    private static let temporaryFile = "blob.session.state.sb-1ebcf410-ElcUuj"

    /// As contas `.rot.` de uma base que o Keychain de dentro tem (o prefixo é o da montagem do dono, `rotatingAccount`).
    private func rots(_ items: InMemoryKeychainItemStore, base accountBase: String) -> Set<String> {
        let prefix = SessionKeyProvider.rotatingAccount(base: accountBase, id: Data())
        return Set(items.inventory.map(\.account).filter { $0.hasPrefix(prefix) })
    }

    private func metadataRots(_ world: World) -> Set<String> { rots(world.inner.metadata, base: SessionKeyProvider.metadataAccountBase) }

    /// Uma chave de gravação sem cabeçalho que a cite (o `mintDataKey` direto): a conta dela.
    private func plantOrphan(_ provider: SessionKeyProvider, base accountBase: String) throws -> String {
        SessionKeyProvider.rotatingAccount(base: accountBase, id: try provider.mintDataKey().id)
    }

    /// O coletor da base, com o lock na mão (a precondição do §6.2) e o Keychain do mundo dela.
    private func collect(_ world: World, base accountBase: String) throws {
        let keychain = accountBase == SessionKeyProvider.draftAccountBase ? world.draftItems : world.metadataItems
        try world.lock.withExclusiveLock {
            try world.expiry.collectUncitedKeys(base: accountBase, in: world.lock, keychain: KeychainAttributeStore(store: keychain))
        }
    }

    private func cloneOf(_ inner: Inner) -> Inner {
        let metadata = inner.metadata.clone(clock: { Date() })
        return Inner(metadata: metadata, draft: inner.draft === inner.metadata ? metadata : inner.draft.clone(clock: { Date() }), files: inner.files.clone())
    }

    /// §4.1 — a queda: sobre `from` (nil: dublês novos), `complete` gravações completas de `blob.<name>` e a seguinte (`dying`) morre no `write` do arquivo.
    /// O tick vem de um controle idêntico, sem morte, sobre uma CÓPIA dos dublês (`DeathClock.ticks`: o último `write` de `blob.<name>`; nenhum número
    /// digitado). `draft` escolhe o escritor dos rascunhos. Devolve os dublês de dentro, para o «processo novo».
    private func fall(name: String, draft: Bool = false, complete: [String], dying: String, leavesTemporary: Bool = false,
                      single: Bool = false, first: [(name: String, text: String)] = [], sweepOnWrite: Bool = false, draftDomain: Bool = false,
                      from: Inner? = nil) throws -> Inner {
        func script(_ world: World, dyingThrows: Bool) throws {
            let store = draft ? world.draftStore : world.metadataStore
            // sob o lock, como as portas de produção (G, §7.2; o D dos rascunhos, TASK-67): o gancho da gravação roda com ele na mão
            let writerLock = draft ? world.draftLock : world.lock
            func write(_ blob: String, _ text: String) throws { try writerLock.withExclusiveLock { try store.writeRotatingBlob(named: blob, plaintext: Data(text.utf8)) } }
            for blob in first { try write(blob.name, blob.text) }   // outros blobs, gravados por inteiro antes (o `drafts.index` do T4)
            for text in complete { try write(name, text) }
            if dyingThrows { #expect(throws: DeathClock.ProcessDied.self) { try write(name, dying) } }
            else { try write(name, dying) }
        }
        let control = DeathClock()
        try script(makeWorld(now: base, death: control, singleKeychain: single, sweepOnWrite: sweepOnWrite, draftDomain: draftDomain, reusing: from.map(cloneOf)), dyingThrows: false)
        let tick = try #require(control.ticks.last { $0.port == "fs" && $0.call == "write" && $0.name == "blob.\(name)" }?.n)
        let world = makeWorld(now: base, death: DeathClock(deathAt: tick), leavesTemporary: leavesTemporary, singleKeychain: single, sweepOnWrite: sweepOnWrite,
                              draftDomain: draftDomain, reusing: from)
        try script(world, dyingThrows: true)
        return world.inner
    }

    /// O oráculo do §4.1 (não reimplementa o AEAD): os bytes sob o nome do blob num sistema de arquivos novo, e o `readRotatingOnly`, que abre só com a
    /// chave da `id` do cabeçalho e não aposenta nada. O `provider` tem o gancho da SUK VAZIO: senão o primeiro `key()` rodaria o recolhimento.
    /// TASK-67: um nome da base `draft.key` abre pelo provedor dessa base, sobre o Keychain dos rascunhos de dentro.
    private func opens(_ bytes: Data, over inner: Inner, name: String = "session.state") throws -> Data? {
        let copy = InMemoryAppGroupFileSystem()
        try copy.write(bytes, to: "blob.\(name)")
        let draftBase = name == "drafts.index" || name.hasPrefix("draft.")
        let items = draftBase ? inner.draft : inner.metadata
        let unlock = SessionUnlock(itemStore: items, beforeFetch: {})
        let provider = draftBase ? SessionKeyProvider(itemStore: items, unlock: unlock, account: SessionKeyProvider.draftAccountBase)
                                 : SessionKeyProvider(itemStore: items, unlock: unlock)
        return try AppGroupStore(fileSystem: copy, sessionKey: provider).readRotatingOnly(named: name)
    }

    @Test("T1 — a medida A: a morte no tick da 2ª gravação deixa um temporário que a chave órfã abre; o run da abertura, num processo novo, a recolhe (o oráculo devolve nil), o estado vivo lê e a raiz é a mesma (mutante: M-não-recolhe)")
    func theRunCollectsTheKeyThatOpensTheTemporary() throws {
        let inner = try fall(name: "session.state", complete: ["v1"], dying: "S1", leavesTemporary: true, sweepOnWrite: true)
        let temporary = try #require(inner.files.read(Self.temporaryFile), "a morte não deixou o temporário")
        let rootBefore = try inner.files.rootFilenames()
        #expect(try opens(temporary, over: inner) == Data("S1".utf8), "precondição: a chave órfã abre o temporário — a janela do §2.2")

        let world = makeWorld(now: base, reusing: inner)
        try world.expiry.run(now: base)

        #expect(try opens(temporary, over: inner) == nil, "a chave órfã segue abrindo o temporário")
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v1".utf8), "o estado vivo não lê")
        #expect(try inner.files.rootFilenames() == rootBefore, "a raiz mudou: o temporário não se apaga (§5.5)")
    }

    @Test("T2 — a viva sobrevive: com um órfão presente, depois do run o estado vivo lê e a chave dele existe (mutante: M-recolhe-a-viva)")
    func theLiveKeySurvivesTheCollection() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = metadataRots(world)
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        #expect(live.count == 1 && metadataRots(world) == live.union([orphan]))

        try world.expiry.run(now: base)

        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("vivo".utf8))
        #expect(metadataRots(world) == live, "a viva saiu, ou a órfã ficou")
    }

    @Test("T3 — duas quedas seguidas e uma órfã mais velha que a viva, com e sem temporário, plantadas sem o gancho: depois do run as contas .rot. de metadados são exatamente {a da viva}; um 2º run deixa o mesmo conjunto (mutantes: M-só-uma, M-só-mais-nova)")
    func severalOrphansOlderAndNewerThanTheLiveOneAllGo() throws {
        let first = try fall(name: "session.state", complete: ["v1"], dying: "v2")   // a 1ª queda, sem o temporário: a órfã é mais velha que a viva
        let second = try fall(name: "session.state", complete: ["v3"], dying: "v4", leavesTemporary: true, from: first)   // a gravação 3 completa e a 4ª morre
        let world = makeWorld(now: base, reusing: second)
        let liveHeader = try #require(world.lock.rotatingHeader(named: "session.state"))
        let live = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: liveHeader.id)
        #expect(metadataRots(world).count == 3 && metadataRots(world).contains(live), "precondição: a viva e duas órfãs (a mais velha e a mais nova)")

        try world.expiry.run(now: base)
        #expect(metadataRots(world) == [live])
        try world.expiry.run(now: base)
        #expect(metadataRots(world) == [live])
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v3".utf8))
    }

    /// O T3 prova «mais velha» pela ORDEM de cunhagem, e com o `Clock(base)` congelado todas as chaves têm a mesma data de criação: um coletor que decidisse por
    /// data (candidata = criada em `>=` a da viva) passaria nele (a revisão da U3). Aqui o relógio do Keychain avança entre as cunhagens, e a órfã mais velha
    /// que a viva tem a data MENOR que a dela.
    @Test("T3 (variante, o relógio avança) — a órfã mais velha que a viva, a viva e a mais nova, cunhadas em dias diferentes: o run recolhe as duas órfãs, e a mais velha não escapa por data (mutante: o coletor por data com >=)")
    func orphansOlderAndNewerByCreationDateAllGo() throws {
        let world = makeWorld(now: base)
        let old = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        world.clock.now = base + Self.day
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: try #require(world.lock.rotatingHeader(named: "session.state")).id)
        world.clock.now = base + 2 * Self.day
        let new = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let keychain = KeychainAttributeStore(store: world.metadataItems)
        let dates = [old, live, new].compactMap { account -> Date? in
            if case .created(let date) = keychain.age(service: SessionUnlock.service, account: account) { return date }
            return nil
        }
        #expect(metadataRots(world) == [old, live, new])
        #expect(dates.count == 3 && dates[0] < dates[1] && dates[1] < dates[2], "precondição: a órfã mais velha tem a data de criação menor que a da viva, e a mais nova, maior")

        try world.expiry.run(now: world.clock.now)

        #expect(metadataRots(world) == [live], "uma das órfãs ficou (a mais velha que a viva escapou?) ou a viva saiu")
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("vivo".utf8))
    }

    @Test("T4 — dois blobs na mesma base (a draft.key: drafts.index e draft.<uuid>): a órfã nasce da 2ª gravação de um deles (a morte); o coletor deixa as duas vivas e recolhe só a órfã (mutante: M-só-este-blob)")
    func theLiveKeysOfBothBlobsOfTheBaseSurvive() throws {
        // o `drafts.index` e o rascunho gravados por inteiro; a 2ª gravação do rascunho morre no `write`, depois de cunhar a chave (§4.1; EMENDA-PARE-1, ponto 1)
        let inner = try fall(name: Self.draftBlob, draft: true, complete: ["rascunho"], dying: "rascunho 2", first: [("drafts.index", "índice")])
        let world = makeWorld(now: base, reusing: inner)
        let live = try Set(["drafts.index", Self.draftBlob].map {
            SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.draftAccountBase, id: try #require(world.lock.rotatingHeader(named: $0)).id)
        })
        #expect(live.count == 2 && rots(inner.draft, base: SessionKeyProvider.draftAccountBase).count == 3, "precondição: as duas vivas e a órfã da 2ª gravação")

        try collect(world, base: SessionKeyProvider.draftAccountBase)

        #expect(rots(inner.draft, base: SessionKeyProvider.draftAccountBase) == live, "a chave viva de um dos blobs saiu, ou a órfã ficou")
        #expect(try world.draftStore.readRotatingBlob(named: "drafts.index") == Data("índice".utf8))
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8))
    }

    /// O mundo do §8.3 (o `FaultyAppGroupFileSystem` por baixo do lock) para o blob do argumento, que ficará não lido: o `session.state` (base de
    /// metadados, um blob só, pelo `run`) ou o `drafts.index`/`draft.<uuid>` (base `draft.key`, os DOIS gravados e citados, pelo coletor chamado direto).
    /// Os blobs saem gravados e um órfão plantado ANTES de a falha ser ligada.
    private struct Unreadable {
        let world: World
        /// O store que grava o blob do argumento (o de metadados, ou o dos rascunhos).
        let store: AppGroupStore
        let collect: () throws -> Void
        /// O coletor da base do blob, chamado DIRETO com o lock na mão, nas duas bases: o `run` do `session.state` lê o cabeçalho antes, na passada do M5,
        /// e consome o tiro único do T22 (PARE-2, decisão (a)).
        let direct: () throws -> Void
        let rots: () -> Set<String>
        let orphan: String
    }

    private func unreadableWorld(_ blob: String) throws -> Unreadable {
        let world = makeWorld(now: base, faulty: true)
        let isDraftBase = blob != "session.state"
        let accountBase = isDraftBase ? SessionKeyProvider.draftAccountBase : SessionKeyProvider.metadataAccountBase
        if isDraftBase {
            try world.draftStore.writeRotatingBlob(named: "drafts.index", plaintext: Data("índice".utf8))
            try world.draftStore.writeRotatingBlob(named: Self.draftBlob, plaintext: Data("rascunho".utf8))
        } else {
            try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("estado".utf8))
        }
        let orphan = try plantOrphan(isDraftBase ? world.draftProvider : world.metadataProvider, base: accountBase)
        let items = isDraftBase ? world.inner.draft : world.inner.metadata
        return Unreadable(world: world, store: isDraftBase ? world.draftStore : world.metadataStore,
                          collect: { if isDraftBase { try collect(world, base: accountBase) } else { try world.expiry.run(now: world.clock.now) } },
                          direct: { try collect(world, base: accountBase) },
                          rots: { rots(items, base: accountBase) }, orphan: orphan)
    }

    @Test("T5 — o ilegível não vale ausente: com um arquivo da base listado e não lido, nada sai (as vivas e o órfão ficam) (mutantes: M-ilegível-é-ausente, M-nil-do-draft-é-ausente)",
          arguments: ["session.state", "drafts.index", "draft.00000000-0000-0000-0000-000000000001"])
    func anUnreadableFileIsNotAbsent(blob: String) throws {
        let scenario = try unreadableWorld(blob)
        let before = scenario.rots()
        #expect(before.contains(scenario.orphan))
        scenario.world.faulty?.unreadable = ["blob.\(blob)"]

        try? scenario.collect()   // o erro é medido no T14

        #expect(scenario.rots() == before, "alguma chave saiu com o arquivo \(blob) não lido")
    }

    @Test("T14 — o indeciso é tipado: na base de metadados o coletor lança exatamente Failure.undecided e nada sai; na dos rascunhos (TASK-113, B2) não lança e nada sai; com o arquivo legível de novo, o 2º passo recolhe o órfão (mutantes: M-indeciso-em-silêncio, M-nil-do-draft-é-ausente, M-tolerância-nos-metadados, M-apaga-candidata-com-ilegível)",
          arguments: ["session.state", "drafts.index", "draft.00000000-0000-0000-0000-000000000001"])
    func anUnreadableFileMakesTheCollectionUndecided(blob: String) throws {
        let scenario = try unreadableWorld(blob)
        let before = scenario.rots()
        scenario.world.faulty?.unreadable = ["blob.\(blob)"]

        if blob == "session.state" {
            #expect(throws: ExpiryShredder.Failure.undecided) { try scenario.collect() }
        } else {
            #expect(throws: Never.self, "na base dos rascunhos o ilegível não recusa (TASK-113, B2)") { try scenario.collect() }
        }
        #expect(scenario.rots() == before, "o indeciso apagou chaves")

        scenario.world.faulty?.unreadable = []
        try scenario.collect()
        #expect(scenario.rots() == before.subtracting([scenario.orphan]), "a pendência não retentou, ou apagou mais que o órfão")
    }

    @Test("T22 — uma leitura só: a 1ª leitura falha e a 2ª leria (o tiro único): o coletor lança exatamente Failure.undecided na base de metadados (na dos rascunhos, TASK-113 B2, conclui), nada sai e o estado lê; sem o tiro, o 2º passo recolhe o órfão; nas duas bases (mutante: M-duas-leituras)",
          arguments: ["session.state", "drafts.index", "draft.00000000-0000-0000-0000-000000000001"])
    func theFirstReadFailsAndTheSecondWouldRead(blob: String) throws {
        let scenario = try unreadableWorld(blob)
        let before = scenario.rots()
        scenario.world.faulty?.unreadableOnce = ["blob.\(blob)"]

        if blob == "session.state" {
            #expect(throws: ExpiryShredder.Failure.undecided) { try scenario.direct() }
        } else {
            #expect(throws: Never.self, "na base dos rascunhos o ilegível não recusa (TASK-113, B2)") { try scenario.direct() }
        }
        #expect(scenario.rots() == before, "a 2ª leitura leu «sem cabeçalho»: a chave viva virou candidata e saiu")
        #expect(try scenario.store.readRotatingBlob(named: blob) != nil, "o estado vivo não lê")

        try scenario.direct()
        #expect(scenario.rots() == before.subtracting([scenario.orphan]))
    }

    /// O `KeychainItemStore` local (o molde do `FailingListFiles`): a listagem do serviço (a consulta SEM `account`) devolve `errSecIO` uma vez só.
    private final class ListingFailsOnceKeychain: KeychainItemStore {
        private let inner: any KeychainItemStore
        private var failed = false
        init(_ inner: any KeychainItemStore) { self.inner = inner }
        func add(_ attributes: [String: Any]) -> OSStatus { inner.add(attributes) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(query, attributesToUpdate, under: context) }
        func delete(_ query: [String: Any]) -> OSStatus { inner.delete(query) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
            if query[kSecAttrAccount as String] == nil, !failed {
                failed = true
                return (errSecIO, KeychainResult(nil))
            }
            return inner.copyMatching(query, under: context)
        }
    }

    /// O `KeychainItemStore` local que MENTE ao apagar: o `delete` de uma conta `.rot.` devolve sucesso sem apagar (T17, o coletor e a gravação).
    private final class LyingDeleteKeychain: KeychainItemStore {
        private let inner: any KeychainItemStore
        var lies = true
        init(_ inner: any KeychainItemStore) { self.inner = inner }
        func add(_ attributes: [String: Any]) -> OSStatus { inner.add(attributes) }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(query, attributesToUpdate, under: context) }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { inner.copyMatching(query, under: context) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
        func delete(_ query: [String: Any]) -> OSStatus {
            if lies, (query[kSecAttrAccount as String] as? String)?.contains(".rot.") == true { return errSecSuccess }
            return inner.delete(query)
        }
    }

    private func shredder(_ world: World, metadataStore: any KeychainItemStore, files: (any ExpiryFiles)? = nil) -> ExpiryShredder {
        ExpiryShredder(files: files ?? world.lock, draftFiles: files ?? world.lock,
                       metadataKeychain: KeychainAttributeStore(store: metadataStore),
                       draftKeychain: KeychainAttributeStore(store: world.draftItems), retentionWindowDays: { nil })
    }

    @Test("T6 — a listagem do Keychain que lança: o 1º run lança, o inventário é igual e a órfã fica; o 2º run recolhe (mutante: M-listagem-do-Keychain-que-falha-vale-vazia)")
    func aFailingKeychainListingMakesTheRunThrow() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = metadataRots(world)
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let step = shredder(world, metadataStore: ListingFailsOnceKeychain(world.metadataItems))
        let inventory = world.inner.metadata.inventory

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try step.run(now: base) }
        #expect(world.inner.metadata.inventory == inventory, "a listagem que falhou não pode apagar nada")
        #expect(metadataRots(world) == live.union([orphan]))

        try step.run(now: base)
        #expect(metadataRots(world) == live)
    }

    @Test("T7 — a recusa de um candidato, em dois mundos (a 1ª e a última que o passo tenta): o run lança a recusa, a recusada fica, a outra sai, a viva fica, e o 2º run recolhe a que ficou (mutante: M-para-na-primeira-recusa)",
          arguments: [1, 2])
    func aRefusedCandidateDoesNotStopTheOthers(refusedOrdinal: Int) throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = metadataRots(world)
        let orphans: Set = [try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase),
                            try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)]
        // a ordem da listagem não é definida (§3.5): «a 1ª e a 2ª que o passo tenta apagar» se nomeiam no instante do apagar
        var attempted = 0
        var refused: String?
        world.metadataItems.onDelete = { account in
            guard orphans.contains(account) else { return }
            attempted += 1
            if attempted == refusedOrdinal { refused = account; world.metadataItems.account = account; world.metadataItems.failDeleteWith = errSecIO }
        }

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try world.expiry.run(now: base) }

        let kept = try #require(refused)
        #expect(metadataRots(world) == live.union([kept]), "a recusada fica; a outra e só ela sai; a viva fica")

        world.metadataItems.failDeleteWith = nil
        try world.expiry.run(now: base)
        #expect(metadataRots(world) == live)
    }

    @Test("T8 (caso 1, o run) — sob o lock: todo apagar do recolhimento da abertura ocorre com o lock na mão, e há pelo menos um (mutante: M-fora-do-lock)")
    func theRunDeletesUnderTheLock() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        var observed: [Bool] = []
        world.metadataItems.onDelete = { account in if account == orphan { observed.append(world.lock.isHeldByCurrentThread) } }

        try world.expiry.run(now: base)

        #expect(!observed.isEmpty, "o recolhimento não apagou a órfã")
        #expect(observed.allSatisfy { $0 }, "um apagar do recolhimento ocorreu sem o lock: \(observed)")
    }

    @Test("TASK-67, R1 — a medida A nos rascunhos (Mundo M; substitui o T9): três quedas, cada uma seguida de um processo novo — (1) a 2.ª gravação do blob, com o temporário; (2) a gravação no tick seguinte ao add, sem o temporário; (3) a 2.ª gravação do índice, com o temporário: há uma draft.key.rot.* a mais que a viva; em (1) e (3) o oráculo abre a v2 antes do run e devolve nil depois; a v1 abre, a raiz é a mesma e um 2.º run não muda nada (mutante: M-não-recolhe-rascunho)",
          arguments: [1, 2, 3])
    func theRunCollectsTheDraftOrphanOfEachFall(fallCase: Int) throws {
        let name = fallCase == 3 ? "drafts.index" : Self.draftBlob
        let withTemporary = fallCase != 2
        let inner = try fall(name: name, draft: true, complete: ["v1"], dying: "v2", leavesTemporary: withTemporary, single: true, draftDomain: true)
        let temporary = inner.files.read("blob.\(name).sb-1ebcf410-ElcUuj")
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true, reusing: inner)
        let live = try liveDraftAccount(world, name)
        #expect(draftRots(world).count == 2 && draftRots(world).contains(live), "precondição: a viva da v1 e uma draft.key.rot.* a mais, a da v2 que a queda deixou")
        if withTemporary {
            let bytes = try #require(temporary, "a morte não deixou o temporário")
            #expect(try opens(bytes, over: inner, name: name) == Data("v2".utf8), "precondição: a chave órfã abre o temporário")
        } else {
            #expect(temporary == nil, "precondição: a queda (2) não deixa o temporário")
        }
        let rootBefore = try inner.files.rootFilenames()

        try world.expiry.run(now: base)

        if let temporary { #expect(try opens(temporary, over: inner, name: name) == nil, "a chave órfã segue abrindo o temporário") }
        #expect(draftRots(world) == [live], "a órfã ficou, ou a viva saiu")
        #expect(try world.draftStore.readRotatingBlob(named: name) == Data("v1".utf8), "a v1 não abre")
        #expect(try inner.files.rootFilenames() == rootBefore, "a raiz mudou: o temporário não se apaga")
        try world.expiry.run(now: base)
        #expect(draftRots(world) == [live], "o 2.º run mudou o conjunto")
    }

    @Test("TASK-67 (a 2.ª asserção do T9, mantida) — a gravação de metadados com o gancho ligado não varre a base dos rascunhos (Mundo S): a órfã da draft.key fica; o run a recolhe (mutantes: M-varre-as-duas-bases, M-rot-em-qualquer-base)")
    func theMetadataWriteLeavesTheDraftBase() throws {
        let world = makeWorld(now: base, singleKeychain: true, sweepOnWrite: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "rascunho")
        let live = draftRots(world)
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)

        try write(world.metadataStore, world, "estado")

        #expect(draftRots(world) == live.union([orphan]), "o gancho da gravação de metadados varreu a base dos rascunhos")
        try world.expiry.run(now: base)
        #expect(draftRots(world) == live, "o run não recolheu a órfã dos rascunhos")
    }

    @Test("T12 — só as .rot. da base de metadados são candidatas: a chave de metadados em uso, a legada, a atrest.<id> e as duas da base dos rascunhos ficam, nos dois mundos (mutantes: M-prefixo-largo, M-rot-em-qualquer-base)",
          arguments: [false, true])
    func onlyTheMetadataRotAccountsAreCandidates(singleKeychain: Bool) throws {
        let world = makeWorld(now: base, singleKeychain: singleKeychain)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("estado".utf8))
        try world.draftStore.writeRotatingBlob(named: Self.draftBlob, plaintext: Data("rascunho".utf8))
        _ = try world.metadataProvider.metadataKey()   // a `metadata.key.wrapped`
        _ = try world.draftProvider.metadataKey()      // a `draft.key.wrapped`
        for account in ["metadata.key", "atrest.abc"] {
            #expect(world.metadataItems.add(SecretItemAttributes.addWrapped(service: SessionUnlock.service, account: account, data: Data(repeating: 1, count: 32))) == errSecSuccess)
        }
        func accounts() -> Set<String> { Set(world.inner.metadata.inventory.map(\.account)).union(world.inner.draft.inventory.map(\.account)) }
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let kept = accounts().subtracting([orphan])
        #expect(kept.isSuperset(of: ["metadata.key.wrapped", "metadata.key", "atrest.abc", "draft.key.wrapped"]) && kept.contains(where: { $0.hasPrefix("draft.key.rot.") }),
                "precondição: as contas que não são candidatas estão no store")

        try world.expiry.run(now: base)

        #expect(accounts() == kept, "saiu alguma conta que não é a `metadata.key.rot.` órfã (ou a órfã ficou)")
    }

    @Test("T13 — a listagem da raiz que lança não vale vazia: o run lança, a chave viva fica e o estado ainda lê (mutante: M-raiz-que-falha-vale-vazia)")
    func aFailingRootListingDoesNotMeanAnEmptyRoot() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = metadataRots(world)
        let step = shredder(world, metadataStore: world.metadataItems, files: FailingListFiles(world.lock))

        #expect(throws: FileRefused()) { try step.run(now: base) }

        #expect(metadataRots(world) == live)
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("vivo".utf8))
    }

    @Test("T17 (o coletor) — a ausência é conferida por uma nova listagem: o apagar que mente (sucesso sem apagar) faz o run lançar Failure.stillListed; com o apagar honesto conclui, e a listagem aparece duas vezes com candidato e uma sem (mutante: M-não-confere-a-ausência)")
    func theAbsenceIsCheckedByANewListing() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("vivo".utf8))
        let live = metadataRots(world)
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let lying = LyingDeleteKeychain(world.metadataItems)
        let step = shredder(world, metadataStore: lying)
        func listings() -> Int { world.inner.metadata.copyQueries.filter { $0[kSecAttrAccount as String] == nil }.count }

        #expect(throws: ExpiryShredder.Failure.stillListed) { try step.run(now: base) }
        #expect(metadataRots(world) == live.union([orphan]))

        lying.lies = false
        let afterTheLie = listings()
        try step.run(now: base)
        #expect(metadataRots(world) == live)
        #expect(listings() - afterTheLie == 2, "com candidato: a listagem e a conferência")

        let afterTheSweep = listings()
        try step.run(now: base)
        #expect(listings() - afterTheSweep == 1, "sem candidato: uma listagem só, sem a conferência")
    }

    @Test("T21 (o run) — arquivo lido sem cabeçalho rotativo não cita nada: o run não lança, a órfã sai e o arquivo não é tocado (mutante: M-sem-cabeçalho-é-indeciso)",
          arguments: ["96 bytes 0xA5", "formato antigo"])
    func aFileReadWithoutARotatingHeaderCitesNothing(withoutHeader: String) throws {
        let world = makeWorld(now: base)
        let bytes: Data
        if withoutHeader == "96 bytes 0xA5" {
            bytes = Data(repeating: 0xA5, count: 96)
            try world.lock.write(bytes, to: "blob.session.state")
        } else {
            bytes = try writeLegacyBlobWithoutRotatingFirstByte(world, name: "session.state")
        }
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        #expect(metadataRots(world).contains(orphan))

        try world.expiry.run(now: base)

        #expect(!metadataRots(world).contains(orphan), "o arquivo sem cabeçalho travou o recolhimento")
        #expect(world.lock.read("blob.session.state") == bytes, "o recolhimento tocou o arquivo")
    }

    @Test("T26 (o coletor) — o coletor não apaga a previous que o cabeçalho cita: com o cabeçalho B citando A (viva), o coletor faz ZERO apagares em A e recolhe a órfã de controle O (mutante: M-previous-não-citada)")
    func theCollectorDoesNotDeleteThePreviousTheHeaderCites() throws {
        let world = makeWorld(now: base)
        try world.metadataStore.writeRotatingBlob(named: "session.state", plaintext: Data("v1".utf8))
        let previousID = try firstWrittenID(world.lock, name: "session.state")
        try writeWithOrphanedPrevious(world.metadataStore, provider: world.metadataProvider, lock: world.lock,
                                      name: "session.state", previous: previousID, plaintext: Data("v2".utf8))
        let previousAccount = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: previousID)
        let control = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)   // depois: a anterior já está citada
        #expect(metadataRots(world).count == 3 && metadataRots(world).contains(previousAccount) && metadataRots(world).contains(control))
        #expect(world.lock.rotatingHeader(named: "session.state")?.previous == previousID, "precondição: o cabeçalho do v2 cita a A como `previous`")
        var deletes: [String: Int] = [:]
        world.metadataItems.onDelete = { account in deletes[account, default: 0] += 1 }

        try collect(world, base: SessionKeyProvider.metadataAccountBase)

        #expect(deletes[previousAccount] == nil, "o coletor apagou a `previous` que o cabeçalho cita")
        #expect(deletes[control] == 1 && deletes.count == 1, "o coletor não recolheu a órfã de controle, ou apagou mais: \(deletes)")
        #expect(metadataRots(world).contains(previousAccount) && !metadataRots(world).contains(control))
    }

    // MARK: - o órfão rotativo (spec A, §6.2) — o gancho da gravação (`beforeRotatingWrite`)
    //
    // A «porta» deste alvo é o próprio `writeRotatingBlob` do `metadataStore` sob o lock que o escritor de produção segura (G, §7.2): o `SealboxCryptoTests` não
    // alcança o `SessionService` nem o `AppGroupSessionStateStore` (o T8 caso 3, o T10 e o T18–T20 moram no `SealboxKitTests`; o T8 caso 2 aguarda o `PARE-3.md`). O gancho é o CRU do `makeWorld`.

    /// Uma gravação de `session.state` pelo store, sob o lock.
    private func write(_ store: AppGroupStore, _ world: World, _ text: String) throws {
        try world.lock.withExclusiveLock { try store.writeRotatingBlob(named: "session.state", plaintext: Data(text.utf8)) }
    }

    @Test("T15 — a gravação recolhe (a medida A-g): com o gancho ligado, a gravação completa v3 num processo novo de SUK quente recolhe a órfã da queda — o temporário deixa de abrir, as contas .rot. são exatamente {a da viva} e o v3 lê; uma 2ª gravação deixa o mesmo conjunto (mutantes: M-pula-na-gravação, M-recolhe-depois-de-cunhar)")
    func theWriteCollectsTheOrphanTheFallLeft() throws {
        let inner = try fall(name: "session.state", complete: ["v1"], dying: "v2", leavesTemporary: true, sweepOnWrite: true)
        let temporary = try #require(inner.files.read(Self.temporaryFile), "a morte não deixou o temporário")
        #expect(try opens(temporary, over: inner) == Data("v2".utf8), "precondição: a chave órfã abre o temporário, mais antigo que o vivo v3 que vem")
        let world = makeWorld(now: base, sweepOnWrite: true, reusing: inner)
        try world.metadataStore.prepareKey()   // a SUK quente: só o gancho da gravação pode colher (a abertura dela não roda: o gancho da SUK é vazio)
        func liveAccount() throws -> String {
            SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: try #require(world.lock.rotatingHeader(named: "session.state")).id)
        }

        try write(world.metadataStore, world, "v3")

        #expect(try opens(temporary, over: inner) == nil, "a chave órfã segue abrindo o temporário")
        #expect(metadataRots(world) == [try liveAccount()], "as contas .rot. não são exatamente {a da viva}")
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v3".utf8), "o v3 não lê")

        try write(world.metadataStore, world, "v4")
        #expect(metadataRots(world) == [try liveAccount()])
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v4".utf8))
    }

    @Test("T16 — a gravação recusada quando o recolhimento não conclui, e nada se cunha: a listagem do Keychain, o apagar da órfã, o arquivo não lido, a listagem da raiz e, na base draft.key, o draft.<uuid> não lido pelo coletor chamado direto (TASK-113, B2: conclui sem apagar); desligada a falha, a mesma gravação (ou o mesmo coletor) conclui (mutantes: M-engole-a-falha, M-recolhe-depois-de-cunhar, M-recolhe-depois-de-gravar, M-nil-do-draft-é-ausente)",
          arguments: ["a listagem do Keychain lança", "o apagar da órfã é recusado", "um arquivo da base está listado e não lido", "a listagem da raiz lança",
                      "o draft.<uuid> da base draft.key está listado e não lido (o coletor chamado direto)"])
    func aWriteWhoseSweepDoesNotFinishCreatesNothing(failure: String) throws {
        if failure.hasPrefix("o draft.<uuid>") {
            // a falha (4) da EMENDA-PARE-1 (linha 402 da spec): a base `draft.key` não tem gancho de gravação nesta spec (§7.3 item 1, a TASK-67), então o coletor da
            // base é chamado DIRETO com o lock na mão, o molde do T14; nada se cunha (o Keychain dos rascunhos não ganha item) e os bytes do blob ficam
            let scenario = try unreadableWorld(Self.draftBlob)
            let before = scenario.rots()
            let bytes = try #require(scenario.world.inner.files.read("blob.\(Self.draftBlob)"))
            let added = scenario.world.inner.draft.addedAttributes.count
            #expect(before.contains(scenario.orphan), "precondição: a órfã da base draft.key existe")
            scenario.world.faulty?.unreadable = ["blob.\(Self.draftBlob)"]

            // TASK-113 (B2, §6.6): na base dos rascunhos o coletor conclui sem apagar candidata nenhuma
            #expect(throws: Never.self, "na base dos rascunhos o ilegível não recusa (TASK-113, B2)") { try scenario.direct() }
            #expect(scenario.world.inner.draft.addedAttributes.count == added, "o coletor cunhou uma chave")
            #expect(scenario.rots() == before, "as contas .rot. da base draft.key mudaram, ou a órfã saiu")
            #expect(scenario.world.inner.files.read("blob.\(Self.draftBlob)") == bytes, "os bytes de blob.\(Self.draftBlob) mudaram")

            scenario.world.faulty?.unreadable = []
            try scenario.direct()
            #expect(scenario.rots() == before.subtracting([scenario.orphan]), "o mesmo coletor, com a falha desligada, não recolheu só a órfã")
            #expect(try scenario.store.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8), "o rascunho não lê")
            return
        }
        let world = makeWorld(now: base, faulty: true, sweepOnWrite: true)
        // a listagem do Keychain que lança uma vez só (o molde do T6): o gancho desta gravação lista por um Keychain que falha
        let writer = failure == "a listagem do Keychain lança"
            ? AppGroupStore(fileSystem: world.lock, sessionKey: world.metadataProvider,
                            beforeRotatingWrite: sweepHook(world.expiry, files: world.lock, keychain: KeychainAttributeStore(store: ListingFailsOnceKeychain(world.metadataItems))))
            : world.metadataStore
        try write(world.metadataStore, world, "v1")
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let before = metadataRots(world)
        let bytes = try #require(world.inner.files.read("blob.session.state"))
        let added = world.inner.metadata.addedAttributes.count
        switch failure {
        case "o apagar da órfã é recusado": world.metadataItems.account = orphan; world.metadataItems.failDeleteWith = errSecIO
        case "um arquivo da base está listado e não lido": world.faulty?.unreadable = ["blob.session.state"]
        case "a listagem da raiz lança": world.faulty?.listingFails = true
        default: break
        }

        var thrown: Error?
        do { try write(writer, world, "v2") } catch { thrown = error }

        switch failure {
        case "um arquivo da base está listado e não lido": #expect(thrown as? ExpiryShredder.Failure == ExpiryShredder.Failure.undecided, "erro: \(String(describing: thrown))")
        case "a listagem da raiz lança": #expect(thrown is FaultyAppGroupFileSystem.Injected, "erro: \(String(describing: thrown))")
        default: #expect(thrown as? SessionUnlock.Failure == SessionUnlock.Failure.keychainFailed(errSecIO), "erro: \(String(describing: thrown))")
        }
        #expect(world.inner.metadata.addedAttributes.count == added, "a gravação recusada cunhou uma chave")
        #expect(metadataRots(world) == before && before.contains(orphan), "as contas .rot. mudaram, ou a órfã saiu")
        #expect(world.inner.files.read("blob.session.state") == bytes, "os bytes de blob.session.state mudaram")

        world.metadataItems.failDeleteWith = nil
        world.faulty?.unreadable = []
        world.faulty?.listingFails = false
        try write(writer, world, "v2")
        #expect(!metadataRots(world).contains(orphan) && metadataRots(world).count == 1, "a mesma gravação, com a falha desligada, não recolheu a órfã")
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v2".utf8))
    }

    @Test("T17 (a gravação) — a ausência é conferida por uma nova listagem: o apagar que mente (sucesso sem apagar) faz a gravação lançar Failure.stillListed, nada se cunha e os bytes não mudam; com o apagar honesto conclui, e a listagem aparece duas vezes com candidato e uma sem (mutante: M-não-confere-a-ausência)")
    func theWriteChecksTheAbsenceByANewListing() throws {
        let world = makeWorld(now: base)
        try write(world.metadataStore, world, "v1")
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let lying = LyingDeleteKeychain(world.metadataItems)
        let writer = AppGroupStore(fileSystem: world.lock, sessionKey: world.metadataProvider,
                                   beforeRotatingWrite: sweepHook(world.expiry, files: world.lock, keychain: KeychainAttributeStore(store: lying)))
        let bytes = try #require(world.inner.files.read("blob.session.state"))
        let added = world.inner.metadata.addedAttributes.count
        func listings() -> Int { world.inner.metadata.copyQueries.filter { $0[kSecAttrAccount as String] == nil }.count }

        #expect(throws: ExpiryShredder.Failure.stillListed) { try write(writer, world, "v2") }
        #expect(world.inner.metadata.addedAttributes.count == added, "a gravação recusada cunhou uma chave")
        #expect(world.inner.files.read("blob.session.state") == bytes, "os bytes de blob.session.state mudaram")
        #expect(metadataRots(world).contains(orphan))

        lying.lies = false
        let afterTheLie = listings()
        try write(writer, world, "v2")
        #expect(!metadataRots(world).contains(orphan))
        #expect(listings() - afterTheLie == 2, "com candidato: a listagem e a conferência")

        let afterTheSweep = listings()
        try write(writer, world, "v3")
        #expect(listings() - afterTheSweep == 1, "sem candidato: uma listagem só, sem a conferência")
    }

    @Test("T26 (a gravação) — a gravação não apaga a previous que o cabeçalho cita antes da hora: o total de apagares na conta de A é um (o da aposentadoria da stale), e a órfã de controle sai com um apagar (mutante: M-previous-não-citada)")
    func theWriteRetiresThePreviousTheHeaderCitesExactlyOnce() throws {
        let world = makeWorld(now: base, sweepOnWrite: true)
        try write(world.metadataStore, world, "v1")
        let previousID = try firstWrittenID(world.lock, name: "session.state")
        try writeWithOrphanedPrevious(world.metadataStore, provider: world.metadataProvider, lock: world.lock,
                                      name: "session.state", previous: previousID, plaintext: Data("v2".utf8))
        let previousAccount = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: previousID)
        let control = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)   // depois: o gancho da 1ª gravação a colheria
        #expect(metadataRots(world).count == 3 && metadataRots(world).contains(previousAccount) && metadataRots(world).contains(control))
        #expect(world.lock.rotatingHeader(named: "session.state")?.previous == previousID, "precondição: o cabeçalho do v2 cita a A como `previous`")
        var deletes: [String: Int] = [:]
        world.metadataItems.onDelete = { account in deletes[account, default: 0] += 1 }

        try write(world.metadataStore, world, "v3")

        #expect(deletes[previousAccount] == 1, "A foi apagada \(deletes[previousAccount] ?? 0) vez(es): o coletor a apagou antes da aposentadoria da stale")
        #expect(deletes[control] == 1, "a órfã de controle não saiu com um apagar: o coletor não rodou nesta gravação, ou apagou mais de uma vez")
        #expect(!metadataRots(world).contains(previousAccount) && !metadataRots(world).contains(control))
        #expect(try world.metadataStore.readRotatingBlob(named: "session.state") == Data("v3".utf8))
    }

    @Test("T8 (caso 2, a gravação) — sob o lock: a órfã sai de dentro do writeRotatingBlob, com o lock na mão de quem grava (mutante: M-pula-na-gravação)")
    func theWriteDeletesUnderTheLock() throws {
        let world = makeWorld(now: base, sweepOnWrite: true)
        try write(world.metadataStore, world, "v1")
        let orphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        var observed: [Bool] = []
        world.metadataItems.onDelete = { account in if account == orphan { observed.append(world.lock.isHeldByCurrentThread) } }

        try write(world.metadataStore, world, "v2")

        #expect(!observed.isEmpty, "a gravação não apagou a órfã")
        #expect(observed.allSatisfy { $0 }, "um apagar da gravação ocorreu sem o lock: \(observed)")
    }

    // MARK: - TASK-67 (§9, §16.8 U5) — o Mundo S: o `run` com a seção de D, e a gravação dos rascunhos com o gancho sob D
    //
    // Os testes afirmam o erro DA CAMADA CRYPTO (o que o gancho CRU e o `run` lançam neste alvo); a tradução para o `SealboxError.orphanSweepIncomplete` é do fecho do
    // grafo e se afirma no `SealboxKitTests` (EMENDA-R6-R19-R20-1211.md).

    private static let otherDraftBlob = "draft.00000000-0000-0000-0000-000000000002"

    private func draftRots(_ world: World) -> Set<String> { rots(world.inner.draft, base: SessionKeyProvider.draftAccountBase) }

    /// A conta da chave que o cabeçalho de `name` cita como atual.
    private func liveDraftAccount(_ world: World, _ name: String) throws -> String {
        draftKeyAccount(try #require(world.draftLock.rotatingHeader(named: name)).id)
    }

    /// A gravação de um rascunho no Mundo S: sob D, como o `DraftService.writeRotating` (U3); o gancho do store roda com D na mão.
    private func saveDraft(_ world: World, _ name: String, _ text: String, store: AppGroupStore? = nil) throws {
        try world.draftLock.withExclusiveLock { try (store ?? world.draftStore).writeRotatingBlob(named: name, plaintext: Data(text.utf8)) }
    }

    /// O passo do Mundo S com o `draftFiles` trocado (o D que lança na listagem).
    private func shredderS(_ world: World, draftFiles: any ExpiryFiles) -> ExpiryShredder {
        ExpiryShredder(files: world.lock, draftFiles: draftFiles,
                       metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                       draftKeychain: KeychainAttributeStore(store: world.draftItems), retentionWindowDays: { nil })
    }

    @Test("TASK-67, R2 — a viva sobrevive (Mundo S): com uma órfã presente, depois do run o rascunho e o índice abrem e as contas das suas id existem; o coletor da base sob D, com um cabeçalho que cita uma previous viva, deixa a id e a previous (mutante: M-recolhe-a-viva)")
    func theLiveDraftKeysSurviveTheRun() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, "drafts.index", "índice")
        try saveDraft(world, Self.draftBlob, "rascunho")
        let live = draftRots(world)
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        #expect(live.count == 2 && draftRots(world) == live.union([orphan]))

        try world.expiry.run(now: base)

        #expect(draftRots(world) == live, "uma viva saiu, ou a órfã ficou")
        #expect(try world.draftStore.readRotatingBlob(named: "drafts.index") == Data("índice".utf8))
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8))

        // a previous citada: o coletor chamado direto sob D (o M5 do run a aposentaria antes)
        let previousID = try firstWrittenID(world.draftLock, name: Self.draftBlob)
        try writeWithOrphanedPrevious(world.draftStore, provider: world.draftProvider, lock: world.draftLock,
                                      name: Self.draftBlob, previous: previousID, plaintext: Data("rascunho 2".utf8))
        let cited = draftRots(world)
        _ = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        try world.draftLock.withExclusiveLock {
            try world.expiry.collectUncitedKeys(base: SessionKeyProvider.draftAccountBase, in: world.draftLock, keychain: KeychainAttributeStore(store: world.draftItems))
        }
        #expect(cited.contains(draftKeyAccount(previousID)) && draftRots(world) == cited, "a id ou a previous que o cabeçalho cita saiu, ou a órfã ficou")
    }

    @Test("TASK-67, R3 — a citação vem de todos os arquivos da base (Mundo S): dois rascunhos, o índice e uma órfã; depois do run os três abrem e só a órfã saiu (mutante: M-só-este-blob)")
    func theCitationComesFromEveryFileOfTheDraftBase() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, "drafts.index", "índice")
        try saveDraft(world, Self.draftBlob, "um")
        try saveDraft(world, Self.otherDraftBlob, "dois")
        let live = draftRots(world)
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        #expect(live.count == 3 && draftRots(world) == live.union([orphan]))

        try world.expiry.run(now: base)

        #expect(draftRots(world) == live, "uma viva saiu, ou a órfã ficou")
        #expect(try world.draftStore.readRotatingBlob(named: "drafts.index") == Data("índice".utf8))
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("um".utf8))
        #expect(try world.draftStore.readRotatingBlob(named: Self.otherDraftBlob) == Data("dois".utf8))
    }

    @Test("TASK-67, R4 — bases cruzadas, store único (Mundo S): a metadata.key.rot.<viva>, a metadata.key.wrapped, a draft.key.wrapped, a draft.key legada, uma atrest.<id>, a draft.key.rot.<viva> e uma órfã de cada base; depois do run saem só as duas órfãs (mutantes: M-prefixo-largo-rascunho, M-cruza-bases)")
    func theRunTakesOnlyTheTwoOrphansAcrossBothBases() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try write(world.metadataStore, world, "estado")
        try saveDraft(world, Self.draftBlob, "rascunho")
        _ = try world.metadataProvider.metadataKey()   // a `metadata.key.wrapped`
        _ = try world.draftProvider.metadataKey()      // a `draft.key.wrapped`
        for account in ["draft.key", "atrest.abc"] {
            #expect(world.metadataItems.add(SecretItemAttributes.addWrapped(service: SessionUnlock.service, account: account, data: Data(repeating: 1, count: 32))) == errSecSuccess)
        }
        func accounts() -> Set<String> { Set(world.inner.metadata.inventory.map(\.account)) }
        let orphans: Set = [try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase),
                            try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)]
        let kept = accounts().subtracting(orphans)
        #expect(kept.isSuperset(of: ["metadata.key.wrapped", "draft.key.wrapped", "draft.key", "atrest.abc"]) && metadataRots(world).count == 2 && draftRots(world).count == 2,
                "precondição: as contas que não são candidatas e uma viva e uma órfã de cada base")

        try world.expiry.run(now: base)

        #expect(accounts() == kept, "saiu uma conta que não é órfã, ou uma órfã ficou")
    }

    @Test("TASK-67, R5 — o ilegível não vale ausente (Mundo S, o FaultyAppGroupFileSystem por baixo dos locks; TASK-113, B2: a base dos rascunhos não recusa): com o blob de um rascunho listado e não lido e uma órfã de cada base, o run conclui, a de rascunho fica e a de metadados sai; a gravação de outro rascunho grava e não apaga candidata nenhuma; legível de novo, o 2.º run recolhe a órfã (mutantes: M-ilegível-é-ausente-rascunho, M-aborta-tudo, M-bloqueia)")
    func anUnreadableDraftIsNotAbsentAndTheWriteGoesOn() throws {
        let world = makeWorld(now: base, singleKeychain: true, faulty: true, draftDomain: true)
        try write(world.metadataStore, world, "estado")
        try saveDraft(world, Self.draftBlob, "rascunho")
        let draftOrphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        let metadataOrphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        let draftBefore = draftRots(world)
        world.faulty?.unreadable = ["blob.\(Self.draftBlob)"]

        #expect(throws: Never.self, "o run lançou com o rascunho ilegível (TASK-113, B2)") { try world.expiry.run(now: base) }
        #expect(draftRots(world) == draftBefore && draftBefore.contains(draftOrphan), "a órfã de rascunho saiu com o arquivo não lido")
        #expect(!metadataRots(world).contains(metadataOrphan), "a órfã de metadados ficou: o ilegível dos rascunhos parou as outras passadas")

        #expect(throws: Never.self, "a gravação de outro rascunho lançou (TASK-113, B2)") { try saveDraft(world, Self.otherDraftBlob, "outro") }
        #expect(draftRots(world).isSuperset(of: draftBefore), "a gravação com o arquivo não lido apagou uma candidata: \(draftBefore.subtracting(draftRots(world)))")
        #expect(try world.draftStore.readRotatingBlob(named: Self.otherDraftBlob) == Data("outro".utf8), "a gravação não gravou")

        world.faulty?.unreadable = []
        try world.expiry.run(now: base)
        #expect(!draftRots(world).contains(draftOrphan), "legível de novo, o 2.º run não recolheu a órfã")
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("rascunho".utf8), "o rascunho legível de novo não abre")
    }

    @Test("TASK-67, R7 — a recusa de um candidato (Mundo S): duas órfãs de rascunho, e a N-ésima tentada é recusada (N = 1 e N = 2): o run lança a recusa, a recusada fica e a outra sai; a gravação seguinte lança a mesma recusa sem cunhar; sem a recusa, o 2.º run recolhe (mutante: M-para-na-primeira-recusa)",
          arguments: [1, 2])
    func aRefusedDraftCandidateDoesNotStopTheOthers(refusedOrdinal: Int) throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "vivo")
        let live = draftRots(world)
        let orphans: Set = [try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase),
                            try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)]
        // a ordem da listagem não é definida (§3.5 da irmã): «a 1.ª e a 2.ª que o passo tenta apagar» se nomeiam no instante do apagar
        var attempted = 0
        var refused: String?
        world.draftItems.onDelete = { account in
            guard orphans.contains(account) else { return }
            attempted += 1
            if attempted == refusedOrdinal { refused = account; world.draftItems.account = account; world.draftItems.failDeleteWith = errSecIO }
        }

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try world.expiry.run(now: base) }
        let kept = try #require(refused)
        #expect(draftRots(world) == live.union([kept]), "a recusada fica; a outra e só ela sai; a viva fica")

        let added = world.inner.draft.addedAttributes.count
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try saveDraft(world, Self.otherDraftBlob, "outro") }
        #expect(world.inner.draft.addedAttributes.count == added, "a gravação recusada cunhou uma chave")

        world.draftItems.failDeleteWith = nil
        try world.expiry.run(now: base)
        #expect(draftRots(world) == live)
    }

    @Test("TASK-67, R8 — sob os locks, o de cada um (Mundo S): no run, todo apagar do coletor dos rascunhos ocorre com G e D na mão, e há ao menos um; na gravação de um rascunho, todo apagar da varredura ocorre com D na mão e sem G (mutantes: M-fora-do-lock, M-grava-sob-G)")
    func theDraftCollectorDeletesUnderItsLocks() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "vivo")
        var observed: [(g: Bool, d: Bool)] = []
        var orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        world.draftItems.onDelete = { account in if account == orphan { observed.append((world.lock.isHeldByCurrentThread, world.draftLock.isHeldByCurrentThread)) } }

        try world.expiry.run(now: base)
        #expect(!observed.isEmpty, "o run não apagou a órfã")
        #expect(observed.allSatisfy { $0.g && $0.d }, "um apagar do coletor dos rascunhos no run ocorreu sem G ou sem D: \(observed)")

        observed = []
        orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        try saveDraft(world, Self.otherDraftBlob, "outro")
        #expect(!observed.isEmpty, "a gravação não apagou a órfã")
        #expect(observed.allSatisfy { !$0.g && $0.d }, "um apagar da varredura da gravação ocorreu sem D, ou com G: \(observed)")
    }

    @Test("TASK-67, R9 — a listagem da raiz dos rascunhos que lança não vale vazia (Mundo S, o FailingListFiles sobre o draftFiles): o run lança, a chave viva do rascunho fica e o rascunho abre (mutante: M-raiz-que-falha-vale-vazia)")
    func aFailingDraftRootListingDoesNotMeanAnEmptyRoot() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "vivo")
        let live = draftRots(world)
        let step = shredderS(world, draftFiles: FailingListFiles(world.draftLock))

        #expect(throws: FileRefused()) { try step.run(now: base) }

        #expect(draftRots(world) == live)
        #expect(try world.draftStore.readRotatingBlob(named: Self.draftBlob) == Data("vivo".utf8))
    }

    /// O tiro único se consome na 1.ª leitura do arquivo: o `run` lê os cabeçalhos dos rascunhos na passada 1 (sob G, o M5, `ExpiryShredder.purgeRotatingBlobs`) antes do coletor; por isso o
    /// tiro se arma para o coletor chamado direto sob D e para a gravação (o gancho é a 1.ª linha do `writeRotatingBlob`), o molde do T22; o `run` entra no controle, com o ilegível permanente.
    @Test("TASK-67, R24 — uma leitura só nos rascunhos (Mundo S, o tiro único), no blob do argumento (TASK-113, B2: a base dos rascunhos não recusa): o coletor da base sob D conclui, nenhuma draft.key.rot.* sai e o rascunho abre; a gravação de outro rascunho com o tiro grava sem apagar; controle: o ilegível permanente, pelo run, conclui sem apagar; sem o tiro, o coletor recolhe a órfã (mutante: M-duas-leituras)",
          arguments: ["drafts.index", "draft.00000000-0000-0000-0000-000000000001"])
    func theDraftCollectorReadsEachHeaderOnce(blob: String) throws {
        let world = makeWorld(now: base, singleKeychain: true, faulty: true, draftDomain: true)
        try saveDraft(world, "drafts.index", "índice")
        try saveDraft(world, Self.draftBlob, "rascunho")
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        let before = draftRots(world)
        func collectUnderD() throws {
            try world.draftLock.withExclusiveLock {
                try world.expiry.collectUncitedKeys(base: SessionKeyProvider.draftAccountBase, in: world.draftLock, keychain: KeychainAttributeStore(store: world.draftItems))
            }
        }

        // TASK-113 (B2, §6.6): na base dos rascunhos o arquivo não lido não lança; nenhuma candidata sai
        world.faulty?.unreadableOnce = ["blob.\(blob)"]
        #expect(throws: Never.self, "o coletor lançou com o tiro (TASK-113, B2)") { try collectUnderD() }
        #expect(world.faulty?.unreadableOnce.isEmpty == true, "o tiro não foi gasto pelo coletor (o teste não prova nada)")
        #expect(draftRots(world) == before, "a 2.ª leitura leu «sem cabeçalho»: uma chave viva virou candidata e saiu")
        #expect(try world.draftStore.readRotatingBlob(named: blob) != nil, "o rascunho não abre")

        world.faulty?.unreadableOnce = ["blob.\(blob)"]
        #expect(throws: Never.self, "a gravação com o tiro lançou (TASK-113, B2)") { try saveDraft(world, Self.otherDraftBlob, "outro") }
        let written = draftRots(world)
        #expect(written.isSuperset(of: before), "a gravação com o tiro apagou: \(before.subtracting(written))")
        #expect(try world.draftStore.readRotatingBlob(named: Self.otherDraftBlob) == Data("outro".utf8), "a gravação com o tiro não gravou")

        world.faulty?.unreadableOnce = []
        world.faulty?.unreadable = ["blob.\(blob)"]
        #expect(throws: Never.self, "o run lançou com o ilegível permanente (TASK-113, B2)") { try world.expiry.run(now: base) }
        #expect(draftRots(world) == written)

        world.faulty?.unreadable = []
        try collectUnderD()
        #expect(draftRots(world) == written.subtracting([orphan]))
    }

    @Test("TASK-67, R26 (ii) e (iii) — o A1 roda com ou sem a varredura, e só na seção de D (Mundo S, com janela; files e draftFiles sobre a mesma raiz): com a varredura que não recolhe (o índice listado e não lido), o vencido sai (arquivo e chave), a previous dele sai, a órfã fica e o run conclui (TASK-113, B2); com a varredura boa, a órfã e o vencido saem; a chave do vencido (e a órfã) saem com G e D na mão, nunca pela passada 1 (mutantes: M-A1-só-com-swept, M-A1-na-passada-1)",
          arguments: [true, false])
    func theExpiredDraftGoesWithOrWithoutTheSweep(sweepRefused: Bool) throws {
        let world = makeWorld(now: base, windowConfig: Data([1]), singleKeychain: true, faulty: true, draftDomain: true)   // 1 dia
        try saveDraft(world, "drafts.index", "índice")
        try saveDraft(world, Self.draftBlob, "v1")
        let previousID = try firstWrittenID(world.draftLock, name: Self.draftBlob)
        try writeWithOrphanedPrevious(world.draftStore, provider: world.draftProvider, lock: world.draftLock,
                                      name: Self.draftBlob, previous: previousID, plaintext: Data("v2".utf8))
        let previous = draftKeyAccount(previousID)
        let current = try liveDraftAccount(world, Self.draftBlob)
        let index = try liveDraftAccount(world, "drafts.index")
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        #expect(draftRots(world) == [index, previous, current, orphan], "precondição: a do índice, a previous e a atual do vencido, e a órfã")
        var observed: [String: (g: Bool, d: Bool)] = [:]
        world.draftItems.onDelete = { account in
            if account == orphan || account == current { observed[account] = (world.lock.isHeldByCurrentThread, world.draftLock.isHeldByCurrentThread) }
        }
        if sweepRefused { world.faulty?.unreadable = ["blob.drafts.index"] }
        world.clock.now = base + 36 * 3_600   // o vencido tem 36 h (> 1 dia); o índice não vence (a janela só vence rascunho)

        if sweepRefused {
            // TASK-113 (B2 e B1-ii, §6.6): o índice não lido não recusa e não deixa a idade rodar; a órfã fica
            #expect(throws: Never.self, "o run lançou com o índice não lido (TASK-113, B2)") { try world.expiry.run(now: world.clock.now) }
            #expect(draftRots(world) == [index, orphan], "com o índice não lido, o vencido (a atual ou a previous) ficou, ou a órfã saiu")
        } else {
            try world.expiry.run(now: world.clock.now)
            #expect(draftRots(world) == [index], "com a varredura boa, a órfã ou o vencido ficou")
        }
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") == nil, "o arquivo do vencido ficou")
        #expect(observed[current].map { $0.g && $0.d } == true, "a chave do vencido não saiu com G e D na mão (a passada 1?): \(observed)")
        if !sweepRefused { #expect(observed[orphan].map { $0.g && $0.d } == true, "a órfã não saiu com G e D na mão: \(observed)") }
    }

    @Test("TASK-113 (B1-ii, §6.6) — o limite exato da idade (Mundo S, janela de 1 dia): a chave do rascunho listado e não lido, que nenhum cabeçalho lido cita, fica com 86.400 s cravados desde a criação e sai com 86.401 s; o arquivo fica (mutante: o `>` da idade virar `>=`)")
    func uncitedDraftKeyExpiresOnlyAfterTheExactWindow() throws {
        let world = makeWorld(now: base, windowConfig: Data([1]), singleKeychain: true, faulty: true, draftDomain: true)   // 1 dia
        try saveDraft(world, Self.draftBlob, "rascunho")
        let account: String = try liveDraftAccount(world, Self.draftBlob)
        let faulty: FaultyAppGroupFileSystem = try #require(world.faulty)
        faulty.unreadable = ["blob.\(Self.draftBlob)"]   // sem cabeçalho lido: o A1 não o vê, e o coletor não apaga; só a idade decide

        world.clock.now = base + 86_400
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world) == [account], "a chave sem citação saiu na janela exata")

        world.clock.now = base + 86_401
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world).isEmpty, "a chave sem citação ficou depois da janela")
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") != nil, "a idade apagou o arquivo, e só a chave sai")
    }

    /// O mesmo limite na janela de 7 dias, no outro ponto que conta a idade (`purgeAgedUncitedDraftKeys`). Bug plantado: o `>` da idade virar `>=` ⇒ `✘` nos 7 dias cravados.
    @Test("TASK-113 (B1-ii, §6.6) — a janela de 7 dias: a chave do rascunho listado e não lido, que nenhum cabeçalho lido cita, fica um segundo antes dos 7 dias da criação e com eles cravados, e sai um segundo depois; o arquivo fica")
    func uncitedDraftKeyExpiresOnlyAfterTheExactSevenDayWindow() throws {
        let world = makeWorld(now: base, windowConfig: Data([7]), singleKeychain: true, faulty: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "rascunho")
        let account: String = try liveDraftAccount(world, Self.draftBlob)
        let faulty: FaultyAppGroupFileSystem = try #require(world.faulty)
        faulty.unreadable = ["blob.\(Self.draftBlob)"]   // sem cabeçalho lido: só a idade decide, como no teste acima

        for kept: TimeInterval in [7 * Self.day - 1, 7 * Self.day] {
            world.clock.now = base + kept
            try world.expiry.run(now: world.clock.now)
            #expect(draftRots(world) == [account], "a chave sem citação saiu com \(kept) s")
        }

        world.clock.now = base + 7 * Self.day + 1
        try world.expiry.run(now: world.clock.now)
        #expect(draftRots(world).isEmpty, "a chave sem citação ficou depois da janela")
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") != nil, "a idade apagou o arquivo, e só a chave sai")
    }

    @Test("TASK-67, R31 — a prioridade do ocupado de D no run (Mundo S, com janela): com D ocupado e a passada 1 de G que falha (a recusa de apagar a previous do session.state), o run lança AppGroupLockBusy, e não a falha de G; a passada 1 e o M6 de metadados rodaram e o A1 não (o vencido e a chave dele ficam); controles: só a falha de G lança essa falha, só o D ocupado lança o ocupado, sem as duas não lança e o vencido sai (mutante: M-ocupado-escondido-pela-recusa)",
          arguments: [true, false], [true, false])
    func theDraftLockBusyWinsOverTheFirstFailure(busy: Bool, sessionPassFails: Bool) throws {
        let world = makeWorld(now: base, windowConfig: Data([1]), singleKeychain: true, draftDomain: true)   // 1 dia
        try write(world.metadataStore, world, "v1")
        let previousID = try firstWrittenID(world.lock, name: "session.state")
        try writeWithOrphanedPrevious(world.metadataStore, provider: world.metadataProvider, lock: world.lock,
                                      name: "session.state", previous: previousID, plaintext: Data("v2".utf8))
        let metadataPrevious = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.metadataAccountBase, id: previousID)
        try saveDraft(world, Self.draftBlob, "vencido")
        let expiredKey = try liveDraftAccount(world, Self.draftBlob)
        let metadataOrphan = try plantOrphan(world.metadataProvider, base: SessionKeyProvider.metadataAccountBase)
        if sessionPassFails { world.metadataItems.account = metadataPrevious; world.metadataItems.failDeleteWith = errSecIO }
        world.separate?.busy = busy
        world.clock.now = base + 36 * 3_600

        var thrown: Error?
        do { try world.expiry.run(now: world.clock.now) } catch { thrown = error }

        switch (busy, sessionPassFails) {
        case (true, _): #expect(thrown as? AppGroupLockBusy == AppGroupLockBusy(contended: true), "erro: \(String(describing: thrown))")
        case (false, true): #expect(thrown as? SessionUnlock.Failure == SessionUnlock.Failure.keychainFailed(errSecIO), "erro: \(String(describing: thrown))")
        case (false, false): #expect(thrown == nil, "erro: \(String(describing: thrown))")
        }
        #expect(!metadataRots(world).contains(metadataOrphan), "o M6 de metadados não rodou")
        #expect(metadataRots(world).contains(metadataPrevious) == sessionPassFails, "a passada 1 de G não rodou, ou a recusa não segurou a previous")
        let expiredStays = world.inner.files.read("blob.\(Self.draftBlob)") != nil && draftRots(world).contains(expiredKey)
        #expect(expiredStays == busy, busy ? "o A1 rodou com D ocupado" : "o vencido não saiu com D livre")
    }

    // MARK: - TASK-67 (§9, o resto da U4; EMENDA-R6-R19-R20-1211.md) — a gravação dos rascunhos varre: o Mundo M e o Mundo S, com o erro da camada crypto

    /// Um `draftStore` do Mundo S cujo gancho lista e apaga pelo Keychain dado (o que falha uma vez, o que mente).
    private func draftWriter(_ world: World, keychain: any KeychainItemStore) -> AppGroupStore {
        AppGroupStore(fileSystem: world.draftLock, sessionKey: world.draftProvider,
                      beforeRotatingWrite: sweepHook(world.expiry, base: SessionKeyProvider.draftAccountBase, files: world.draftLock,
                                                     keychain: KeychainAttributeStore(store: keychain)))
    }

    @Test("TASK-67, R19 — a gravação dos rascunhos recolhe a órfã sem run (Mundo M): depois da queda (2) e de um processo novo com a SUK quente, a gravação de OUTRO rascunho recolhe a órfã antes de cunhar — o apagar dela vem antes do add da chave nova — e as contas .rot. dos rascunhos ficam exatamente as duas vivas (mutantes: M-varre-depois-de-gravar, M-varre-só-no-run)")
    func theDraftWriteCollectsTheOrphanWithoutTheRun() throws {
        let inner = try fall(name: Self.draftBlob, draft: true, complete: ["v1"], dying: "v2", single: true, draftDomain: true)
        let recorder = DeathClock()   // sem morte: só registra os ticks do processo novo
        let world = makeWorld(now: base, death: recorder, singleKeychain: true, draftDomain: true, reusing: inner)
        let live = try liveDraftAccount(world, Self.draftBlob)
        let fallen = draftRots(world).subtracting([live])
        let orphan = try #require(fallen.count == 1 ? fallen.first : nil, "precondição: a queda deixou uma draft.key.rot.* a mais que a viva")
        try world.draftProvider.warmUnlock()   // a SUK quente: só o gancho da gravação pode colher (o gancho da SUK deste mundo é vazio)

        try saveDraft(world, Self.otherDraftBlob, "outro")

        let otherLive = try liveDraftAccount(world, Self.otherDraftBlob)
        #expect(draftRots(world) == [live, otherLive], "a órfã ficou depois da gravação, ou uma viva saiu")
        let ticks = recorder.ticks.filter { $0.port == MortalKeychainItemStore.port }
        let deleted = try #require(ticks.firstIndex { $0.call == "delete" && $0.name.hasSuffix("/\(orphan)") }, "a gravação não apagou a órfã")
        let added = try #require(ticks.firstIndex { $0.call == "add" && $0.name.hasSuffix("/\(otherLive)") }, "a chave nova não aparece no registro")
        #expect(deleted < added, "o apagar da órfã veio depois do add da chave nova: \(ticks.map { "\($0.call) \($0.name)" })")
        #expect(try world.draftStore.readRotatingBlob(named: Self.otherDraftBlob) == Data("outro".utf8))
    }

    @Test("TASK-67, R6 — a listagem do Keychain que lança, uma vez (Mundo S): o 1.º run lança, nada sai e a órfã fica, o 2.º recolhe; a gravação de um rascunho no mesmo estado lança a mesma falha (keychainFailed) sem cunhar nem gravar, e a seguinte grava e recolhe (mutante: M-listagem-que-falha-vale-vazia)")
    func aFailingDraftKeychainListingMakesTheRunAndTheWriteThrow() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "vivo")
        let live = draftRots(world)
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        let step = ExpiryShredder(files: world.lock, draftFiles: world.draftLock,
                                  metadataKeychain: KeychainAttributeStore(store: world.metadataItems),
                                  draftKeychain: KeychainAttributeStore(store: ListingFailsOnceKeychain(world.draftItems)), retentionWindowDays: { nil })
        let inventory = world.inner.draft.inventory

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try step.run(now: base) }
        #expect(world.inner.draft.inventory == inventory, "a listagem que falhou não pode apagar nada")
        #expect(draftRots(world) == live.union([orphan]))
        try step.run(now: base)
        #expect(draftRots(world) == live, "o 2.º run não recolheu a órfã")

        let second = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        let writer = draftWriter(world, keychain: ListingFailsOnceKeychain(world.draftItems))
        let added = world.inner.draft.addedAttributes.count
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecIO)) { try saveDraft(world, Self.otherDraftBlob, "outro", store: writer) }
        #expect(world.inner.draft.addedAttributes.count == added, "a gravação recusada cunhou uma chave")
        #expect(world.inner.files.read("blob.\(Self.otherDraftBlob)") == nil, "a gravação recusada gravou o arquivo")
        try saveDraft(world, Self.otherDraftBlob, "outro", store: writer)
        #expect(!draftRots(world).contains(second), "a gravação seguinte não recolheu a órfã")
        #expect(try world.draftStore.readRotatingBlob(named: Self.otherDraftBlob) == Data("outro".utf8))
    }

    @Test("TASK-67, R20 — a ausência conferida pela nova listagem, na gravação (Mundo S): com o apagar que mente, a gravação lança Failure.stillListed sem cunhar nem mudar os bytes; com o apagar de verdade, grava e recolhe; a listagem aparece duas vezes com candidato e uma sem (mutante: M-sem-conferir-ausência)")
    func theDraftWriteChecksTheAbsenceByANewListing() throws {
        let world = makeWorld(now: base, singleKeychain: true, draftDomain: true)
        try saveDraft(world, Self.draftBlob, "v1")
        let orphan = try plantOrphan(world.draftProvider, base: SessionKeyProvider.draftAccountBase)
        let lying = LyingDeleteKeychain(world.draftItems)
        let writer = draftWriter(world, keychain: lying)
        let bytes = try #require(world.inner.files.read("blob.\(Self.draftBlob)"))
        let added = world.inner.draft.addedAttributes.count
        func listings() -> Int { world.inner.draft.copyQueries.filter { $0[kSecAttrAccount as String] == nil }.count }

        #expect(throws: ExpiryShredder.Failure.stillListed) { try saveDraft(world, Self.draftBlob, "v2", store: writer) }
        #expect(world.inner.draft.addedAttributes.count == added, "a gravação recusada cunhou uma chave")
        #expect(world.inner.files.read("blob.\(Self.draftBlob)") == bytes, "os bytes do rascunho mudaram")
        #expect(draftRots(world).contains(orphan))

        lying.lies = false
        let afterTheLie = listings()
        try saveDraft(world, Self.draftBlob, "v2", store: writer)
        #expect(!draftRots(world).contains(orphan))
        #expect(listings() - afterTheLie == 2, "com candidato: a listagem e a conferência")

        let afterTheSweep = listings()
        try saveDraft(world, Self.draftBlob, "v3", store: writer)
        #expect(listings() - afterTheSweep == 1, "sem candidato: uma listagem só, sem a conferência")
    }
}
