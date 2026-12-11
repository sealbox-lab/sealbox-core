#if DEBUG
import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A sonda de aparelho (`implementacao/briefs/sonda-de-aparelho.md`, v3, P2 — só em DEBUG): o gancho que avisa a ENTRADA e a SAÍDA da seção
/// crítica da criação e do restore (o `lock.withExclusiveLock` seguido de `requireNoIdentity`). O arquivo inteiro é `#if DEBUG`: o
/// `verify release` compila o kit em Release, e o gancho não existe lá.
@Suite("Sonda de aparelho (v3) — o gancho da seção crítica da criação e do restore (DEBUG)")
struct DeviceProbeSectionKitTests {
    /// Um aviso do gancho: `entering` = entrou (`true`) ou saiu (`false`) da seção; `locked` = o lock do App Group estava tomado nesse instante
    /// (G4 r36, T-B: a ordem `[true, false]` sozinha não prova que o gancho mora DENTRO do `lock.withExclusiveLock`).
    private struct Notice: Equatable {
        let entering: Bool
        let locked: Bool
    }

    /// Quem recebe os avisos do gancho.
    private final class Events: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [Notice] = []
        var all: [Notice] { lock.withLock { seen } }
        func append(_ entering: Bool, locked: Bool) { lock.withLock { seen.append(Notice(entering: entering, locked: locked)) } }
    }

    /// Os dois avisos de uma seção que deu certo: entrou e saiu, ambos com o lock tomado.
    private let insideTheLock = [Notice(entering: true, locked: true), Notice(entering: false, locked: true)]

    private func make(items: any KeychainItemStore = InMemoryKeychainItemStore(),
                      lock: InMemoryAppGroupFileSystem = InMemoryAppGroupFileSystem()) -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                certEpoch: 1, notAfter: 1_820_000_000)
    }

    /// O observador lê o `isLocked` do `fs` que a montagem usa como lock, no instante de cada aviso.
    private func observed(_ keyStore: KeychainEnclaveKeyStore, lock fs: InMemoryAppGroupFileSystem) -> Events {
        let events = Events()
        keyStore.deviceProbeSection.set { events.append($0, locked: fs.isLocked) }
        return events
    }

    @Test("a criação que dá certo avisa UMA entrada e UMA saída, nesta ordem, as duas com o lock tomado")
    func creationFiresEntryAndExitOnce() throws {
        let fs = InMemoryAppGroupFileSystem()
        let ks = make(lock: fs)
        let events = observed(ks, lock: fs)
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(events.all == insideTheLock)
    }

    @Test("o restore que dá certo avisa UMA entrada e UMA saída, nesta ordem, as duas com o lock tomado")
    func restoreFiresEntryAndExitOnce() throws {
        let src = make()
        _ = try src.generateIdentity(name: "Eu", hardwareMode: .software)
        let material = try src.exportableForBackup(context: .absent)
        let fs = InMemoryAppGroupFileSystem()
        let target = make(lock: fs)
        let events = observed(target, lock: fs)
        _ = try target.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: {})
        #expect(events.all == insideTheLock)
    }

    @Test("a corrida: o requireNoIdentity lança DENTRO da seção — a entrada e a saída saem, e a chamada lança identityExists")
    func exitFiresWhenRequireNoIdentityThrowsInsideTheSection() throws {
        let items = InMemoryKeychainItemStore()
        let fs = InMemoryAppGroupFileSystem()
        let a = make(items: items, lock: fs), b = make(items: items, lock: fs)
        let events = observed(a, lock: fs)
        fs.beforeNextAcquisition = { _ = try? b.generateIdentity(name: "Bia", hardwareMode: .software) }
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) { _ = try a.generateIdentity(name: "Ana", hardwareMode: .software) }
        #expect(events.all == insideTheLock, "a saída não saiu quando a seção terminou por erro")
    }

    @Test("o gate barato antes do lock (identidade já existe) lança SEM entrada: nenhum aviso")
    func cheapGateFiresNothing() throws {
        let items = InMemoryKeychainItemStore()
        let first = make(items: items)
        _ = try first.generateIdentity(name: "Ana", hardwareMode: .software)
        let secondFs = InMemoryAppGroupFileSystem()
        let second = make(items: items, lock: secondFs)
        let events = observed(second, lock: secondFs)
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) { _ = try second.generateIdentity(name: "Bia", hardwareMode: .software) }
        #expect(events.all.isEmpty)
    }

    @Test("o observador é da montagem: o de uma instância não recebe a seção de outra; desligar (nil) cala")
    func observerIsPerInstance() throws {
        let fsA = InMemoryAppGroupFileSystem()
        let a = make(lock: fsA), b = make()
        let eventsA = observed(a, lock: fsA)
        _ = try b.generateIdentity(name: "Bia", hardwareMode: .software)
        #expect(eventsA.all.isEmpty, "o observador vazou para outra montagem")
        a.deviceProbeSection.set(nil)
        _ = try a.generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(eventsA.all.isEmpty, "o observador desligado ainda recebeu")
    }
}
#endif
