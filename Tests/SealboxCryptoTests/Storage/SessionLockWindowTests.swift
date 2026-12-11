import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// AT111-01 (TASK-35) — o intervalo entre as limpezas do `SessionKeyProvider.lock()`. Na ordem ANTIGA (a chave de dados saía antes da SUK), a leitura
/// que começava entre as duas já pegava a geração nova e achava a SUK de antes: devolvia a chave ao cache, e a SUK saía em seguida (a chave no cache
/// com a SUK fria). Na ordem de HOJE (a SUK antes da chave, `lock(_:)`), a mesma leitura cai entre a SUK e a chave: acha a chave ainda no cache, não
/// guarda nada, e a limpeza seguinte a tira. Nas duas, ela não pode deixar a chave no cache com a SUK fria. O intervalo se abre por EVENTO
/// (`SessionKeyCache.afterClear`, só em Debug), e a leitura é a de produção. A fachada está no `SessionLockWindowFacadeTests`.
/// Sem `DEBUG` (a compilação em Release) os testes com o gancho não existem: só o controle roda.
@Suite("AT111-01 — a leitura entre as limpezas do trancar não deixa a chave de dados aberta")
struct SessionLockWindowTests {
    /// As duas entradas que guardam a chave no cache, cada uma com o próprio `store`. A chave embrulhada e a migrada do item antigo saem do mesmo
    /// `existingKey`: não são caminhos diferentes até o cache, e a antiga já está embrulhada depois da primeira leitura.
    enum Door: CaseIterable, Sendable {
        case metadataKey, existingMetadataKey
        func read(_ provider: SessionKeyProvider) throws -> Data? {
            let key: SymmetricKey?
            switch self {
            case .metadataKey: key = try provider.metadataKey()
            case .existingMetadataKey: key = try provider.existingMetadataKey()
            }
            return key?.withUnsafeBytes { Data($0) }
        }
    }

    private func sukReads(_ items: InMemoryKeychainItemStore) -> Int {
        items.copyQueries.filter { ($0[kSecAttrAccount as String] as? String) == "session.unlock" }.count
    }

    #if DEBUG
    /// Tranca com o gancho ligado e roda `read` logo depois da 1ª limpeza. O trancar, o gancho e a leitura rodam na MESMA thread, crua e com prazo: se
    /// a cena travar, o teste reprova pela espera, com outra mensagem. `@unchecked Sendable`: o teste só lê depois do sinal do fim.
    private final class Scene: @unchecked Sendable {
        private let read: () throws -> Data?
        private let lock: () -> Void
        private var reading: Bool = false
        private(set) var clears: Int = 0
        /// As limpezas que a própria leitura disparou: nenhuma é da cena.
        private(set) var nestedClears: Int = 0
        private(set) var reads: [Data?] = []
        private(set) var failure: String = "nenhuma"

        init(read: @escaping () throws -> Data?, lock: @escaping () -> Void) {
            self.read = read
            self.lock = lock
        }

        func run() throws {
            let done: DispatchSemaphore = DispatchSemaphore(value: 0)
            let thread: Thread = Thread { [self] in
                SessionKeyCache.$afterClear.withValue({ [self] in cleared() }) { lock() }
                done.signal()
            }
            thread.stackSize = 4 << 20
            thread.start()
            try done.waitOrFail("a cena travou: o trancar com a leitura no intervalo não terminou")
        }

        private func cleared() {
            guard !reading else { nestedClears += 1; return }
            clears += 1
            guard clears == 1 else { return }
            reading = true
            do { reads.append(try read()) } catch { failure = "\(error)" }
            reading = false
        }
    }

    /// A cena de um provider só. `base`: a conta da chave de dados.
    private func expectLockedAfterAReadInside(base: String, door: Door) throws {
        let items: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
        let provider: SessionKeyProvider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}), account: base)
        let expected: Data? = try Door.metadataKey.read(provider)   // a chave nasce e a sessão fica aberta
        let scene: Scene = Scene(read: { try door.read(provider) }, lock: { provider.lock() })
        try scene.run()
        let read: Data? = scene.reads.first ?? nil
        try #require(read != nil && read == expected && scene.reads.count == 1 && scene.clears == 2 && scene.nestedClears == 0,
                     "a cena não aconteceu: \(scene.clears) limpezas, \(scene.nestedClears) dentro da leitura, \(scene.reads.count) leituras, chave=\(read == expected), falha: \(scene.failure)")

        let unlocked: Bool = provider.isUnlocked
        let sukCached: Bool = provider.isSessionUnlockCached
        let before: Int = sukReads(items)
        let next: Data? = try door.read(provider)
        let fetches: Int = sukReads(items) - before
        #expect(!unlocked, "a chave ficou no cache depois do trancar: isUnlocked=\(unlocked), SUK em cache=\(sukCached), buscas da SUK na leitura seguinte=\(fetches)")
        #expect(fetches == 1, "a leitura seguinte tem de buscar a SUK uma vez: isUnlocked=\(unlocked), SUK em cache=\(sukCached), buscas=\(fetches)")
        #expect(next == expected, "a leitura seguinte não devolveu a mesma chave")
    }

    @Test("a chave de metadados: lock() com a leitura depois da 1ª limpeza; o cache fica vazio e a leitura seguinte busca a SUK uma vez", arguments: Door.allCases)
    func metadataReadBetweenTheClearsLeavesNothingOpen(door: Door) throws {
        try expectLockedAfterAReadInside(base: SessionKeyProvider.metadataAccountBase, door: door)
    }

    /// Nenhum código de produção tranca só a chave dos rascunhos (`Sealbox.lockSessionUnscrubbed` tranca as duas); o caso prende o `lock()` do provider.
    /// A entrada é uma só: o resto é o mesmo código do caso de cima.
    @Test("a chave dos rascunhos, com o lock() dela sozinho: a mesma cena e o mesmo resultado")
    func draftKeyAloneReadBetweenTheClearsLeavesNothingOpen() throws {
        try expectLockedAfterAReadInside(base: SessionKeyProvider.draftAccountBase, door: .existingMetadataKey)
    }
    #endif

    /// O controle da geração, sem o gancho: a leitura consulta o cache, vai ao Keychain buscar a embrulhada, e o trancar INTEIRO roda ali dentro. A
    /// ordem é consulta, limpeza, `store`, pelo gancho da leitura do Keychain, sem tempo.
    @Test("controle: a leitura que consultou o cache ANTES da limpeza e guardaria depois é barrada pela geração", arguments: Door.allCases)
    func readThatLookedUpBeforeTheClearIsBarred(door: Door) throws {
        let inner: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
        let hooked: ReadHookKeychainItemStore = ReadHookKeychainItemStore(inner: inner, account: "metadata.key.wrapped")
        let provider: SessionKeyProvider = SessionKeyProvider(itemStore: hooked, unlock: SessionUnlock(itemStore: hooked, beforeFetch: {}))
        let expected: Data? = try Door.metadataKey.read(provider)
        provider.lock()
        try provider.warmUnlock()   // só a SUK: a chave de dados segue fria, e a leitura tem de ir até a embrulhada
        var locks: Int = 0
        hooked.onRead = { locks += 1; provider.lock() }
        let read: Data? = try door.read(provider)
        hooked.onRead = nil
        try #require(locks == 1 && read != nil && read == expected, "a cena não aconteceu: \(locks) trancares dentro da leitura, chave certa: \(read == expected)")

        let unlocked: Bool = provider.isUnlocked
        let sukCached: Bool = provider.isSessionUnlockCached
        #expect(!unlocked && !sukCached, "a leitura de antes da limpeza guardou depois dela: isUnlocked=\(unlocked), SUK em cache=\(sukCached)")
        let before: Int = sukReads(inner)
        #expect(try door.read(provider) == expected)
        #expect(sukReads(inner) == before + 1, "a leitura seguinte não buscou a SUK uma vez")
    }
}
