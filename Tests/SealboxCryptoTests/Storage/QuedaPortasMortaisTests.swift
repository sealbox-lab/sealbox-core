import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// G4, etapa 4.1 (L0) — as peças do instrumento da morte em cada escrita, uma a uma: o relógio da morte, as portas mortais (o Keychain, o
/// sistema de arquivos e o `ExpiryFiles`), a fotografia (o clone dos dublês e do relógio) e o inventário SEM `UISkip`. O desenho:
/// `documentacao/auditoria/g4-queda-sistematica.md` §2.3, §2.4 e §5 item 1.
@Suite("As portas mortais da queda (G4, etapa 4.1) — o relógio, o Keychain, o sistema de arquivos e o clone")
struct QuedaPortasMortaisTests {
    private static let service = "svc"

    private func wrapped(_ account: String, _ value: UInt8 = 1) -> [String: Any] {
        SecretItemAttributes.addWrapped(service: Self.service, account: account, data: Data([value]))
    }

    private func value(_ items: some KeychainItemStore, _ account: String) -> Data? {
        let (status, result) = items.copyMatching(SecretItemAttributes.query(service: Self.service, account: account), under: .absent)
        return status == errSecSuccess ? result.take() : nil
    }

    private func present(_ items: some KeychainItemStore, _ account: String) -> Bool {
        items.copyMatching(SecretItemAttributes.query(service: Self.service, account: account, returnData: false), under: .absent).status == errSecSuccess
    }

    // MARK: - o relógio e o Keychain mortal

    @Test("o tick n é a chamada n: as de antes se aplicam, a n e as de depois não; o registro guarda todas, com o nome e o applied")
    func tickNIsTheCallN() {
        let inner = InMemoryKeychainItemStore()
        let clock = DeathClock(deathAt: 3)
        let items = MortalKeychainItemStore(inner: inner, clock: clock)
        #expect(items.add(wrapped("a")) == errSecSuccess)
        #expect(items.add(wrapped("b")) == errSecSuccess)
        #expect(!clock.isDead && clock.diedAt == nil)
        #expect(items.add(wrapped("c")) == errSecIO, "a chamada da morte não se aplica")
        #expect(clock.isDead && clock.diedAt == 3)
        #expect(items.add(wrapped("d")) == errSecIO, "a chamada depois da morte não se aplica")
        #expect(clock.diedAt == 3, "a morte não anda")
        #expect(clock.callCount == 4)
        #expect(clock.ticks.map(\.applied) == [true, true, false, false])
        #expect(clock.ticks.map(\.name) == ["svc/a", "svc/b", "svc/c", "svc/d"])
        #expect(clock.ticks.allSatisfy { $0.port == "keychain" && $0.call == "add" })
        #expect(inner.inventory.map(\.account) == ["a", "b"])
    }

    @Test("o relógio sem morte só registra: a chamada que não muda nada (o add duplicado, o delete do ausente, o delete do serviço) é tick")
    func theCallThatChangesNothingStillTicks() {
        let clock = DeathClock()
        let items = MortalKeychainItemStore(inner: InMemoryKeychainItemStore(), clock: clock)
        #expect(items.add(wrapped("a")) == errSecSuccess)
        #expect(items.add(wrapped("a")) == errSecDuplicateItem)
        #expect(items.delete(SecretItemAttributes.baseQuery(service: Self.service, account: "ausente")) == errSecItemNotFound)
        #expect(items.update(SecretItemAttributes.baseQuery(service: Self.service, account: "a"), [kSecValueData as String: Data([2])], under: .absent) == errSecSuccess)
        #expect(items.delete(SecretItemAttributes.serviceQuery(service: Self.service)) == errSecSuccess)
        #expect(clock.diedAt == nil)
        #expect(clock.ticks.map(\.call) == ["add", "add", "delete", "update", "delete"])
        #expect(clock.ticks.map(\.name) == ["svc/a", "svc/a", "svc/ausente", "svc/a", "svc/*"])
        #expect(clock.ticks.allSatisfy { $0.applied })
    }

    @Test("depois da morte nenhuma mutação do Keychain se aplica, em nenhuma chamada: add, update, delete da conta e delete do serviço")
    func keychainMutationsDoNotApplyAfterDeath() {
        let inner = InMemoryKeychainItemStore()
        #expect(inner.add(wrapped("x")) == errSecSuccess)
        let clock = DeathClock(deathAt: 1)
        let items = MortalKeychainItemStore(inner: inner, clock: clock)
        #expect(items.add(wrapped("y")) == errSecIO)   // a chamada 1 mata
        #expect(clock.isDead)
        #expect(items.add(wrapped("z")) == errSecIO)
        #expect(items.update(SecretItemAttributes.baseQuery(service: Self.service, account: "x"), [kSecValueData as String: Data([9])], under: .absent) == errSecIO)
        #expect(items.delete(SecretItemAttributes.baseQuery(service: Self.service, account: "x")) == errSecIO)
        #expect(items.delete(SecretItemAttributes.serviceQuery(service: Self.service)) == errSecIO)
        #expect(inner.inventory.map(\.account) == ["x"], "algum item entrou ou saiu depois da morte")
        #expect(value(inner, "x") == Data([1]), "o update depois da morte se aplicou")
        #expect(clock.ticks.count == 5 && clock.ticks.allSatisfy { !$0.applied })
    }

    @Test("a leitura depois da morte: o Keychain devolve errSecIO sem valor; antes da morte lê o que está lá")
    func keychainReadAfterDeath() {
        let inner = InMemoryKeychainItemStore()
        #expect(inner.add(wrapped("x")) == errSecSuccess)
        let clock = DeathClock(deathAt: 1)
        let items = MortalKeychainItemStore(inner: inner, clock: clock)
        #expect(value(items, "x") == Data([1]), "controle: vivo, a leitura passa")
        #expect(items.add(wrapped("y")) == errSecIO)
        let (status, result) = items.copyMatching(SecretItemAttributes.query(service: Self.service, account: "x"), under: .absent)
        #expect(status == errSecIO)
        #expect(result.take() == nil)
        let (listStatus, listed) = items.copyMatching(SecretItemAttributes.serviceListQuery(service: Self.service), under: .absent)
        #expect(listStatus == errSecIO)
        #expect(listed.attributeList() == nil)
        #expect(clock.callCount == 1, "a leitura não é tick")
    }

    // MARK: - o sistema de arquivos mortal e o ExpiryFiles

    @Test("depois da morte nenhuma mutação do sistema de arquivos se aplica: write, delete, deleteReporting e o delete(named:) do ExpiryFiles")
    func fileSystemMutationsDoNotApplyAfterDeath() throws {
        let inner = InMemoryAppGroupFileSystem()
        try inner.write(Data([1]), to: "f")
        try inner.write(Data([1]), to: "blob.x")
        let clock = DeathClock(deathAt: 2)
        let files = MortalAppGroupFileSystem(inner: inner, clock: clock)
        try files.write(Data([5]), to: "g")   // a chamada 1 vive e se aplica
        #expect(inner.read("g") == Data([5]))
        #expect(throws: DeathClock.ProcessDied.self) { try files.write(Data([9]), to: "f") }   // a 2 mata
        #expect(clock.diedAt == 2)
        #expect(throws: DeathClock.ProcessDied.self) { try files.write(Data([9]), to: "h") }
        #expect(throws: DeathClock.ProcessDied.self) { try files.delete("f") }
        #expect(throws: DeathClock.ProcessDied.self) { try files.deleteReporting("f") }
        let expiry: any ExpiryFiles = files
        #expect(throws: DeathClock.ProcessDied.self) { try expiry.delete(named: "x") }
        #expect(inner.read("f") == Data([1]), "a gravação ou o apagar depois da morte se aplicou")
        #expect(inner.read("blob.x") == Data([1]), "o delete(named:) do ExpiryFiles se aplicou depois da morte")
        #expect(inner.read("h") == nil)
        #expect(clock.ticks.map(\.call) == ["write", "write", "write", "delete", "deleteReporting", "delete"])
        #expect(clock.ticks.map(\.applied) == [true, false, false, false, false, false])
        #expect(clock.ticks.last?.name == "blob.x", "o ExpiryFiles passa pelo mesmo tick, com o nome do arquivo")
    }

    @Test("a leitura depois da morte: o read devolve nil, a listagem lança, e o ExpiryFiles não lê; vivo, tudo passa")
    func fileSystemReadAfterDeath() throws {
        let inner = InMemoryAppGroupFileSystem()
        try inner.write(Data([1]), to: "f")
        try inner.write(Data([2]), to: AppGroupStore.configName("k"))
        let clock = DeathClock(deathAt: 1)
        let files = MortalAppGroupFileSystem(inner: inner, clock: clock)
        let expiry: any ExpiryFiles = files
        #expect(files.read("f") == Data([1]), "controle: vivo, o read passa")
        #expect(try files.rootFilenames() == ["config.k", "f"], "controle: vivo, a listagem passa")
        #expect(expiry.readConfig("k") == Data([2]))
        #expect(throws: DeathClock.ProcessDied.self) { try files.write(Data([9]), to: "g") }
        #expect(files.read("f") == nil)
        #expect(throws: DeathClock.ProcessDied.self) { _ = try files.rootFilenames() }
        #expect(expiry.readConfig("k") == nil)
        #expect(expiry.rotatingHeader(named: "x") == nil)
        #expect(clock.callCount == 1, "a leitura não é tick")
    }

    @Test("o lock é estado do processo: passa ao de dentro depois da morte e não conta tick")
    func lockPassesAfterDeathWithoutTicking() throws {
        let clock = DeathClock(deathAt: 1)
        let files = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        #expect(throws: DeathClock.ProcessDied.self) { try files.write(Data([1]), to: "f") }
        #expect(try files.withExclusiveLock { 42 } == 42)
        #expect(clock.callCount == 1)
    }

    @Test("as duas portas partilham UM relógio: a morte numa vale na outra, e o registro sai numa ordem só")
    func oneClockForBothPorts() throws {
        let clock = DeathClock(deathAt: 3)
        let items = MortalKeychainItemStore(inner: InMemoryKeychainItemStore(), clock: clock)
        let files = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        #expect(items.add(wrapped("a")) == errSecSuccess)
        try files.write(Data([1]), to: "f")
        #expect(items.add(wrapped("b")) == errSecIO, "o 3º tick é do Keychain e mata")
        #expect(throws: DeathClock.ProcessDied.self) { try files.write(Data([2]), to: "g") }
        #expect(clock.ticks.map(\.port) == ["keychain", "fs", "keychain", "fs"])
    }

    // MARK: - a fotografia: o clone dos dublês e do relógio

    @Test("o clone do Keychain lê o que o original tinha (valor, guarda e data) e é independente: o que muda num não muda no outro")
    func keychainCloneIsIndependent() throws {
        let original = InMemoryKeychainItemStore(clock: { Date(timeIntervalSince1970: 100) })
        #expect(original.add(wrapped("x")) == errSecSuccess)
        #expect(original.add(try SecretItemAttributes.add(service: Self.service, account: "g", data: Data([7, 7]))) == errSecSuccess)
        let copy = original.clone(clock: { Date(timeIntervalSince1970: 200) })
        #expect(value(copy, "x") == Data([1]))
        #expect(value(copy, "g") == Data([7, 7]), "o clone não leva a máscara do original: o valor sai errado")
        #expect(copy.inventory == original.inventory)
        func created(_ items: InMemoryKeychainItemStore, _ account: String) -> Date? {
            items.copyMatching(SecretItemAttributes.query(service: Self.service, account: account, returnData: false), under: .absent)
                .result.attributes()?[kSecAttrCreationDate as String] as? Date
        }
        #expect(created(copy, "x") == Date(timeIntervalSince1970: 100), "o clone perdeu a data de criação do item")
        #expect(copy.add(wrapped("n")) == errSecSuccess)
        #expect(created(copy, "n") == Date(timeIntervalSince1970: 200), "o clone não usa o relógio que recebeu")
        #expect(copy.delete(SecretItemAttributes.baseQuery(service: Self.service, account: "n")) == errSecSuccess)
        // os dois sentidos
        #expect(original.add(wrapped("y")) == errSecSuccess)
        #expect(original.update(SecretItemAttributes.baseQuery(service: Self.service, account: "x"), [kSecValueData as String: Data([9])], under: .absent) == errSecSuccess)
        #expect(original.delete(SecretItemAttributes.baseQuery(service: Self.service, account: "g")) == errSecSuccess)
        #expect(copy.inventory.map(\.account) == ["g", "x"], "o original mexeu no clone")
        #expect(value(copy, "x") == Data([1]))
        #expect(copy.delete(SecretItemAttributes.baseQuery(service: Self.service, account: "x")) == errSecSuccess)
        #expect(copy.add(wrapped("w")) == errSecSuccess)
        #expect(original.inventory.map(\.account) == ["x", "y"], "o clone mexeu no original")
        #expect(value(original, "x") == Data([9]))
    }

    @Test("o clone do sistema de arquivos é independente do original, nos dois sentidos")
    func fileSystemCloneIsIndependent() throws {
        let original = InMemoryAppGroupFileSystem()
        try original.write(Data([1]), to: "a")
        let copy = original.clone()
        #expect(copy.read("a") == Data([1]))
        try original.write(Data([2]), to: "a")
        try original.write(Data([3]), to: "b")
        #expect(copy.read("a") == Data([1]) && copy.read("b") == nil, "o original mexeu no clone")
        try copy.delete("a")
        try copy.write(Data([4]), to: "c")
        #expect(original.read("a") == Data([2]) && original.read("c") == nil, "o clone mexeu no original")
    }

    @Test("o clone do relógio parte do mesmo instante e anda sozinho")
    func clockCloneIsIndependent() {
        let original = WorldClock(Date(timeIntervalSince1970: 1_800_000_000))
        let copy = original.clone()
        #expect(copy.now == original.now)
        original.now = Date(timeIntervalSince1970: 1_800_000_500)
        #expect(copy.now == Date(timeIntervalSince1970: 1_800_000_000))
        copy.now = Date(timeIntervalSince1970: 1_800_009_000)
        #expect(original.now == Date(timeIntervalSince1970: 1_800_000_500))
    }

    // MARK: - o inventário SEM UISkip

    @Test("o inventário vê o item GUARDADO (com controle de acesso), que a listagem padrão do kit, com UISkip, pula; e não mexe nos contadores")
    func inventorySeesTheGuardedItem() throws {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: Self.service, account: "segredo", data: Data([1]))) == errSecSuccess)
        #expect(items.add(wrapped("embrulhado")) == errSecSuccess)
        // a premissa: a listagem do kit (UISkip) NÃO vê o guardado, e é por isso que o inventário não pode passar por ela
        let skipped = items.copyMatching(SecretItemAttributes.serviceListQuery(service: Self.service), under: .absent).result.attributeList() ?? []
        #expect(skipped.compactMap { $0[kSecAttrAccount as String] as? String } == ["embrulhado"])
        let queries = items.copyQueries.count
        let prompts = items.wouldPrompt
        #expect(items.inventory.map(\.account) == ["embrulhado", "segredo"])
        #expect(items.inventory.first { $0.account == "segredo" }?.guarded == true)
        #expect(items.inventory.first { $0.account == "embrulhado" }?.guarded == false)
        #expect(items.inventory.allSatisfy { $0.service == Self.service })
        #expect(items.copyQueries.count == queries, "o inventário passou pelo copyMatching")
        #expect(items.wouldPrompt == prompts, "o inventário contou um pedido de Face ID")
    }

    // ── G4, §4.3 — o relógio armável e o gancho (U1) ─────────────────────────────

    @Test("G1 — o gancho se dispara no ponto certo e roda FORA do lock: o tick intercalado fica entre o disparador e o resto")
    func ganchoIntercalaTicks() {
        let clock = DeathClock()
        let fs = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        clock.armarGancho(
            quando: { port, call, name in port == "fs" && call == "write" && name == "b" },
            rodar: {
                _ = try? fs.write(Data([0xFF]), to: "x")
            }
        )
        _ = try? fs.write(Data([1]), to: "a")
        _ = try? fs.write(Data([2]), to: "b")
        _ = try? fs.write(Data([3]), to: "c")
        #expect(fs.read("b") != nil, "o arquivo b existe (aplicou)")
        #expect(clock.ticks.map(\.name) == ["a", "x", "b", "c"], "o tick do rodar intercala entre o disparador e o resto")
        #expect(clock.ganchoDisparou == 1, "o gancho disparou uma vez")
        #expect(clock.ticks.count == 4, "quatro ticks (a, x, b, c)")
    }

    @Test("G2 — gancho num nome que não aparece: nunca dispara (ganchoDisparou == 0)")
    func ganchoQueNuncaDispara() {
        let clock = DeathClock()
        let fs = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        clock.armarGancho(quando: { _, _, _ in false }, rodar: { })
        _ = try? fs.write(Data([1]), to: "a")
        _ = try? fs.write(Data([2]), to: "b")
        _ = try? fs.write(Data([3]), to: "c")
        #expect(clock.ganchoDisparou == 0, "o gancho num nome ausente não dispara")
        #expect(clock.ticks.map(\.name) == ["a", "b", "c"], "sem tick intercalado")
    }

    @Test("G3 — armar(morteNoProximo: true): a próxima mutação morre; as anteriores aplicaram")
    func armarMorteNoProximo() {
        let clock = DeathClock()
        let items = MortalKeychainItemStore(inner: InMemoryKeychainItemStore(), clock: clock)
        #expect(items.add(wrapped("a")) == errSecSuccess)
        #expect(items.add(wrapped("b")) == errSecSuccess)
        #expect(!clock.isDead && clock.diedAt == nil, "ainda vivo antes de armar")
        clock.armar(morteNoProximo: true)
        #expect(clock.diedAt == nil, "a morte só se marca no próximo tick (deathAt = count + 1 = 3)")
        _ = items.add(wrapped("c"))
        #expect(clock.isDead && clock.diedAt == 3, "a 3ª chamada morre")
        #expect(clock.ticks.map(\.applied) == [true, true, false], "a 3ª não se aplica")
        #expect(clock.ticks.count == 3)
    }

    @Test("G4 — o gancho cujo rodar escreve NÃO trava: o rodar roda fora do lock e o arquivo existe", .timeLimit(.minutes(1)))
    func ganchoRodarNaoTrava() {
        let clock = DeathClock()
        let fs = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        clock.armarGancho(
            quando: { port, call, name in port == "fs" && call == "write" && name == "seed" },
            rodar: {
                _ = try? fs.write(Data([9]), to: "x")
            }
        )
        _ = try? fs.write(Data([1]), to: "seed")
        #expect(fs.read("x") != nil, "o rodar gravou x (roda fora do lock, não trava)")
        #expect(fs.read("seed") != nil, "a escrita original também se aplicou")
        #expect(clock.ganchoDisparou == 1, "o gancho disparou uma vez")
    }

    /// O contador do `rodar` do G5 (o fechamento do gancho não é `Sendable`).
    private final class Voltas: @unchecked Sendable { var n = 0 }

    @Test("G5 — o gancho se DESARMA: as mutações do próprio rodar não o disparam de novo (o `quando` aceita todas)")
    func ganchoSeDesarma() {
        let clock = DeathClock()
        let fs = MortalAppGroupFileSystem(inner: InMemoryAppGroupFileSystem(), clock: clock)
        let voltas = Voltas()
        clock.armarGancho(
            quando: { port, _, _ in port == "fs" },
            rodar: {
                voltas.n += 1
                if voltas.n < 3 { _ = try? fs.write(Data([9]), to: "x") }   // limitado: o mutante que não desarma não recursa sem fim
            }
        )
        _ = try? fs.write(Data([1]), to: "a")
        #expect(clock.ganchoDisparou == 1, "o gancho disparou uma vez só (disparou \(clock.ganchoDisparou))")
        #expect(clock.ticks.map(\.name) == ["x", "a"], "o tick do rodar vem antes, e nada o repete: \(clock.ticks.map(\.name))")
    }
}
