import Testing
@_spi(TestSupport) import SealboxCryptoTestSupport
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §21.1 — o motor do triturador, no núcleo aberto: as fases A, B e C, cada passo isolado e relatado, sem nenhuma operação de
/// leitura. Os dublês `RecordingKeychain`, `MemoryFiles` e o `root(_:)` são cópia declarada de
/// `SealboxKitTests/Panic/PanicShredderTests.swift` (o fechado os usa nos quatro testes que ficam lá; cada alvo tem o seu).
@Suite("PanicShredder — o motor (§21.1)")
struct PanicShredderTests {
    /// Registra cada serviço pedido, na ordem, e devolve o status programado (o padrão é sucesso). O item por conta entra como
    /// `serviço/conta`, no mesmo registro.
    final class RecordingKeychain: ShredderKeychain {
        var calls: [String] = []
        var status: [String: OSStatus] = [:]
        var onDelete: ((String) -> Void)?
        func deleteService(_ service: String) -> OSStatus {
            calls.append(service)
            onDelete?(service)
            return status[service] ?? errSecSuccess
        }
        func deleteItem(service: String, account: String) -> OSStatus {
            let name = service + "/" + account
            calls.append(name)
            onDelete?(name)
            return status[name] ?? errSecSuccess
        }
    }

    /// O marco de commit da identidade (o bundle), como o `RecordingKeychain` o registra; os nomes do dono, nunca redigitados.
    private static let marco = KeychainEnclaveKeyStore.service + "/" + KeychainEnclaveKeyStore.bundleAccount

    /// Um lock livre que grava `"lock"` no registro do Keychain ao entrar: diz no mesmo registro o que veio antes e depois dele.
    final class RecordingLock: AppGroupLock {
        let keychain: RecordingKeychain
        init(_ keychain: RecordingKeychain) { self.keychain = keychain }
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
            keychain.calls.append("lock")
            return try body()
        }
    }

    /// Um diretório em memória visto só como `ShredderFiles`, com um gancho no apagar e uma falha programável.
    final class MemoryFiles: ShredderFiles {
        var files: Set<String>
        var failing: Set<String> = []
        var listingFails = false
        var onDelete: ((String) -> Void)?
        init(_ files: Set<String>) { self.files = files }
        func rootFilenames() throws -> [String] {
            if listingFails { throw CocoaError(.fileReadNoPermission) }
            return files.sorted()
        }
        func deleteReporting(_ filename: String) throws {
            onDelete?(filename)
            if failing.contains(filename) { throw CocoaError(.fileWriteNoPermission) }
            guard files.remove(filename) != nil else { throw CocoaError(.fileNoSuchFile) }
        }
    }

    final class RecordingDefaults: ShredderDefaults {
        var result: [String: Bool] = ["app": true, "group.io.sealbox": true]
        var called = 0
        /// Chamado a cada `clearReporting`: põe as preferências no mesmo registro dos arquivos (TASK-114, U6).
        var onClear: (() -> Void)?
        func clearReporting() -> [String: Bool] { called += 1; onClear?(); return result }
    }

    /// A raiz do App Group sem nada a preservar: a de todo teste que não é do `keep` (§27.1).
    private func root(_ files: any ShredderFiles) -> AppGroupRoot { AppGroupRoot(files: files, keep: []) }

    @Test("TASK-114 U6 (a): Fase B — as superfícies do app, depois as preferências, depois a raiz do grupo pela listagem (inclusive o que nenhum índice conhece) e os dois sentinelas (session.lock e drafts.lock, TASK-67) por último")
    func faseB() {
        let group = MemoryFiles(["blob.draft.x", "config.active.mode", "session.lock", "drafts.lock", "desconhecido"])
        let appSupport = MemoryFiles(["vault-mode"])
        let tmp = MemoryFiles(["export.sealboxbackup"])
        let defaults = RecordingDefaults()
        var order: [String] = []
        group.onDelete = { order.append("g:" + $0) }
        appSupport.onDelete = { order.append("a:" + $0) }
        tmp.onDelete = { order.append("t:" + $0) }
        defaults.onClear = { order.append("preferencias") }
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: root(group), groupFiles: [],
                                   lock: InMemoryAppGroupFileSystem(),
                                   surfaces: PanicSurfaces(appFiles: [appSupport, tmp], defaults: defaults, keychainServices: []), productServices: []).shred()
        #expect(group.files.isEmpty && appSupport.files.isEmpty && tmp.files.isEmpty)
        // a ordem que a execução percorreu (o registro dos apagares e da chamada às preferências), não a de uma lista declarada
        #expect(order == ["a:vault-mode", "t:export.sealboxbackup", "preferencias",
                          "g:blob.draft.x", "g:config.active.mode", "g:desconhecido", "g:session.lock", "g:drafts.lock"])
        #expect(defaults.called == 1)
        #expect(report.outcome(of: .defaults("group.io.sealbox")) == .ok)
        #expect(!report.isIncomplete)
    }

    @Test("TASK-67, R23 — Fase B: os dois sentinelas (session.lock e drafts.lock) saem DEPOIS de todos os outros arquivos, de todas as raízes (mutante: M-sentinela-apagado-no-meio, o drafts.lock apagado pela listagem como um arquivo qualquer)")
    func faseBApagaOsDoisSentinelasPorUltimo() {
        let session = RealAppGroupFileSystem.lockSentinel
        let drafts = RealAppGroupFileSystem.draftsLockSentinel
        let group = MemoryFiles(["blob.draft.x", "config.active.mode", session, drafts, "desconhecido"])
        let other = MemoryFiles(["blob.draft.y", session, drafts])
        var order: [String] = []
        group.onDelete = { order.append("g:" + $0) }
        other.onDelete = { order.append("o:" + $0) }
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: root(group), groupFiles: [other],
                                   lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: []).shred()
        #expect(group.files.isEmpty && other.files.isEmpty)
        #expect(order.count == 8)
        #expect(Array(order.prefix(4)) == ["g:blob.draft.x", "g:config.active.mode", "g:desconhecido", "o:blob.draft.y"],
                "um sentinela saiu antes de um arquivo comum: \(order)")
        #expect(Set(order.suffix(4)) == ["g:\(session)", "g:\(drafts)", "o:\(session)", "o:\(drafts)"], "os sentinelas não saíram por último: \(order)")
        #expect(report.outcome(of: .file(drafts)) == .ok)
        #expect(!report.isIncomplete)
    }

    @Test("Fase B isolada: um arquivo que falha e uma listagem que falha não impedem o resto, e o relatório diz quais")
    func faseBIsolada() {
        let group = MemoryFiles(["a", "b"])
        group.failing = ["a"]
        let quebrado = MemoryFiles(["x"])
        quebrado.listingFails = true
        let tmp = MemoryFiles(["y"])
        let defaults = RecordingDefaults()
        defaults.result = ["app": false, "group.io.sealbox": true]
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: root(group), groupFiles: [],
                                   lock: InMemoryAppGroupFileSystem(),
                                   surfaces: PanicSurfaces(appFiles: [quebrado, tmp], defaults: defaults, keychainServices: []), productServices: []).shred()
        #expect(group.files == ["a"] && tmp.files.isEmpty)
        #expect(report.outcome(of: .file("a")) == .falhou(CocoaError.fileWriteNoPermission.rawValue))
        #expect(report.outcome(of: .file("b")) == .ok)
        #expect(report.outcome(of: .listing(1)) == .falhou(CocoaError.fileReadNoPermission.rawValue))
        #expect(report.outcome(of: .defaults("app")) == .falhou(nil))
        #expect(report.isIncomplete)
    }

    @Test("§27.1 (a linha 21c): o keep vale só na raiz do App Group — o mesmo nome noutra raiz sai, e o resto das duas também")
    func keepSoNaRaizDoAppGroup() {
        let group = MemoryFiles(["config.preservado", "blob.draft.x", "session.lock"])
        let drafts = MemoryFiles(["config.preservado", "blob.draft.y"])
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: AppGroupRoot(files: group, keep: ["config.preservado"]),
                                   groupFiles: [drafts], lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: []).shred()
        #expect(group.files == ["config.preservado"])
        #expect(drafts.files.isEmpty)
        #expect(!report.isIncomplete)
    }

    @Test("§27.1: um nome do keep que a listagem não traz não entra no relatório")
    func keepAusenteForaDoRelatorio() {
        let group = MemoryFiles(["blob.x"])
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: AppGroupRoot(files: group, keep: ["config.ausente"]),
                                   groupFiles: [], lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: []).shred()
        #expect(group.files.isEmpty)
        #expect(report.outcome(of: .file("config.ausente")) == nil)
        #expect(report.outcome(of: .file("blob.x")) == .ok)
    }

    @Test("Fase C: o que outra thread grava no Keychain durante a Fase B é apagado na segunda passada")
    func faseCRecolhe() throws {
        let items = InMemoryKeychainItemStore()
        let keychain = KeychainServiceShredder(stores: [items])
        let group = MemoryFiles(["blob.contacts.graph"])
        group.onDelete = { _ in
            _ = items.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SessionUnlock.service,
                           kSecAttrAccount as String: "regravado", kSecValueData as String: Data([1])])
        }
        _ = PanicShredder(keychain: keychain, appGroup: root(group), groupFiles: [],
                          lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: []).shred()
        #expect(items.delete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SessionUnlock.service])
                == errSecItemNotFound, "a chave gravada durante a Fase B sobreviveu")
    }

    @Test("o lock: as fases rodam sob ele quando dá, e sem ele quando está ocupado — apagando tudo nos dois casos")
    func sobOLock() {
        let livre = LockObservingAppGroupFileSystem()
        try? livre.write(Data([1]), to: "blob.x")
        _ = PanicShredder(keychain: RecordingKeychain(), appGroup: root(livre), groupFiles: [],
                          lock: livre, surfaces: .none, productServices: []).shred()
        #expect(livre.deletes.map(\.name) == ["blob.x"] && livre.deletes.allSatisfy(\.locked))

        let ocupado = LockObservingAppGroupFileSystem()
        try? ocupado.write(Data([1]), to: "blob.y")
        ocupado.inner.holdsLockExternally = true
        _ = PanicShredder(keychain: RecordingKeychain(), appGroup: root(ocupado), groupFiles: [],
                          lock: ocupado, surfaces: .none, productServices: []).shred()
        #expect(ocupado.deletes.map(\.name) == ["blob.y"] && !ocupado.deletes.contains(where: \.locked))
        #expect(ocupado.inner.files.isEmpty)
    }

    @Test("KeychainServiceShredder: apaga o serviço em todos os stores; o primeiro erro vence; sem nada, ausente")
    func servicoEmTodosOsStores() {
        func add(_ store: InMemoryKeychainItemStore, _ account: String) {
            _ = store.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "s",
                           kSecAttrAccount as String: account, kSecValueData as String: Data([1])])
        }
        let a = InMemoryKeychainItemStore(), b = InMemoryKeychainItemStore()
        add(a, "1"); add(b, "2")
        let shredder = KeychainServiceShredder(stores: [a, b])
        #expect(shredder.deleteService("s") == errSecSuccess)
        #expect(shredder.deleteService("s") == errSecItemNotFound)
        let falha = PanicShredderTests.FailingStore()
        #expect(KeychainServiceShredder(stores: [a, falha]).deleteService("s") == errSecInteractionNotAllowed)
    }

    final class FailingStore: KeychainItemStore {
        func add(_ attributes: [String: Any]) -> OSStatus { errSecSuccess }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { (errSecItemNotFound, KeychainResult(nil)) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { copyMatching(query, under: .absent).status }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus { errSecSuccess }
        func delete(_ query: [String: Any]) -> OSStatus { errSecInteractionNotAllowed }
    }

    @Test("Fase B: arquivo que é removido durante o apagar é reportado como .ausente (não .falhou)")
    func arquivoAusente() {
        let group = MemoryFiles(["a"])
        // Corrida: o arquivo sai da raiz entre a listagem e o apagar, e o apagar lança fileNoSuchFile
        group.onDelete = { name in group.files.remove(name) }
        let report = PanicShredder(keychain: RecordingKeychain(), appGroup: root(group), groupFiles: [],
                                   lock: InMemoryAppGroupFileSystem(),
                                   surfaces: PanicSurfaces(appFiles: [], defaults: nil, keychainServices: []), productServices: []).shred()
        #expect(report.outcome(of: .file("a")) == .ausente)
    }

    /// §46.2 L1 — o relatório com os passos dados, na ordem, sem passar pelo triturador.
    private func report(_ steps: [(PanicStep, PanicOutcome)]) -> PanicReport {
        var report = PanicReport()
        for (step, outcome) in steps { report.record(step, outcome) }
        return report
    }

    @Test("§46 L1 (1): a `.keychain(S)` que falhou na Fase A e a segunda passada apagou (`.ok`) não é incompleto")
    func incompletoRecolhidoPelaSegundaPassada() {
        #expect(!report([(.keychain("S"), .falhou(1)), (.keychainSecondPass("S"), .ok)]).isIncomplete)
    }

    @Test("§46 L1 (2): a segunda passada `.ausente` NÃO recolhe a falha da A")
    func segundaPassadaAusenteNaoRecolhe() {
        #expect(report([(.keychain("S"), .falhou(1)), (.keychainSecondPass("S"), .ausente)]).isIncomplete)
    }

    @Test("§46 L1 (3): a falha nas duas passadas é incompleto")
    func falhaNasDuasPassadas() {
        #expect(report([(.keychain("S"), .falhou(1)), (.keychainSecondPass("S"), .falhou(2))]).isIncomplete)
    }

    @Test("§46 L1 (4): a falha da A sem passo da C é incompleto")
    func falhaSemSegundaPassada() {
        #expect(report([(.keychain("S"), .falhou(1))]).isIncomplete)
    }

    @Test("§46 L1 (5): a C `.ok` de OUTRO serviço não recolhe a falha da A")
    func segundaPassadaDeOutroServico() {
        #expect(report([(.keychain("S"), .falhou(1)), (.keychainSecondPass("T"), .ok)]).isIncomplete)
    }

    @Test("§46 L1 (6): a A `.ok` com a C `.falhou` é incompleto")
    func primeiraOkSegundaFalhou() {
        #expect(report([(.keychain("S"), .ok), (.keychainSecondPass("S"), .falhou(1))]).isIncomplete)
    }

    @Test("§46 L1 (7): um arquivo `.falhou` é incompleto, mesmo com a C do serviço `.ok`")
    func arquivoFalhouContaMesmoComSegundaPassadaOk() {
        #expect(report([(.file("x"), .falhou(1))]).isIncomplete)
        #expect(report([(.keychain("S"), .falhou(1)), (.keychainSecondPass("S"), .ok), (.file("x"), .falhou(1))]).isIncomplete)
    }

    @Test("G4 r23 (X1) — a passada seguinte do triturador: a falha dela vale (o item segue lá); sem ela, o apagado de qualquer das duas; os passos só de uma ficam")
    func mergeOfTheLaterPass() {
        var first = PanicReport()
        first.record(.keychain("a"), .ok)
        first.record(.keychain("b"), .falhou(1))
        first.record(.keychain("c"), .ok)
        first.record(.pasteboard, .ok)
        var later = PanicReport()
        later.record(.keychain("a"), .ausente)
        later.record(.keychain("b"), .ok)
        later.record(.keychain("c"), .falhou(2))
        later.record(.file("x"), .ok)
        first.merge(laterPass: later)
        #expect(first.outcome(of: .keychain("a")) == .ok)
        #expect(first.outcome(of: .keychain("b")) == .ok)
        #expect(first.outcome(of: .keychain("c")) == .falhou(2))
        #expect(first.outcome(of: .file("x")) == .ok && first.outcome(of: .pasteboard) == .ok)
        #expect(first.isIncomplete)
    }

    @Test("F4-04 (TASK-35, Lote B) — §46.2 L1 no merge: só o `.ok` da passada seguinte recolhe a falha desta; o `.ausente` dela não diz que o item saiu e deixa a falha, em todo passo (o serviço da identidade na Fase C, o marco, um serviço da A, um arquivo) (mutante: o `.ausente` da seguinte grava por cima do `.falhou`)")
    func mergeAusenteNaoRecolheFalha() {
        let steps: [PanicStep] = [.keychainSecondPass(KeychainEnclaveKeyStore.service), .commitMarker, .keychain("S"), .file("x")]
        for step in steps {
            var first = PanicReport()
            first.record(step, .falhou(Int(errSecInteractionNotAllowed)))
            var later = PanicReport()
            later.record(step, .ausente)
            first.merge(laterPass: later)
            #expect(first.outcome(of: step) == .falhou(Int(errSecInteractionNotAllowed)), "o .ausente da passada seguinte trocou a falha de \(step)")
            #expect(first.isIncomplete, "a falha de \(step) sumiu no merge: o gesto terminaria o processo sem o «Não concluído»")
        }
        // controles: o `.ok` da seguinte recolhe a falha; o `.ausente` sobre o `.ausente` fica; o `.ok` desta não volta atrás
        var healed = PanicReport()
        healed.record(.keychain("S"), .falhou(1))
        var okLater = PanicReport()
        okLater.record(.keychain("S"), .ok)
        healed.merge(laterPass: okLater)
        #expect(healed.outcome(of: .keychain("S")) == .ok && !healed.isIncomplete, "o .ok da passada seguinte não recolheu a falha")
        var absent = PanicReport()
        absent.record(.defaults("d"), .ausente)
        var absentLater = PanicReport()
        absentLater.record(.defaults("d"), .ausente)
        absent.merge(laterPass: absentLater)
        #expect(absent.outcome(of: .defaults("d")) == .ausente && !absent.isIncomplete)
    }

    @Test("R13 N1 (TASK-35) — o mesmo nome em duas raízes: o `.ok` de uma raiz na passada seguinte não cobre a falha da outra na mesma passada (mutante: o merge entrada a entrada, que grava o `.ok` por cima do `.falhou`)")
    func mergeNaoCobreFalhaComOkDeOutraRaiz() {
        var first = PanicReport()
        first.record(.file("x"), .falhou(1))
        var later = PanicReport()
        later.record(.file("x"), .falhou(1))   // tmp/x falha de novo
        later.record(.file("x"), .ok)          // a cópia x da Inbox, que surgiu entre as passadas, sai
        first.merge(laterPass: later)
        #expect(first.isIncomplete, "a falha da passada seguinte sumiu no merge")
        // o mesmo passo só na seguinte: entra com a falha
        var fresh = PanicReport()
        fresh.merge(laterPass: later)
        #expect(fresh.isIncomplete, "a falha do passo novo sumiu no merge")
        // ordem inversa `[ok, falhou]` na seguinte (mata mutantes que só olham a 1.ª entrada do passo)
        var laterInverse = PanicReport()
        laterInverse.record(.file("x"), .ok)
        laterInverse.record(.file("x"), .falhou(1))
        var firstInverse = PanicReport()
        firstInverse.record(.file("x"), .falhou(1))
        firstInverse.merge(laterPass: laterInverse)
        #expect(firstInverse.isIncomplete, "a falha na 2.ª entrada da passada seguinte sumiu no merge")
        var freshInverse = PanicReport()
        freshInverse.merge(laterPass: laterInverse)
        #expect(freshInverse.isIncomplete, "a falha na 2.ª entrada do passo novo sumiu no merge")
        // o nome que falhou numa raiz e saiu da outra na 1.ª passada: a seguinte sem falha nenhuma no passo o recolhe
        var both = PanicReport()
        both.record(.file("y"), .ok)
        both.record(.file("y"), .falhou(1))
        var clean = PanicReport()
        clean.record(.file("y"), .ok)
        both.merge(laterPass: clean)
        #expect(!both.isIncomplete, "a falha recolhida pela passada seguinte continuou contando")
    }

    @Test("R13 N2 (TASK-35) — a listagem que falha na 1.ª passada e lista na 2.ª: a 2.ª apaga tudo e o relatório fundido sai completo (mutante: `.listing` relatado só na falha)")
    func listagemRecolhidaPelaPassadaSeguinte() {
        let inbox = MemoryFiles(["x"])
        inbox.listingFails = true
        let shredder = PanicShredder(keychain: RecordingKeychain(), appGroup: root(MemoryFiles([])), groupFiles: [],
                                     lock: InMemoryAppGroupFileSystem(),
                                     surfaces: PanicSurfaces(appFiles: [inbox], defaults: nil, keychainServices: []), productServices: [])
        var report = shredder.shred()
        #expect(report.outcome(of: .listing(1)) == .falhou(CocoaError.fileReadNoPermission.rawValue))
        inbox.listingFails = false
        report.merge(laterPass: shredder.shred())
        #expect(inbox.files.isEmpty)
        #expect(report.outcome(of: .listing(1)) == .ok)
        #expect(!report.isIncomplete, "a falha de listagem que a 2.ª passada resolveu continuou contando")
    }

    @Test("a ordem dos serviços: o marco | a sessão | os do produto | os do app; a segunda passada: o marco, os mesmos e, por último, a identidade")
    func ordemDosServicos() {
        let keychain = RecordingKeychain()
        let surfaces = PanicSurfaces(appFiles: [], defaults: nil, keychainServices: ["a"])
        _ = PanicShredder(keychain: keychain, appGroup: root(MemoryFiles([])), groupFiles: [],
                          lock: InMemoryAppGroupFileSystem(), surfaces: surfaces, productServices: ["p"]).shred()
        let semIdentidade = [SessionUnlock.service, "p", "a"]
        #expect(keychain.calls == [Self.marco] + semIdentidade + [Self.marco] + semIdentidade + [KeychainEnclaveKeyStore.service])
    }

    @Test("TASK-114 U1 (a): o marco sai antes do lock, a Fase A não tem a identidade e a C a tem por último")
    func marcoAntesDoLockIdentidadePorUltimo() {
        let keychain = RecordingKeychain()
        let surfaces = PanicSurfaces(appFiles: [], defaults: nil, keychainServices: ["a"])
        _ = PanicShredder(keychain: keychain, appGroup: root(MemoryFiles([])), groupFiles: [],
                          lock: RecordingLock(keychain), surfaces: surfaces, productServices: ["p"]).shred()
        let sessao = SessionUnlock.service
        #expect(keychain.calls == [Self.marco, "lock", sessao, "p", "a", Self.marco, sessao, "p", "a", KeychainEnclaveKeyStore.service])
    }

    @Test("TASK-114 U1 (a): os passos do marco no relatório, um por passada")
    func marcoNoRelatorio() {
        let keychain = RecordingKeychain()
        keychain.status[Self.marco] = errSecItemNotFound
        let report = PanicShredder(keychain: keychain, appGroup: root(MemoryFiles([])), groupFiles: [],
                                   lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: []).shred()
        #expect(report.outcome(of: .commitMarker) == .ausente)
        #expect(report.outcome(of: .commitMarkerSecondPass) == .ausente)
        #expect(report.outcome(of: .keychain(KeychainEnclaveKeyStore.service)) == nil, "a identidade não pode estar na Fase A")
        #expect(report.outcome(of: .keychainSecondPass(KeychainEnclaveKeyStore.service)) == .ok)
        #expect(!report.isIncomplete)
    }

    @Test("TASK-114 U1 (b) (i): o marco que falhou nas duas passadas é recolhido pelo `.ok` do serviço da identidade na C")
    func marcoRecolhidoPelaIdentidade() {
        #expect(!report([(.commitMarker, .falhou(1)), (.commitMarkerSecondPass, .falhou(2)),
                         (.keychainSecondPass(KeychainEnclaveKeyStore.service), .ok)]).isIncomplete)
    }

    @Test("TASK-114 U1 (b) (ii): o marco que falhou na A é recolhido pelo `.ok` da segunda passada dele")
    func marcoRecolhidoPelaSegundaPassada() {
        #expect(!report([(.commitMarker, .falhou(1)), (.commitMarkerSecondPass, .ok)]).isIncomplete)
    }

    @Test("TASK-114 U1 (b) (iii): o marco que falhou nas duas com a identidade que falhou na C é incompleto")
    func marcoEIdentidadeFalharam() {
        #expect(report([(.commitMarker, .falhou(1)), (.commitMarkerSecondPass, .falhou(2)),
                        (.keychainSecondPass(KeychainEnclaveKeyStore.service), .falhou(3))]).isIncomplete)
    }

    @Test("TASK-114 U1 (b) (iv): o `.ausente` da identidade na C NÃO recolhe o marco (só o `.ok`)")
    func marcoNaoRecolhidoPeloAusente() {
        #expect(report([(.commitMarker, .falhou(1)), (.keychainSecondPass(KeychainEnclaveKeyStore.service), .ausente)]).isIncomplete)
    }

    @Test("TASK-114 U1: KeychainServiceShredder.deleteItem apaga só a conta, em todos os stores; o primeiro erro vence; sem nada, ausente")
    func itemEmTodosOsStores() {
        func add(_ store: InMemoryKeychainItemStore, _ account: String) {
            _ = store.add([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "s",
                           kSecAttrAccount as String: account, kSecValueData as String: Data([1])])
        }
        let a = InMemoryKeychainItemStore(), b = InMemoryKeychainItemStore()
        add(a, "marco"); add(a, "outra"); add(b, "marco")
        let shredder = KeychainServiceShredder(stores: [a, b])
        #expect(shredder.deleteItem(service: "s", account: "marco") == errSecSuccess)
        #expect(shredder.deleteItem(service: "s", account: "marco") == errSecItemNotFound)
        #expect(shredder.deleteService("s") == errSecSuccess, "a outra conta do serviço não podia ter saído")
        #expect(KeychainServiceShredder(stores: [a, PanicShredderTests.FailingStore()]).deleteItem(service: "s", account: "marco")
                == errSecInteractionNotAllowed)
    }

    /// Um lock sempre ocupado: lança `AppGroupLockBusy` sem rodar o corpo (outra thread, outra instância ou o sentinela que não abre).
    final class BusyLock: AppGroupLock {
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { throw AppGroupLockBusy() }
    }

    @Test("TASK-114 U2 (p): o shredIfUncontended desiste com o lock ocupado (nil, nada apagado) e, livre, roda o registro do shred() menos o marco antes do lock")
    func shredIfUncontendedDesiste() {
        let surfaces = { (defaults: RecordingDefaults) in PanicSurfaces(appFiles: [], defaults: defaults, keychainServices: ["a"]) }
        let keychain = RecordingKeychain()
        let files = MemoryFiles(["blob.x"])
        let defaults = RecordingDefaults()
        let report = PanicShredder(keychain: keychain, appGroup: root(files), groupFiles: [], lock: BusyLock(),
                                   surfaces: surfaces(defaults), productServices: ["p"]).shredIfUncontended()
        #expect(report == nil, "o lock ocupado não desistiu")
        #expect(keychain.calls.isEmpty, "o Keychain foi tocado sem o lock: \(keychain.calls)")
        #expect(files.files == ["blob.x"], "arquivo apagado sem o lock")
        #expect(defaults.called == 0, "as preferências foram chamadas sem o lock")

        let livre = RecordingKeychain()
        let livres = MemoryFiles(["blob.x"])
        let report2 = PanicShredder(keychain: livre, appGroup: root(livres), groupFiles: [], lock: RecordingLock(livre),
                                    surfaces: surfaces(RecordingDefaults()), productServices: ["p"]).shredIfUncontended()
        let sessao = SessionUnlock.service
        #expect(livre.calls == ["lock", sessao, "p", "a", Self.marco, sessao, "p", "a", KeychainEnclaveKeyStore.service])
        #expect(report2?.outcome(of: .commitMarker) == nil, "o marco antes do lock é só do shred()")
        #expect(report2?.outcome(of: .commitMarkerSecondPass) == .ok)
        #expect(livres.files.isEmpty)
    }

    /// O registro dos apagares de uma cena do U6: uma classe, para os ganchos dos dois dublês escreverem no mesmo lugar.
    final class Ordem { var passos: [String] = [] }

    /// A raiz do App Group com os nomes do `keep` intercalados aos outros na listagem (ordenada), mais um nome do `keep` que ela não
    /// traz; a outra raiz do grupo tem um arquivo de mesmo nome. A ordem da listagem e a do U6 divergem.
    private func cenaDoAutomatico(keep: Set<String>) -> (shredder: PanicShredder, group: MemoryFiles, drafts: MemoryFiles, ordem: Ordem) {
        let group = MemoryFiles(["a.outro", "c.auto", "drafts.lock", "k.auto", "m.outro", "q.auto", "session.lock", "z.outro"])
        let drafts = MemoryFiles(["blob.draft.y", "k.auto"])
        let ordem = Ordem()
        group.onDelete = { ordem.passos.append("g:" + $0) }
        drafts.onDelete = { ordem.passos.append("d:" + $0) }
        let shredder = PanicShredder(keychain: RecordingKeychain(), appGroup: AppGroupRoot(files: group, keep: keep), groupFiles: [drafts],
                                     lock: InMemoryAppGroupFileSystem(), surfaces: .none, productServices: [])
        return (shredder, group, drafts, ordem)
    }

    private static let automatico: Set<String> = ["c.auto", "k.auto", "q.auto", "x.ausente"]

    @Test("TASK-114 U6 (b): o gesto (forPanic) apaga os nomes do keep da raiz do App Group por último, na ordem da listagem, antes só dos dois sentinelas (session.lock e drafts.lock); a fachada os preserva; com o keep vazio (o standalone), tudo pela listagem")
    func automaticoPorUltimoNoGesto() {
        let gesto = cenaDoAutomatico(keep: Self.automatico)
        let report = gesto.shredder.forPanic(stateLast: "q.auto").shred()
        #expect(gesto.ordem.passos == ["g:a.outro", "g:m.outro", "g:z.outro", "d:blob.draft.y", "d:k.auto",
                                       "g:c.auto", "g:k.auto", "g:q.auto", "g:session.lock", "g:drafts.lock"])
        #expect(gesto.group.files.isEmpty && gesto.drafts.files.isEmpty)
        #expect(report.outcome(of: .file("x.ausente")) == nil, "um nome do keep que a listagem não trouxe entrou no relatório")
        #expect(!report.isIncomplete)

        let fachada = cenaDoAutomatico(keep: Self.automatico)
        _ = fachada.shredder.shred()
        #expect(fachada.group.files == ["c.auto", "k.auto", "q.auto"], "a fachada não preservou os nomes do keep")
        #expect(fachada.ordem.passos == ["g:a.outro", "g:m.outro", "g:z.outro", "d:blob.draft.y", "d:k.auto", "g:session.lock", "g:drafts.lock"])

        // o `standalone` monta a raiz com `keep: []` e não passa pelo `forPanic(stateLast:)` (`PanicProduct.swift`, `standalone(files:keychain:surfaces:)`)
        let avulso = cenaDoAutomatico(keep: [])
        _ = avulso.shredder.shred()
        #expect(avulso.ordem.passos == ["g:a.outro", "g:c.auto", "g:k.auto", "g:m.outro", "g:q.auto", "g:z.outro",
                                        "d:blob.draft.y", "d:k.auto", "g:session.lock", "g:drafts.lock"])
        #expect(avulso.group.files.isEmpty && avulso.drafts.files.isEmpty)
    }

    @Test("TASK-114 W6: entre os adiados, o arquivo de estado do automático sai por último, numa ordem fixa (os outros pelo nome, o estado no fim), e não na da listagem (mutante: os adiados na ordem da listagem)")
    func estadoDoAutomaticoPorUltimoEntreOsAdiados() {
        let gesto = cenaDoAutomatico(keep: Self.automatico)
        let report = gesto.shredder.forPanic(stateLast: "c.auto").shred()   // o estado é o 1º dos adiados na listagem
        #expect(gesto.ordem.passos == ["g:a.outro", "g:m.outro", "g:z.outro", "d:blob.draft.y", "d:k.auto",
                                       "g:k.auto", "g:q.auto", "g:c.auto", "g:session.lock", "g:drafts.lock"])
        #expect(gesto.group.files.isEmpty && gesto.drafts.files.isEmpty)
        #expect(!report.isIncomplete)
    }

    // MARK: AT7-05 (TASK-35) — o lock dos rascunhos dentro do lock do App Group

    /// O lock dos rascunhos: grava `"drafts.lock"` no registro do Keychain ao entrar e, antes do corpo, solta o escritor que o segurava (quem pede o
    /// lock espera quem o tem: a gravação presa termina antes do corpo do pânico).
    final class DraftWriterLock: AppGroupLock {
        let keychain: RecordingKeychain
        var heldWriter: (() -> Void)?
        init(_ keychain: RecordingKeychain) { self.keychain = keychain }
        func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
            keychain.calls.append("drafts.lock")
            releaseWriter()
            return try body()
        }
        /// O gancho solto: a gravação presa roda uma vez só.
        func releaseWriter() {
            let writer = heldWriter
            heldWriter = nil
            writer?()
        }
    }

    /// A ordem: o marco antes de qualquer lock (§21.1), o lock do App Group por fora e o dos rascunhos por dentro (a ordem do `ExpiryShredder.run` e do
    /// restore), e só então a Fase A. Bugs plantados: o `shred()` sem o lock dos rascunhos ⇒ `✘` sem `"drafts.lock"`; o D por fora do G ou antes do
    /// marco ⇒ `✘` na ordem.
    @Test("AT7-05: o shred() apaga o marco antes de qualquer lock e toma o lock dos rascunhos DENTRO do lock do App Group, antes das fases")
    func draftLockInsideGroupLock() {
        let keychain = RecordingKeychain()
        _ = PanicShredder(keychain: keychain, appGroup: root(MemoryFiles([])), groupFiles: [], lock: RecordingLock(keychain),
                          surfaces: .none, productServices: []).holdingDrafts(DraftWriterLock(keychain)).forPanic(stateLast: "x").shred()
        #expect(Array(keychain.calls.prefix(4)) == [Self.marco, "lock", "drafts.lock", SessionUnlock.service], "a ordem: \(keychain.calls)")
    }

    /// A gravação de rascunho presa num gancho segurando o lock dos rascunhos quando o pânico chega: o pânico espera o lock, a gravação termina, e a
    /// listagem da Fase B a vê. Depois do triturador o gancho se solta (no código certo, já solto). Bug plantado: o `shred()` sem o lock dos rascunhos ⇒
    /// a gravação cai depois da listagem ⇒ `✘ o blob.draft gravado pela escrita presa sobrou`.
    @Test("AT7-05: a gravação de rascunho presa segurando o lock dos rascunhos termina antes da listagem: solto o gancho, nenhum blob.draft sobra")
    func heldDraftWriterFinishesBeforeTheListing() {
        let keychain = RecordingKeychain()
        let files = MemoryFiles(["blob.draft.a"])
        let drafts = DraftWriterLock(keychain)
        drafts.heldWriter = { files.files.insert("blob.draft.b") }
        let report = PanicShredder(keychain: keychain, appGroup: root(files), groupFiles: [], lock: RecordingLock(keychain),
                                   surfaces: .none, productServices: []).holdingDrafts(drafts).forPanic(stateLast: "x").shred()
        drafts.releaseWriter()
        #expect(files.files.isEmpty, "o blob.draft gravado pela escrita presa sobrou: \(files.files)")
        #expect(!report.isIncomplete)
    }

    /// O pânico nunca falha por lock (§20.6): o lock dos rascunhos ocupado, as fases rodam sem ele. Bug plantado: desistir com D ocupado ⇒ `✘ nada apagado`.
    @Test("AT7-05: com o lock dos rascunhos ocupado, as fases rodam sem ele")
    func busyDraftLockStillShreds() {
        let keychain = RecordingKeychain()
        let files = MemoryFiles(["blob.draft.a"])
        let report = PanicShredder(keychain: keychain, appGroup: root(files), groupFiles: [], lock: RecordingLock(keychain),
                                   surfaces: .none, productServices: []).holdingDrafts(BusyLock()).shred()
        #expect(files.files.isEmpty, "nada apagado com o lock dos rascunhos ocupado")
        #expect(!report.isIncomplete)
    }

    // MARK: TASK-55 (remutação v5) — cobertura dos 4 sobreviventes reais de `PanicShredder.swift` e casos irmãos (Regra 14)

    @Test("TASK-55 [19]: clearDefaults registra os domínios de preferências em ordem crescente exata no relatório (mutante: L270 < → >=)")
    func defaultsRegistradosEmOrdemCrescente() {
        let defaults = RecordingDefaults()
        defaults.result = ["z.extra": false, "a.app": true, "group.io.sealbox": true]
        let shredReport = PanicShredder(keychain: RecordingKeychain(), appGroup: root(MemoryFiles([])), groupFiles: [],
                                        lock: InMemoryAppGroupFileSystem(),
                                        surfaces: PanicSurfaces(appFiles: [], defaults: defaults, keychainServices: []), productServices: []).shred()
        let domains = shredReport.entries.compactMap { entry -> String? in
            if case .defaults(let domain) = entry.step { domain } else { nil }
        }
        #expect(domains == ["a.app", "group.io.sealbox", "z.extra"], "domínios de preferências fora da ordem crescente: \(domains)")
        #expect(shredReport.outcome(of: .defaults("a.app")) == .ok)
        #expect(shredReport.outcome(of: .defaults("group.io.sealbox")) == .ok)
        #expect(shredReport.outcome(of: .defaults("z.extra")) == .falhou(nil))
    }

    @Test("TASK-55 [28]: merge de passo ausente em self com múltiplas entradas em later preserva a contagem exata e os outcomes originais sem reprocessar o passo (mutante: L342 remove merged.append)")
    func mergePassoNovoComMultiplasEntradasPreservaContagemEOutcomes() {
        // Cena A: [.ok, .falhou(1)] — sem `merged.append`, a 2.ª iteração encontra `here` já preenchido e sobrescreve `.ok` por `.falhou(1)`
        let laterFailure = report([(.file("x"), .ok), (.file("x"), .falhou(1))])
        var freshFailure = PanicReport()
        freshFailure.merge(laterPass: laterFailure)
        #expect(freshFailure.entries.count == 2, "contagem inesperada no merge de passo novo repetido: \(freshFailure.entries.count)")
        #expect(freshFailure.entries == laterFailure.entries, "reprocessamento alterou as entradas originais do passo novo: \(freshFailure.entries)")
        #expect(freshFailure.entries.map(\.outcome) == [.ok, .falhou(1)])
        #expect(freshFailure.isIncomplete)

        // Cena B: [.ausente, .ok] — sem `merged.append`, a 2.ª iteração sobrescreve `.ausente` por `.ok`
        let laterMixed = report([(.file("y"), .ausente), (.file("y"), .ok)])
        var freshMixed = PanicReport()
        freshMixed.merge(laterPass: laterMixed)
        #expect(freshMixed.entries.count == 2, "contagem inesperada no merge de passo novo repetido: \(freshMixed.entries.count)")
        #expect(freshMixed.entries == laterMixed.entries, "reprocessamento sobrescreveu .ausente por .ok no passo novo: \(freshMixed.entries)")
        #expect(freshMixed.entries.map(\.outcome) == [.ausente, .ok])
        #expect(!freshMixed.isIncomplete)

        // Cena C: duas entradas idênticas `.ok` — garante contagem exata 2 (nunca duplicada)
        let laterSame = report([(.file("z"), .ok), (.file("z"), .ok)])
        var freshSame = PanicReport()
        freshSame.merge(laterPass: laterSame)
        #expect(freshSame.entries.count == 2)
        #expect(freshSame.entries == laterSame.entries)
    }

    @Test("TASK-55 [36]: merge de .commitMarkerSecondPass não promove por outro passo .ok nem por .keychainSecondPass de outro serviço, mas promove por .keychainSecondPass da identidade (mutante: L360 == → !=)")
    func mergeCommitMarkerSecondPassSoPromovePorMarcoOuIdentidade() {
        let err = -25300

        // Outro passo `.ok` não relacionado não pode promover `.commitMarkerSecondPass`
        var unrelated = report([(.commitMarkerSecondPass, .falhou(err))])
        unrelated.merge(laterPass: report([(.commitMarkerSecondPass, .ausente), (.file("outro"), .ok)]))
        #expect(unrelated.outcome(of: .commitMarkerSecondPass) == .falhou(err),
                "outro passo .ok na 2.ª passada promoveu indevidamente .commitMarkerSecondPass")
        #expect(unrelated.isIncomplete)

        // Promoção legítima via `.keychainSecondPass` do serviço da identidade `.ok`
        var byIdentity = report([(.commitMarkerSecondPass, .falhou(err))])
        byIdentity.merge(laterPass: report([(.commitMarkerSecondPass, .ausente), (.keychainSecondPass(KeychainEnclaveKeyStore.service), .ok)]))
        #expect(byIdentity.outcome(of: .commitMarkerSecondPass) == .ok,
                ".keychainSecondPass da identidade .ok não promoveu .commitMarkerSecondPass")
        #expect(!byIdentity.isIncomplete)

        // Não-promoção via `.keychainSecondPass` de outro serviço `.ok`
        var byOtherService = report([(.commitMarkerSecondPass, .falhou(err))])
        byOtherService.merge(laterPass: report([(.commitMarkerSecondPass, .ausente), (.keychainSecondPass("outro"), .ok)]))
        #expect(byOtherService.outcome(of: .commitMarkerSecondPass) == .falhou(err),
                ".keychainSecondPass de outro serviço promoveu indevidamente .commitMarkerSecondPass")
        #expect(byOtherService.isIncomplete)
    }

    @Test("TASK-55 [39]: merge de .commitMarkerSecondPass exige .ok E ausência de .falhou em earlier — preserva .falhou com só .ausente ou caso misto .ok + .falhou (mutante: L361 && → ||)")
    func mergeCommitMarkerSecondPassExigeOkESemFalhaNosPassosAnteriores() {
        let err = -25300

        // Lado esquerdo falso, direito verdadeiro: apenas `.ausente` em `.commitMarker` e `.commitMarkerSecondPass`
        var bareAbsent = report([(.commitMarkerSecondPass, .falhou(err))])
        bareAbsent.merge(laterPass: report([(.commitMarker, .ausente), (.commitMarkerSecondPass, .ausente)]))
        #expect(bareAbsent.outcome(of: .commitMarkerSecondPass) == .falhou(err),
                ".ausente sem .ok promoveu indevidamente .commitMarkerSecondPass")
        #expect(bareAbsent.isIncomplete)

        // Lado esquerdo verdadeiro, direito falso: `.commitMarker == .ok` com `.keychainSecondPass(identidade) == .falhou(-1)`
        var mixed = report([(.commitMarkerSecondPass, .falhou(err))])
        mixed.merge(laterPass: report([(.commitMarker, .ok), (.commitMarkerSecondPass, .ausente),
                                       (.keychainSecondPass(KeychainEnclaveKeyStore.service), .falhou(-1))]))
        #expect(mixed.outcome(of: .commitMarkerSecondPass) == .falhou(err),
                "caso misto (.commitMarker == .ok e .keychainSecondPass(identidade) == .falhou(-1)) promoveu indevidamente .commitMarkerSecondPass")
        #expect(mixed.isIncomplete)
    }

    @Test("TASK-55 Regra 14: merge de .keychainSecondPass não promove por outro serviço .ok nem por Fase A mista (.ok + .falhou)")
    func mergeKeychainSecondPassNaoPromovePorOutroServicoOuFaseAMista() {
        let err = -25300

        // Outro serviço `.ok` (ou outro passo `.ok`) na 2.ª passada não promove `.keychainSecondPass("S")`
        var otherService = report([(.keychainSecondPass("S"), .falhou(err))])
        otherService.merge(laterPass: report([(.keychain("T"), .ok), (.file("outro"), .ok), (.keychainSecondPass("S"), .ausente)]))
        #expect(otherService.outcome(of: .keychainSecondPass("S")) == .falhou(err),
                "outro serviço .ok na Fase A promoveu indevidamente .keychainSecondPass(S)")
        #expect(otherService.isIncomplete)

        // Caso misto na Fase A: `.keychain("S") == .ok` e `.keychain("S") == .falhou(-1)` não promovem `.keychainSecondPass("S")`
        var mixedPhaseA = report([(.keychainSecondPass("S"), .falhou(err))])
        mixedPhaseA.merge(laterPass: report([(.keychain("S"), .ok), (.keychain("S"), .falhou(-1)), (.keychainSecondPass("S"), .ausente)]))
        #expect(mixedPhaseA.outcome(of: .keychainSecondPass("S")) == .falhou(err),
                "Fase A mista (.ok + .falhou) promoveu indevidamente .keychainSecondPass(S)")
        #expect(mixedPhaseA.isIncomplete)
    }
}
