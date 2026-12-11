import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-140 (lote L1) — os leitores do próprio `AppGroupStore` pela leitura TIPADA (`AppGroupFileSystem.readTyped`): a falha PASSAGEIRA do arquivo
/// (o aparelho trancado, o ocupado) sobe como `StoredReadFailure` e nada se grava, se apaga nem se aposenta por cima; a falha PERMANENTE mantém o
/// comportamento anterior (o nil do `read`), até a decisão; o ausente segue como antes. A falha entra pelo `typedFailure` do dublê, o único caminho que
/// a leitura tipada vê como falha (o `unreadable` ela vê como ausente). Os erros do sistema saem dos códigos simbólicos: nenhum número redigitado.
@Suite("TASK-140 L1 — os leitores do AppGroupStore: a passageira sobe sem gravar, a permanente como antes")
struct AppGroupStoreLeituraTipadaL1Tests {
    private static let transient = StoredReadFailure(kind: .transient, domain: NSCocoaErrorDomain, code: CocoaError.Code.fileReadNoPermission.rawValue)
    private static let permanent = StoredReadFailure(kind: .permanent, domain: NSPOSIXErrorDomain, code: Int(EIO))

    private func makeStore() -> (FaultyAppGroupFileSystem, SessionKeyProvider, AppGroupStore) {
        let fs = FaultyAppGroupFileSystem()
        let key = SessionKeyProvider(itemStore: InMemoryKeychainItemStore())
        return (fs, key, AppGroupStore(fileSystem: fs, sessionKey: key))
    }

    // MARK: - I1: o `updateBlob`

    @Test("L1-I1 — updateBlob SEM overwritingUnreadable com falha PASSAGEIRA no blob que existe: lança a falha, a alteração não roda e o arquivo fica byte a byte; a nova tentativa lê o de antes (mutante: M-L1-passageira-nil)")
    func updateBlobTransientThrowsAndKeepsTheFile() throws {
        let (fs, _, store) = makeStore()
        try store.writeBlob(named: "grafo", plaintext: Data([1, 2, 3]))
        let before = try #require(fs.inner.files["blob.grafo"])
        fs.typedFailure = ["blob.grafo": Self.transient]
        var ran = false
        #expect(throws: Self.transient) {
            try store.updateBlob(named: "grafo") { _ in ran = true; return Data([9]) }
        }
        #expect(!ran, "a alteração rodou sobre um blob que não se leu")
        #expect(fs.inner.files["blob.grafo"] == before, "o arquivo que não se leu foi regravado")
        fs.typedFailure = [:]
        var seen: Data?
        try store.updateBlob(named: "grafo") { seen = $0; return nil }
        #expect(seen == Data([1, 2, 3]), "a nova tentativa não leu o conteúdo de antes")
    }

    // O recuo do L1 (revisão de segurança, CM:4517, CM:4847, CM:5652): COM a flag (só o `rotation.state` a passa), a passageira vale ausente, como
    // antes do L1 — a separação «ausente × ilegível» desse arquivo não se cria até a medida no aparelho (G-D7). O efeito na rotação, no lembrete e no
    // restauro das âncoras está em `RotationStatePassageiraRecuoTests` (SealboxKitTests: o grafo de contatos que o `KeyRotation` pede mora lá).
    @Test("TASK-140 recuo — updateBlob COM overwritingUnreadable e falha PASSAGEIRA: como antes do L1, a alteração recebe nil e o que ela devolve é gravado (mutante: M-a-flag)")
    func updateBlobOverwritingTreatsTransientAsAbsent() throws {
        let (fs, _, store) = makeStore()
        try store.writeBlob(named: "rotation.state", plaintext: Data([1, 2, 3]))
        fs.typedFailure = ["blob.rotation.state": Self.transient]
        var seen: Data? = Data([0xFF])
        try store.updateBlob(named: "rotation.state", overwritingUnreadable: true) { seen = $0; return Data([9]) }
        #expect(seen == nil, "a alteração não recebeu o ausente")
        fs.typedFailure = [:]
        #expect(try store.readBlob(named: "rotation.state") == Data([9]))
    }

    // O comportamento anterior, MANTIDO até a decisão (a permanente é pergunta pendente do TASK-140): a alteração recebe nil e grava por cima.
    @Test("L1-I1 — updateBlob com falha PERMANENTE: como antes, a alteração recebe nil e o que ela devolve é gravado")
    func updateBlobPermanentKeepsThePreviousBehaviour() throws {
        let (fs, _, store) = makeStore()
        try store.writeBlob(named: "grafo", plaintext: Data([1, 2, 3]))
        fs.typedFailure = ["blob.grafo": Self.permanent]
        var seen: Data? = Data([0xFF])
        try store.updateBlob(named: "grafo") { seen = $0; return Data([9]) }
        #expect(seen == nil)
        fs.typedFailure = [:]
        #expect(try store.readBlob(named: "grafo") == Data([9]))
    }

    // MARK: - I2: o `readRotatingOnly`

    @Test("L1-I2 — readRotatingOnly: a PASSAGEIRA lança (antes: nil, «não migrado»); a PERMANENTE devolve nil, como antes; o ausente, nil (mutante: M-L1-passageira-nil)")
    func readRotatingOnlyTransientThrows() throws {
        let (fs, _, store) = makeStore()
        try store.writeRotatingBlob(named: "drafts.index", plaintext: Data([4, 5]))
        #expect(try store.readRotatingOnly(named: "drafts.index") == Data([4, 5]), "o preparo: o rotativo tem de se ler")
        fs.typedFailure = ["blob.drafts.index": Self.transient]
        #expect(throws: Self.transient) { _ = try store.readRotatingOnly(named: "drafts.index") }
        fs.typedFailure = ["blob.drafts.index": Self.permanent]
        #expect(try store.readRotatingOnly(named: "drafts.index") == nil)
        fs.typedFailure = [:]
        #expect(try store.readRotatingOnly(named: "nunca.gravado") == nil)
    }

    // MARK: - I4: o `rotatingKeyIsGone`

    @Test("L1-I4 — rotatingKeyIsGone: a PASSAGEIRA lança (antes: false, «não é resíduo»); a PERMANENTE devolve false, como antes; o resíduo de verdade, true (mutante: M-L1-passageira-nil)")
    func rotatingKeyIsGoneTransientThrows() throws {
        let (fs, key, store) = makeStore()
        try store.writeRotatingBlob(named: "drafts.index", plaintext: Data([4, 5]))
        let onDisk = try #require(fs.inner.files["blob.drafts.index"])   // em duas linhas: a mesma macro dentro dela não expande (recursive expansion)
        let header = try #require(AppGroupStore.rotatingHeader(onDisk))
        try key.retireDataKey(id: header.id)
        #expect(try store.rotatingKeyIsGone(named: "drafts.index"), "o preparo: o resíduo de verdade tem de se ver")
        fs.typedFailure = ["blob.drafts.index": Self.transient]
        #expect(throws: Self.transient) { _ = try store.rotatingKeyIsGone(named: "drafts.index") }
        fs.typedFailure = ["blob.drafts.index": Self.permanent]
        #expect(try !store.rotatingKeyIsGone(named: "drafts.index"))
    }

    // MARK: - I6: o `deleteRotatingBlob`

    @Test("L1-I6 — deleteRotatingBlob com falha PASSAGEIRA: lança antes de aposentar e de apagar; a chave citada segue viva e o arquivo fica (antes: o arquivo saía e a chave ficava sem citação) (mutante: M-L1-passageira-nil)")
    func deleteRotatingBlobTransientThrowsAndRetiresNothing() throws {
        let (fs, key, store) = makeStore()
        try store.writeRotatingBlob(named: "drafts.index", plaintext: Data([4, 5]))
        let before = try #require(fs.inner.files["blob.drafts.index"])
        let header = try #require(AppGroupStore.rotatingHeader(before))
        fs.typedFailure = ["blob.drafts.index": Self.transient]
        #expect(throws: Self.transient) { try store.deleteRotatingBlob(named: "drafts.index") }
        #expect(fs.inner.files["blob.drafts.index"] == before, "o arquivo que não se leu foi apagado")
        #expect(try key.dataKey(id: header.id) != nil, "a chave citada foi aposentada sem o cabeçalho lido")
        fs.typedFailure = [:]
        try store.deleteRotatingBlob(named: "drafts.index")
        #expect(fs.inner.files["blob.drafts.index"] == nil)
        #expect(try key.dataKey(id: header.id) == nil, "a nova tentativa não aposentou a chave")
    }

    // O comportamento anterior, MANTIDO até a decisão: sem cabeçalho lido, nada se aposenta e o arquivo sai.
    @Test("L1-I6 — deleteRotatingBlob com falha PERMANENTE: como antes, o arquivo sai e a chave não se aposenta")
    func deleteRotatingBlobPermanentKeepsThePreviousBehaviour() throws {
        let (fs, key, store) = makeStore()
        try store.writeRotatingBlob(named: "drafts.index", plaintext: Data([4, 5]))
        let onDisk = try #require(fs.inner.files["blob.drafts.index"])   // em duas linhas: a mesma macro dentro dela não expande (recursive expansion)
        let header = try #require(AppGroupStore.rotatingHeader(onDisk))
        fs.typedFailure = ["blob.drafts.index": Self.permanent]
        try store.deleteRotatingBlob(named: "drafts.index")
        #expect(fs.inner.files["blob.drafts.index"] == nil)
        #expect(try key.dataKey(id: header.id) != nil)
    }

    // MARK: - a config tipada

    @Test("L1 — readConfigTyped: os bytes, nil para o ausente, e a falha (passageira ou permanente) lança em vez de virar nil")
    func readConfigTypedReportsTheFailure() throws {
        let (fs, _, store) = makeStore()
        try store.writeConfig("janela", Data([7]))
        #expect(try store.readConfigTyped("janela") == Data([7]))
        #expect(try store.readConfigTyped("nunca.gravada") == nil)
        let file = AppGroupStore.configName("janela")
        fs.typedFailure = [file: Self.transient]
        #expect(throws: Self.transient) { _ = try store.readConfigTyped("janela") }
        fs.typedFailure = [file: Self.permanent]
        #expect(throws: Self.permanent) { _ = try store.readConfigTyped("janela") }
    }

    // MARK: - a existência tipada (o ponto único da parede do boot)

    @Test("L1 — blobExists: a PASSAGEIRA conta como PRESENTE (antes: ausente, e a parede do boot não subia); a PERMANENTE como antes (ausente); o ausente e o presente de verdade (mutante: M-L1-passageira-nil)")
    func blobExistsTransientCountsAsPresent() throws {
        let (fs, _, store) = makeStore()
        try store.writeBlob(named: "grafo", plaintext: Data([1]))
        #expect(store.blobExists(named: "grafo"))
        #expect(!store.blobExists(named: "nunca.gravado"))
        fs.typedFailure = ["blob.grafo": Self.transient]
        #expect(store.blobExists(named: "grafo"), "o arquivo que não se leu agora foi dado por ausente")
        fs.typedFailure = ["blob.grafo": Self.permanent]
        #expect(!store.blobExists(named: "grafo"))
    }

    @Test("TASK-140 recuo — blobExists com transientAsAbsent (só o rotation.state o passa): a PASSAGEIRA conta como AUSENTE, como antes do L1; o presente de verdade segue presente (mutante: M-a-exists)")
    func blobExistsTransientAsAbsent() throws {
        let (fs, _, store) = makeStore()
        try store.writeBlob(named: "rotation.state", plaintext: Data([1]))
        #expect(store.blobExists(named: "rotation.state", transientAsAbsent: true))
        fs.typedFailure = ["blob.rotation.state": Self.transient]
        #expect(!store.blobExists(named: "rotation.state", transientAsAbsent: true))
        #expect(store.blobExists(named: "rotation.state"), "sem a flag, a passageira segue presente (o L1)")
    }

    // MARK: - F1-01: o `writeRotatingBlob`

    @Test("F1-01 — writeRotatingBlob com falha PASSAGEIRA na leitura do cabeçalho anterior: lança StoredReadFailure sem cunhar chave nem gravar; a nova tentativa grava e aposenta a chave anterior")
    func writeRotatingBlobTransientThrowsWithoutMintingOrWriting() throws {
        let fs = FaultyAppGroupFileSystem()
        let items = InMemoryKeychainItemStore()
        let key = SessionKeyProvider(itemStore: items)
        let store = AppGroupStore(fileSystem: fs, sessionKey: key)
        try store.writeRotatingBlob(named: "session.state", plaintext: Data([1, 2, 3]))
        let before = try #require(fs.inner.files["blob.session.state"])
        let header = try #require(AppGroupStore.rotatingHeader(before))
        let inventoryBefore = items.inventory
        fs.typedFailure = ["blob.session.state": Self.transient]
        #expect(throws: Self.transient) {
            try store.writeRotatingBlob(named: "session.state", plaintext: Data([9, 9]))
        }
        #expect(fs.inner.files["blob.session.state"] == before, "o arquivo mudou apesar da falha passageira na leitura do cabeçalho")
        #expect(items.inventory == inventoryBefore, "uma chave foi cunhada ou aposentada apesar da falha passageira")
        #expect(try key.dataKey(id: header.id) != nil, "a chave anterior saiu sem a gravação concluir")
        fs.typedFailure = [:]
        try store.writeRotatingBlob(named: "session.state", plaintext: Data([9, 9]))
        #expect(try store.readRotatingOnly(named: "session.state") == Data([9, 9]))
        #expect(try key.dataKey(id: header.id) == nil, "a nova tentativa não aposentou a chave anterior")
    }
}
