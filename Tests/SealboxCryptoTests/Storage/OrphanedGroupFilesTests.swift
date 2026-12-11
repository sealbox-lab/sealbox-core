import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §28.1c — a limpeza dos órfãos do contêiner no commit da identidade (T7, nível do keystore). Com o código de acesso desligado,
/// o iOS apaga as chaves (a classe da §28), e os arquivos que ficam são órfãos que nenhuma chave abre: a criação e o restore
/// seguintes os apagam na MESMA seção crítica que confere a ausência do bundle — nunca fora do lock que protege o que podem
/// apagar. O sentinela do lock fica (só o triturador o apaga), e os nomes do `keep` ficam na raiz do App Group (os arquivos do
/// backup automático, que a §27 decide na fila dela).
@Suite("OrphanedGroupFiles — a limpeza dos órfãos no commit da identidade (§28.1c, T7)")
struct OrphanedGroupFilesTests {
    private let sentinel = RealAppGroupFileSystem.lockSentinel

    /// Uma raiz de rascunhos cujo apagar falha para um nome (T7-vi).
    private final class FailingRoot: ShredderFiles, @unchecked Sendable {
        let inner = InMemoryAppGroupFileSystem()
        let failOn: String
        init(failOn: String) { self.failOn = failOn }
        func rootFilenames() throws -> [String] { try inner.rootFilenames() }
        func deleteReporting(_ filename: String) throws {
            if filename == failOn { throw CocoaError(.fileWriteNoPermission) }
            try inner.deleteReporting(filename)
        }
    }

    private func keyStore(items: any KeychainItemStore = InMemoryKeychainItemStore(), fs: LockObservingAppGroupFileSystem,
                          keep: Set<String> = [], others: [any ShredderFiles] = []) -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: fs,
                                orphans: OrphanedGroupFiles(appGroup: AppGroupRoot(files: fs, keep: keep), others: others),
                                certEpoch: 1, notAfter: 1_820_000_000)
    }

    /// Os órfãos de uma identidade que o sistema apagou: blobs cifrados por chaves que já não existem, a config em claro e o sentinela.
    private func seedOrphans(_ fs: LockObservingAppGroupFileSystem) throws {
        try fs.inner.write(Data([0xDE, 0xAD]), to: "blob.contacts.graph")
        try fs.inner.write(Data("compact".utf8), to: "config.active.mode")
        try fs.inner.write(Data(), to: sentinel)
    }

    @Test("T7-i e T7-vii — sem identidade, a criação apaga todo órfão das duas raízes, menos o sentinela, e cria (mutantes: o commit sem a limpeza; o sentinela apagado)")
    func creationClearsOrphans() throws {
        let fs = LockObservingAppGroupFileSystem()
        let drafts = InMemoryAppGroupFileSystem()
        try seedOrphans(fs)
        try drafts.write(Data([1]), to: "blob.draft.antigo")
        let ks = keyStore(fs: fs, others: [drafts])
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(Set(fs.inner.files.keys) == [sentinel], "sobrou na raiz do App Group: \(fs.inner.files.keys.sorted())")
        #expect(drafts.files.isEmpty, "sobrou nos rascunhos: \(drafts.files.keys.sorted())")
        #expect(try ks.currentBundle().name == "Ana")
    }

    @Test("TASK-67, R23 — a limpeza pula também o sentinela dos rascunhos (D), em toda raiz: só o triturador o apaga, por último (mutante: a limpeza pula só o sentinela do G)")
    func creationKeepsTheDraftsLockSentinelToo() throws {
        let draftsSentinel = RealAppGroupFileSystem.draftsLockSentinel
        let fs = LockObservingAppGroupFileSystem()
        let drafts = InMemoryAppGroupFileSystem()
        try seedOrphans(fs)
        try fs.inner.write(Data(), to: draftsSentinel)
        try drafts.write(Data([1]), to: "blob.draft.antigo")
        try drafts.write(Data(), to: draftsSentinel)
        let ks = keyStore(fs: fs, others: [drafts])
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(Set(fs.inner.files.keys) == [sentinel, draftsSentinel], "a limpeza apagou um sentinela da raiz do App Group: \(fs.inner.files.keys.sorted())")
        #expect(Set(drafts.files.keys) == [draftsSentinel], "a limpeza apagou o sentinela de D da raiz dos rascunhos, ou deixou órfão: \(drafts.files.keys.sorted())")
    }

    @Test("T7-i — o restore limpa igual à criação: o mesmo commit (mutante: a limpeza só na criação)")
    func restoreClearsOrphans() throws {
        let source = keyStore(fs: LockObservingAppGroupFileSystem())
        _ = try source.generateIdentity(name: "Ana", hardwareMode: .software)
        let material = try source.exportableForBackup(context: .absent)
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let ks = keyStore(fs: fs)
        _ = try ks.restoreIdentity(from: material, notAfter: 1_820_000_000, restoringData: {})
        #expect(Set(fs.inner.files.keys) == [sentinel], "o restore deixou órfãos: \(fs.inner.files.keys.sorted())")
    }

    @Test("T7-ii — todo apagar da limpeza acontece com o lock do App Group na mão (mutante: a limpeza antes do lock)")
    func everyDeleteIsUnderTheLock() throws {
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        _ = try keyStore(fs: fs).generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(fs.deletes.count == 2, "a limpeza não apagou os dois órfãos: \(fs.deletes.map(\.name))")
        let unlocked = fs.deletes.filter { !$0.locked }.map(\.name)
        #expect(unlocked.isEmpty, "apagou fora do lock: \(unlocked)")
    }

    @Test("T7-iii — a corrida: outra criação termina (commit e createdAt) logo antes de esta tomar o lock; esta lança identityExists e não apaga nada da vencedora (mutante: decidir a limpeza por uma leitura de fora do lock)")
    func racingCreationKeepsTheWinnersFiles() throws {
        let items = InMemoryKeychainItemStore()
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let a = keyStore(items: items, fs: fs), b = keyStore(items: items, fs: fs)
        fs.inner.beforeNextAcquisition = {
            _ = try? b.generateIdentity(name: "Bia", hardwareMode: .software)
            try? fs.inner.write(Data([0x42]), to: "config.identity.createdAt")   // o que a fachada grava depois do commit de B
        }
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) { _ = try a.generateIdentity(name: "Ana", hardwareMode: .software) }
        #expect(fs.inner.files["config.identity.createdAt"] == Data([0x42]), "a criação que perdeu apagou o createdAt da vencedora")
        #expect(fs.deletes.map(\.name).sorted() == ["blob.contacts.graph", "config.active.mode"], "os órfãos saíram mais de uma vez, ou sobraram")
        #expect(try a.currentBundle().name == "Bia")
    }

    @Test("T7-iv — o lock ocupado: a criação lança ocupado, sem apagar nada e sem criar (mutante: ocupado → limpa sem o lock)")
    func busyLockClearsNothing() throws {
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let before = fs.inner.files
        fs.inner.holdsLockExternally = true
        let ks = keyStore(fs: fs)
        #expect(throws: AppGroupLockBusy.self) { _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software) }
        #expect(fs.deletes.isEmpty)
        #expect(fs.inner.files == before)
        #expect(throws: KeychainEnclaveKeyStoreError.noIdentity) { _ = try ks.currentBundle() }
    }

    @Test("T7-v — o guard estrito: um status inesperado na consulta do bundle (-25308) falha fechado, sem limpar nem criar (mutante: o guard de antes, que tratava todo não-sucesso como ausência)")
    func unexpectedStatusFailsClosed() throws {
        let items = InMemoryKeychainItemStore()
        let hook = ReadHookKeychainItemStore(inner: items, account: "identity.bundle.sbxb")
        hook.failWith = errSecInteractionNotAllowed
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let before = fs.inner.files
        let ks = keyStore(items: hook, fs: fs)
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecInteractionNotAllowed)) {
            _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        }
        #expect(fs.deletes.isEmpty && fs.inner.files == before, "limpou com o status inesperado")
        #expect(!items.liveServices.contains(KeychainEnclaveKeyStore.service), "criou com o status inesperado")
    }

    @Test("T7-v — o guard estrito também no restore: o status inesperado (-25308) na consulta de dentro do lock falha fechado, sem os dados do restore, sem limpar nem criar (mutantes: o guard de dentro do restore tirado; trocado pelo frouxo)")
    func unexpectedStatusFailsClosedOnRestore() throws {
        let source = keyStore(fs: LockObservingAppGroupFileSystem())
        _ = try source.generateIdentity(name: "Ana", hardwareMode: .software)
        let material = try source.exportableForBackup(context: .absent)
        let items = InMemoryKeychainItemStore()
        let hook = ReadHookKeychainItemStore(inner: items, account: "identity.bundle.sbxb")
        hook.failWith = errSecInteractionNotAllowed
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let before = fs.inner.files
        let drafts = InMemoryAppGroupFileSystem()
        try drafts.write(Data([1]), to: "blob.draft.antigo")
        let ks = keyStore(items: hook, fs: fs, others: [drafts])
        var restoringDataRan = false
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecInteractionNotAllowed)) {
            _ = try ks.restoreIdentity(from: material, notAfter: 1_820_000_000, restoringData: { restoringDataRan = true })
        }
        #expect(!restoringDataRan, "gravou os dados do restore com o status inesperado")
        #expect(fs.deletes.isEmpty && fs.inner.files == before, "limpou com o status inesperado")
        #expect(drafts.files == ["blob.draft.antigo": Data([1])], "apagou os rascunhos com o status inesperado")
        #expect(!items.liveServices.contains(KeychainEnclaveKeyStore.service), "restaurou com o status inesperado")
    }

    @Test("T7-vi — um apagar que falha: a criação lança o Failure com o nome, os outros órfãos saem, e nada é criado (mutantes: parar no primeiro; engolir a falha)")
    func failedDeleteIsReportedAndNothingIsCreated() throws {
        let items = InMemoryKeychainItemStore()
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        // o que falha vem PRIMEIRO na listagem ordenada, com outro depois dele: parar no primeiro deixaria o de depois
        let drafts = FailingRoot(failOn: "blob.draft.a-teimoso")
        try drafts.inner.write(Data([1]), to: "blob.draft.a-teimoso")
        try drafts.inner.write(Data([2]), to: "blob.draft.z-outro")
        let ks = keyStore(items: items, fs: fs, others: [drafts])
        #expect(throws: OrphanedGroupFiles.Failure(failed: ["blob.draft.a-teimoso"])) {
            _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        }
        #expect(Set(fs.inner.files.keys) == [sentinel], "os órfãos da outra raiz ficaram: \(fs.inner.files.keys.sorted())")
        #expect(Set(drafts.inner.files.keys) == ["blob.draft.a-teimoso"], "parou no primeiro: \(drafts.inner.files.keys.sorted())")
        #expect(!items.liveServices.contains(KeychainEnclaveKeyStore.service), "criou depois de a limpeza falhar")
    }

    @Test("T7-vi (G4 r35, T-1) — a raiz que falha NÃO é a última: a das others[0] falha, e a das others[1] ainda tem os órfãos apagados; a criação lança o Failure e nada é criado (mutante: parar na primeira raiz que falha)")
    func failingRootDoesNotStopTheNextRoot() throws {
        let items = InMemoryKeychainItemStore()
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let first = FailingRoot(failOn: "blob.draft.a-teimoso")
        try first.inner.write(Data([1]), to: "blob.draft.a-teimoso")
        let second = InMemoryAppGroupFileSystem()
        try second.write(Data([2]), to: "blob.draft.b-orfao")
        try second.write(Data([3]), to: "blob.draft.c-orfao")
        let ks = keyStore(items: items, fs: fs, others: [first, second])
        #expect(throws: OrphanedGroupFiles.Failure(failed: ["blob.draft.a-teimoso"])) {
            _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        }
        #expect(second.files.isEmpty, "parou na raiz que falhou: sobrou na seguinte \(second.files.keys.sorted())")
        #expect(Set(fs.inner.files.keys) == [sentinel], "sobrou na raiz do App Group: \(fs.inner.files.keys.sorted())")
        #expect(!items.liveServices.contains(KeychainEnclaveKeyStore.service), "criou depois de a limpeza falhar")
    }

    @Test("T7-viii — com identidade, a criação lança identityExists e o contêiner fica intacto byte a byte")
    func withIdentityNothingIsTouched() throws {
        let fs = LockObservingAppGroupFileSystem()
        let ks = keyStore(fs: fs)
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        try fs.inner.write(Data([7]), to: "blob.contacts.graph")
        try fs.inner.write(Data([8]), to: "config.identity.createdAt")
        let before = fs.inner.files
        let deletesBefore = fs.deletes.count
        #expect(throws: KeychainEnclaveKeyStoreError.identityExists) { _ = try ks.generateIdentity(name: "Bia", hardwareMode: .software) }
        #expect(fs.inner.files == before && fs.deletes.count == deletesBefore)
    }

    @Test("T7-ix — o keep vale só na raiz do App Group: o arquivo do automático fica ali byte a byte (o encerrando, 0x02), e o de mesmo nome noutra raiz sai (mutantes: o keep ignorado; o keep aplicado a toda raiz)")
    func keepOnlyInTheAppGroupRoot() throws {
        let kept = "config.backup.autoEnabled"
        let closing = Data([0x02, 0x00])
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        try fs.inner.write(closing, to: kept)
        let other = InMemoryAppGroupFileSystem()
        try other.write(Data([0x01]), to: kept)
        _ = try keyStore(fs: fs, keep: [kept], others: [other]).generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(Set(fs.inner.files.keys) == [sentinel, kept])
        #expect(fs.inner.files[kept] == closing, "o encerrando mudou")
        #expect(other.files.isEmpty, "o keep valeu na outra raiz")
    }

    @Test("a limpeza vazia dos testes (`.none`) não apaga nada — é a forma sem as raízes, que a produção não alcança")
    func noneClearsNothing() throws {
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let before = fs.inner.files
        try OrphanedGroupFiles.none.deleteAll()
        _ = try KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                        lock: fs, certEpoch: 1, notAfter: 1_820_000_000)
            .generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(fs.inner.files == before)
    }

    /// Uma raiz cuja listagem lança (o buraco do item 65: a falha da listagem não era verificada).
    private final class FailingListingRoot: ShredderFiles, @unchecked Sendable {
        let inner = InMemoryAppGroupFileSystem()
        func rootFilenames() throws -> [String] { throw CocoaError(.fileReadNoPermission) }
        func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }
    }

    @Test("a listagem que falha: o Failure inclui a raiz, e as outras raízes são limpas mesmo assim — tenta todos (mutante: engolir a falha da listagem)")
    func failingListingIsReportedInFailure() throws {
        let fs = LockObservingAppGroupFileSystem()
        try seedOrphans(fs)
        let failingRoot = FailingListingRoot()
        let orphans = OrphanedGroupFiles(appGroup: AppGroupRoot(files: fs, keep: []), others: [failingRoot])
        #expect(throws: OrphanedGroupFiles.Failure(failed: ["a raiz 1: a listagem"])) {
            try orphans.deleteAll()
        }
        #expect(Set(fs.inner.files.keys) == Set([sentinel]), "a raiz do App Group não foi limpa porque outra listagem falhou (o deleteAll tenta todos)")
    }
}
