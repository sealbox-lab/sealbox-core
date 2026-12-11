import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O sistema de arquivos REAL do App Group com um diretório temporário no lugar do contêiner (o runner não tem o entitlement, e o
/// `containerURL` volta nil): a gravação, o apagar que relata e o laço do `flock`. Auditoria de 26/09: os mutantes dessas linhas
/// sobreviviam todos — nenhum teste chegava no real, e o contêiner e a espera entram por `init` para chegar.
@Suite("RealAppGroupFileSystem — o real num diretório temporário")
struct RealAppGroupFileSystemTests {
    /// As esperas pedidas entre as tentativas do `flock`, na ordem (a espera roda na thread de quem pede o lock).
    private final class Pauses: @unchecked Sendable {
        private let lock = NSLock()
        private var recorded: [useconds_t] = []
        var values: [useconds_t] { lock.lock(); defer { lock.unlock() }; return recorded }
        func add(_ value: useconds_t) { lock.lock(); recorded.append(value); lock.unlock() }
    }

    private func makeDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sbx-real-fs-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// A outra abertura: outra descrição de arquivo do mesmo sentinela, com o `flock` exclusivo na mão.
    private func holdLock(in dir: URL, sentinel: String = RealAppGroupFileSystem.lockSentinel) -> Int32 {
        let fd = open(dir.appendingPathComponent(sentinel).path, O_CREAT | O_RDWR, 0o644)
        #expect(fd >= 0)
        #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
        return fd
    }

    /// O atributo que orienta o sistema a deixar o arquivo fora do backup (§28.1b).
    private func isExcluded(_ url: URL) throws -> Bool {
        try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
    }

    @Test("§28 T5 — a gravação sai marcada fora do backup, e a regravação de novo: a marca vem DEPOIS da gravação atômica, que cria um inode novo e a apaga (medido, 28.13 M-B) (mutantes: sem marca; a marca antes da gravação)")
    func writeMarksExcludedFromBackup() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        try fs.write(Data([1]), to: "blob.x")
        #expect(try isExcluded(dir.appendingPathComponent("blob.x")), "a gravação não marcou")
        try fs.write(Data([2]), to: "blob.x")
        #expect(try isExcluded(dir.appendingPathComponent("blob.x")), "a regravação atômica apagou a marca e não a pôs de novo")
    }

    @Test("§28 T5 — o sentinela do lock sai marcado fora do backup depois de uma aquisição (mutante: sem marca no sentinela)")
    func lockSentinelIsMarked() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        _ = try fs.withExclusiveLock { 0 }
        #expect(try isExcluded(dir.appendingPathComponent(RealAppGroupFileSystem.lockSentinel)))
    }

    // MARK: - TASK-67, U2: o sentinela do lock dos rascunhos (D), por instância

    @Test("TASK-67, U2 — o D é outro sentinela no MESMO contêiner: a instância com o `lockSentinel` de D cria o drafts.lock (marcado fora do backup) e não o session.lock, e o nome é o do contrato (mutante: sem marca no sentinela de D)")
    func draftsSentinelHasItsOwnNameAndMark() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(RealAppGroupFileSystem.draftsLockSentinel == "drafts.lock")
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, lockSentinel: RealAppGroupFileSystem.draftsLockSentinel)
        _ = try fs.withExclusiveLock { 0 }
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent(RealAppGroupFileSystem.draftsLockSentinel).path))
        #expect(!FileManager.default.fileExists(atPath: dir.appendingPathComponent(RealAppGroupFileSystem.lockSentinel).path), "a instância de D abriu o sentinela do G")
        #expect(try isExcluded(dir.appendingPathComponent(RealAppGroupFileSystem.draftsLockSentinel)))
    }

    @Test("TASK-67, U2 — G e D são locks independentes: com o G na mão por outra descrição, a instância de D obtém o dela e a de G segue ocupada; com o D na mão, a de G obtém (mutante: a instância de D ignora o lockSentinel e abre o session.lock)")
    func draftsLockAndSessionLockAreIndependent() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let sessionFS = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        let draftsFS = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, lockSentinel: RealAppGroupFileSystem.draftsLockSentinel)
        let heldSession = holdLock(in: dir)
        #expect(try draftsFS.withExclusiveLock { 7 } == 7, "o D esperou pelo G: os dois usam o mesmo sentinela")
        #expect(throws: AppGroupLockBusy.self) { try sessionFS.withExclusiveLock {} }
        close(heldSession)
        let heldDrafts = holdLock(in: dir, sentinel: RealAppGroupFileSystem.draftsLockSentinel)
        defer { close(heldDrafts) }
        #expect(throws: AppGroupLockBusy.self) { try draftsFS.withExclusiveLock {} }
        #expect(try sessionFS.withExclusiveLock { 9 } == 9, "o G esperou pelo D: os dois usam o mesmo sentinela")
    }

    @Test("§28 T5 — a varredura da partida marca os arquivos gravados crus (de antes da marca, ou de uma queda entre gravar e marcar) e não toca um oculto, que o sistema gerencia (mutantes: a varredura vazia; a que marca os ocultos)")
    func markAllExcludedMarksRawFilesButNotHidden() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        try Data([1]).write(to: dir.appendingPathComponent("config.cru"))
        try Data([2]).write(to: dir.appendingPathComponent("blob.cru"))
        try Data([3]).write(to: dir.appendingPathComponent(".oculto"))
        #expect(try !isExcluded(dir.appendingPathComponent("config.cru")), "o arquivo cru já nasceu marcado: o teste não prova nada")
        try fs.markAllExcluded()
        #expect(try isExcluded(dir.appendingPathComponent("config.cru")))
        #expect(try isExcluded(dir.appendingPathComponent("blob.cru")))
        #expect(try !isExcluded(dir.appendingPathComponent(".oculto")), "a varredura tocou o oculto")
    }

    @Test("grava e lê de volta; o apagar que relata apaga, e no ausente lança")
    func writeReadDeleteReporting() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        try fs.write(Data([1, 2, 3]), to: "blob.x")
        #expect(fs.read("blob.x") == Data([1, 2, 3]))
        try fs.deleteReporting("blob.x")
        #expect(fs.read("blob.x") == nil)
        #expect(throws: (any Error).self) { try fs.deleteReporting("blob.x") }
    }

    @Test("G4 r23 (KS2) — o apagar sem relatório só engole o arquivo ausente: sem contêiner ele lança, como a gravação")
    func deleteSwallowsOnlyMissing() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try RealAppGroupFileSystem(container: { dir }, pause: { _ in }).delete("blob.ausente")
        #expect(throws: RealAppGroupFileSystem.Failure.containerUnavailable) {
            try RealAppGroupFileSystem(container: { nil }, pause: { _ in }).delete("blob.x")
        }
    }

    @Test("sem contêiner: a leitura dá ausente, a gravação lança containerUnavailable e o lock dá ocupado")
    func noContainer() throws {
        let fs = RealAppGroupFileSystem(container: { nil }, pause: { _ in })
        #expect(fs.read("x") == nil)
        #expect(throws: RealAppGroupFileSystem.Failure.containerUnavailable) { try fs.write(Data([1]), to: "x") }
        #expect(throws: AppGroupLockBusy.self) { try fs.withExclusiveLock {} }
    }

    @Test("o lock livre: o corpo roda na primeira tentativa, sem esperar")
    func freeLockRunsBody() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let pauses = Pauses()
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { pauses.add($0) })
        #expect(try fs.withExclusiveLock { 7 } == 7)
        #expect(pauses.values.isEmpty)
    }

    @Test("o lock tomado por outro: três tentativas com uma espera entre cada, e ocupado — nunca espera o processo que segura")
    func heldLockIsBusyAfterRetries() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let holder = holdLock(in: dir)
        defer { close(holder) }
        let pauses = Pauses()
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { pauses.add($0) })
        #expect(throws: AppGroupLockBusy.self) { try fs.withExclusiveLock {} }
        #expect(pauses.values == Array(repeating: RealAppGroupFileSystem.lockRetryMicroseconds, count: 2))   // 40-T0136: três tentativas ⇒ duas esperas, literal e não a constante da produção
    }

    @Test("o outro solta o lock durante a espera: a tentativa seguinte o pega, o corpo roda, e o lock se solta no fim")
    func releasedDuringPauseIsAcquired() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let holder = holdLock(in: dir)
        defer { close(holder) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in _ = flock(holder, LOCK_UN) })
        #expect(try fs.withExclusiveLock { 7 } == 7)
        #expect(flock(holder, LOCK_EX | LOCK_NB) == 0, "o lock ficou preso depois do corpo")
    }

    // MARK: T19 — o campo `contended` do `AppGroupLockBusy` (TASK-70, V12-P1 (b)): só o conflito é «ocupado de verdade»

    /// A tentativa do `flock` injetada: devolve, em ordem, o que o `roteiro` manda (0 = obtido; senão o `errno`), a última entrada se passar do fim
    /// (a chamada a mais não derruba o teste: a contagem é que reprova), e conta as chamadas.
    private final class Attempts: @unchecked Sendable {
        private let lock = NSLock()
        private let script: [Int32]
        private var _calls = 0
        init(_ script: [Int32]) { self.script = script }
        var calls: Int { lock.withLock { _calls } }
        func next() -> Int32 { lock.withLock { let value = script[min(_calls, script.count - 1)]; _calls += 1; return value } }
    }

    @Test("T70 T19 (a) — o contêiner nulo: o lock não foi obtido, mas ninguém o segura (contended: false)")
    func nilContainerIsNotContended() throws {
        let fs = RealAppGroupFileSystem(container: { nil }, pause: { _ in })
        #expect(throws: AppGroupLockBusy(contended: false)) { try fs.withExclusiveLock {} }
    }

    @Test("T70 T19 (b) — o diretório inexistente (o open do sentinela falha): contended: false")
    func missingDirectoryIsNotContended() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sbx-real-fs-nao-existe-\(UUID().uuidString)")
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        #expect(throws: AppGroupLockBusy(contended: false)) { try fs.withExclusiveLock {} }
    }

    @Test("T70 T19 (c) — outro descritor segura o flock (o conflito real, pela primitiva de produção): contended: true")
    func heldLockIsContended() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let holder = holdLock(in: dir)
        defer { close(holder) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        #expect(throws: AppGroupLockBusy(contended: true)) { try fs.withExclusiveLock {} }
    }

    @Test("T70 T19 (e) — o padrão do init é o conflito: AppGroupLockBusy() == AppGroupLockBusy(contended: true), e ≠ contended: false")
    func defaultIsContended() {
        #expect(AppGroupLockBusy() == AppGroupLockBusy(contended: true))
        #expect(AppGroupLockBusy() != AppGroupLockBusy(contended: false))
    }

    @Test("T70 T19 (f) — o flock que falha com EINVAL nas três tentativas: contended: false, e a tentativa chamada três vezes")
    func otherErrnoInAllAttemptsIsNotContended() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let attempts = Attempts([EINVAL, EINVAL, EINVAL])
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, tryLock: { _ in attempts.next() })
        #expect(throws: AppGroupLockBusy(contended: false)) { try fs.withExclusiveLock {} }
        #expect(attempts.calls == 3, "as três tentativas do §19.11: \(attempts.calls)")
    }

    @Test("T70 T19 (g) — EWOULDBLOCK, EWOULDBLOCK, EINVAL: a última tentativa decide, contended: false")
    func lastAttemptWithOtherErrnoDecidesNotContended() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let attempts = Attempts([EWOULDBLOCK, EWOULDBLOCK, EINVAL])
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, tryLock: { _ in attempts.next() })
        #expect(throws: AppGroupLockBusy(contended: false)) { try fs.withExclusiveLock {} }
        #expect(attempts.calls == 3, "as três tentativas do §19.11: \(attempts.calls)")
    }

    @Test("T70 T19 (h) — EINVAL, EINVAL, EWOULDBLOCK: a última tentativa decide, contended: true")
    func lastAttemptWithWouldBlockDecidesContended() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let attempts = Attempts([EINVAL, EINVAL, EWOULDBLOCK])
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, tryLock: { _ in attempts.next() })
        #expect(throws: AppGroupLockBusy(contended: true)) { try fs.withExclusiveLock {} }
        #expect(attempts.calls == 3, "as três tentativas do §19.11: \(attempts.calls)")
    }

    @Test("T70 T19 (i) — a primitiva de produção sobre um descritor inválido devolve EBADF, e não o EWOULDBLOCK do conflito (a página flock(2) lista o EBADF; o Darwin com o descritor −1: por leitura)")
    func systemTryLockReportsTheRealErrno() {
        #expect(RealAppGroupFileSystem.systemTryLock(-1) == EBADF)
    }

    // MARK: T25 (a) — o `readPrefix` do Real (órfão rotativo, spec A v15.1 §6.2)

    /// Um arquivo com bytes que se distinguem pela posição (o prefixo errado não passa por acaso).
    private func patternedData(count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) }) }

    /// O que a leitura injetada viu: quantas vezes foi chamada, quantos bytes entregou, e o maior "já entregue + pedido agora".
    private final class ChunkLog: @unchecked Sendable {
        private let lock = NSLock()
        private var _calls = 0
        private var _delivered = 0
        private var _worstReach = 0
        var calls: Int { lock.withLock { _calls } }
        var delivered: Int { lock.withLock { _delivered } }
        var worstReach: Int { lock.withLock { _worstReach } }
        func asked(_ count: Int) -> Int {
            lock.withLock { _calls += 1; _worstReach = max(_worstReach, _delivered + count); return _calls }
        }
        func gave(_ count: Int) { lock.withLock { _delivered += count } }
    }

    private struct ReadFailed: Error {}

    @Test("T25 (a) — o prefixo do Real: os 34 primeiros bytes de 1 MiB, os 10 de um arquivo curto, nil no ausente, Data() em count 0 (mutante: a constante sem o + 1, o prefixo de 33)")
    func readPrefixReturnsTheFirstBytes() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        let big = patternedData(count: 1 << 20)
        try fs.write(big, to: "blob.big")
        try fs.write(patternedData(count: 10), to: "blob.short")
        #expect(fs.readPrefix("blob.big", count: 34) == Data(big.prefix(34)))
        #expect(fs.readPrefix("blob.big", count: 34) == Data(fs.read("blob.big")!.prefix(34)))
        #expect(fs.readPrefix("blob.short", count: 34) == patternedData(count: 10))
        #expect(fs.readPrefix("blob.ausente", count: 34) == nil)
        #expect(fs.readPrefix("blob.big", count: 0) == Data())
        #expect(RealAppGroupFileSystem(container: { nil }, pause: { _ in }).readPrefix("blob.big", count: 34) == nil, "sem contêiner o prefixo dá nil, como o read")
    }

    @Test("T25 (a, v7/v8) — a leitura curta: um byte por chamada ainda completa os 34 do arquivo de 1 MiB, a injeção é CHAMADA (≥ 34 vezes) e nunca pede além do count (mutantes: M-sem-laço, M-real-sem-readPrefix-próprio)")
    func readPrefixLoopsOverShortReadsAndUsesTheInjectedPrimitive() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let big = patternedData(count: 1 << 20)
        try Data(big).write(to: dir.appendingPathComponent("blob.big"))
        try patternedData(count: 10).write(to: dir.appendingPathComponent("blob.short"))

        let bigLog = ChunkLog()
        let fsBig = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, readChunk: { handle, count in
            _ = bigLog.asked(count)
            let chunk = try handle.read(upToCount: 1) ?? Data()
            bigLog.gave(chunk.count)
            return chunk
        })
        #expect(fsBig.readPrefix("blob.big", count: 34) == Data(big.prefix(34)))
        #expect(bigLog.calls >= 34, "a leitura injetada não foi usada o bastante: \(bigLog.calls) chamadas")
        #expect(bigLog.worstReach <= 34, "a leitura pediu além do count: \(bigLog.worstReach)")
        #expect(bigLog.delivered == 34)

        let shortLog = ChunkLog()
        let fsShort = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, readChunk: { handle, count in
            _ = shortLog.asked(count)
            let chunk = try handle.read(upToCount: 1) ?? Data()
            shortLog.gave(chunk.count)
            return chunk
        })
        #expect(fsShort.readPrefix("blob.short", count: 34) == patternedData(count: 10))
        #expect(shortLog.delivered == 10)
        #expect(shortLog.calls == 11, "10 bytes e a leitura vazia que fecha o laço")
    }

    @Test("T25 (a, v9/v10) — o erro no meio do laço devolve nil (e não o prefixo curto), depois de 0 e depois de 5 bytes, e a primitiva não é chamada de novo depois de lançar (mutantes: M-erro-vira-fim, M-tenta-de-novo)", arguments: [0, 5])
    func readPrefixReturnsNilWhenThePrimitiveThrows(deliveredBeforeFailing k: Int) throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try patternedData(count: 1 << 20).write(to: dir.appendingPathComponent("blob.big"))
        let log = ChunkLog()
        // lança UMA vez, na chamada k + 1, e depois voltaria a entregar bytes: o laço que tenta de novo completaria os 34
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in }, readChunk: { handle, count in
            let call = log.asked(count)
            if call == k + 1 { throw ReadFailed() }
            let chunk = try handle.read(upToCount: 1) ?? Data()
            log.gave(chunk.count)
            return chunk
        })
        #expect(fs.readPrefix("blob.big", count: 34) == nil)
        #expect(log.calls <= k + 1, "depois de lançar a primitiva foi chamada de novo: \(log.calls) chamadas")
    }

    /// A MEDIDA do padrão com um diretório no lugar do arquivo (API fechada; spec §8 T25 (a): «medida a registrar, não decide»): no simulador
    /// iOS 26.5 é a abertura (`FileHandle(forReadingFrom:)`) que lança, e não o `read(upToCount:)`. Por isso este caso NÃO discrimina o `try?` do
    /// adaptador (o `readPrefix` já devolve `nil` pela abertura, antes dele): quem o pega é a régua `callsites`. O que o teste prende é o `nil`.
    @Test("T25 (a, v10/v11) — o PADRÃO da primitiva com um diretório no lugar do arquivo: nil")
    func readPrefixOfADirectoryIsNilWithTheSystemDefault() throws {
        let dir = try makeDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let asDirectory = dir.appendingPathComponent("blob.dir")
        try FileManager.default.createDirectory(at: asDirectory, withIntermediateDirectories: false)
        let fs = RealAppGroupFileSystem(container: { dir }, pause: { _ in })
        #expect(fs.readPrefix("blob.dir", count: 34) == nil)
    }
}
