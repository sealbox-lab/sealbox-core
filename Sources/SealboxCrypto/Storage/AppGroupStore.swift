import CryptoKit
import Foundation

/// Boundary 1:1 do FILESYSTEM do App Group — mesma régua do `KeychainItemStore` (condição 1,
/// 10/06): zero lógica aqui; o `AppGroupStore` monta tudo. O REAL depende do container do App
/// Group (entitlement) — indisponível no runner; **probe em personal team feito em 11/06** (decisão
/// 10/06: medir; `documentacao/implementacao/probe-f5-2026-06.md`, item 4: o contêiner existe, no simulador). Dublê em Tests/Support.
@_spi(TestSupport) public protocol AppGroupFileSystem: AppGroupLock, ShredderFiles {
    func read(_ filename: String) -> Data?
    /// Os primeiros `count` bytes do arquivo (ou o arquivo inteiro, se for menor); `nil` para o ausente e para qualquer falha de
    /// leitura — o contrato do `read`, em que ausente e ilegível não se distinguem. Para ler só o cabeçalho em claro de um blob
    /// rotativo sem trazer o arquivo à memória (órfão rotativo, §6.2).
    func readPrefix(_ filename: String, count: Int) -> Data?
    /// TASK-113/TASK-110 (19/11): a leitura TIPADA (`StoredRead`): ausente, lido, ou a falha passageira ou permanente pelo código do erro do sistema.
    /// O padrão do protocolo passa pelo `read` (nil ⇒ ausente: os dublês valem sem mudança); o `Real` e o decorador dizem a falha.
    func readTyped(_ filename: String) -> StoredRead
    func write(_ data: Data, to filename: String) throws
    func delete(_ filename: String) throws
}

extension AppGroupFileSystem {
    /// O padrão passa pelo `read` de quem conforma (os dublês valem sem mudança) e NÃO poupa leitura: só o `Real` e o decorador poupam.
    public func readPrefix(_ filename: String, count: Int) -> Data? {
        read(filename).map { Data($0.prefix(count)) }
    }

    @_spi(SealboxInternal) public func readTyped(_ filename: String) -> StoredRead {
        read(filename).map(StoredRead.read) ?? .absent
    }
}

/// O lock do estado de sessão não foi obtido (§19.11). `contended` = outra operação o segura (o `flock` devolveu `EWOULDBLOCK` na última tentativa, ou a
/// espera entre threads venceu); `false` = o sentinela não abriu ou o `flock` falhou por outro motivo — o lock não foi obtido, mas ninguém o segura (TASK-70: só o
/// conflito recusa a abertura da SUK). O padrão é `true`: quem lança o erro sem dizer a causa (os dublês, o mapeamento do `lockBusy`) segue significando «o
/// lock está com outro». Os `catch is AppGroupLockBusy` de produção casam pelo tipo e tratam as duas causas como hoje.
@_spi(SealboxInternal) public struct AppGroupLockBusy: Error, Equatable {
    @_spi(SealboxInternal) public let contended: Bool

    @_spi(SealboxInternal) public init(contended: Bool = true) { self.contended = contended }
}

/// O filesystem REAL do App Group. `NSFileProtectionComplete` em TODA escrita (a camada de
/// arquivo da regra-guarda-chuva, modelo-de-seguranca). O contêiner, a espera entre as tentativas do
/// `flock` e a própria tentativa do `flock` entram por `init` (§3.1): em produção, o do App Group, o `usleep` e a `systemTryLock`; no runner, que não tem o
/// entitlement (`containerURL` nil), um diretório temporário exercita a gravação, o apagar e o lock, e a tentativa injetada exercita o `errno` de cada falha
/// (`RealAppGroupFileSystemTests`; auditoria de 26/09 — os mutantes daqui sobreviviam todos).
@_spi(SealboxInternal) public struct RealAppGroupFileSystem: AppGroupFileSystem {
    @_spi(SealboxInternal) public enum Failure: Error, Equatable { case containerUnavailable }

    private let resolveContainer: @Sendable () -> URL?
    private let pause: @Sendable (useconds_t) -> Void
    /// A primitiva de leitura do `readPrefix`: UMA leitura do sistema, que entra por `init` como o `pause` para o teste armar a leitura curta e o
    /// erro (órfão rotativo, §6.2). O erro LANÇA e o fim do arquivo devolve vazio; o padrão é o `systemReadChunk`.
    private let readChunk: @Sendable (FileHandle, Int) throws -> Data
    /// TASK-113/TASK-110 (19/11): a leitura inteira do arquivo da `readTyped`, que entra por `init` como o `readChunk` para o teste armar cada código de erro; o
    /// padrão é o `systemReadFile`.
    private let readFile: @Sendable (URL) throws -> Data
    /// A tentativa do `flock` sem bloquear sobre o descritor do sentinela: 0 = obtido; senão, o `errno` lido logo depois da chamada. Entra por `init` para o
    /// teste armar o `errno` de cada tentativa (T19); o padrão é a `systemTryLock`, e a régua `callsites` o prende no 4.º parâmetro do `init`.
    private let tryLock: @Sendable (Int32) -> Int32
    /// O nome do sentinela deste lock: o do estado de sessão (G, `lockSentinel`) por padrão, ou o dos rascunhos (D, `draftsLockSentinel`). Duas instâncias sobre o MESMO contêiner com
    /// nomes diferentes são dois locks independentes (TASK-67): o `flock` é por arquivo.
    private let sentinelName: String

    @_spi(SealboxInternal) public init(groupIdentifier: String, lockSentinel: String = RealAppGroupFileSystem.lockSentinel) {
        self.init(container: { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupIdentifier) },
                  pause: { usleep($0) }, lockSentinel: lockSentinel)
    }

    init(container: @escaping @Sendable () -> URL?, pause: @escaping @Sendable (useconds_t) -> Void, readChunk: @escaping @Sendable (FileHandle, Int) throws -> Data = systemReadChunk, tryLock: @escaping @Sendable (Int32) -> Int32 = systemTryLock,
         readFile: @escaping @Sendable (URL) throws -> Data = systemReadFile,
         lockSentinel: String = RealAppGroupFileSystem.lockSentinel) {
        self.resolveContainer = container
        self.pause = pause
        self.readChunk = readChunk
        self.readFile = readFile
        self.tryLock = tryLock
        self.sentinelName = lockSentinel
    }

    /// O padrão da tentativa do `flock`: 0 se obteve o lock; senão, o `errno` lido NA MESMA expressão, logo depois da chamada (nada se interpõe entre o `flock` e o
    /// `errno`). `EWOULDBLOCK` é o conflito (outra descrição segura o lock); qualquer outro `errno` não é.
    static func systemTryLock(_ fd: Int32) -> Int32 {
        flock(fd, LOCK_EX | LOCK_NB) == 0 ? 0 : errno
    }

    /// O padrão da primitiva de leitura: o erro do `read(upToCount:)` PROPAGA (`try`, sem `try?` nem `catch`: a régua `callsites` vigia este
    /// corpo), e o `nil` do fim do arquivo vira `Data()` por `?? Data()`. Um erro tratado como fim devolveria um prefixo curto, que o
    /// `rotatingHeaderState` leria como "sem cabeçalho": a chave viva viraria candidata e seria apagada. A assinatura fica numa linha só.
    static func systemReadChunk(_ handle: FileHandle, _ count: Int) throws -> Data {
        try handle.read(upToCount: count) ?? Data()
    }

    /// O padrão da leitura inteira da `readTyped`: o erro do `Data(contentsOf:)` PROPAGA (sem `try?`), para a tabela do `StoredReadFailure.classifying` o ler.
    static func systemReadFile(_ url: URL) throws -> Data {
        try Data(contentsOf: url)
    }

    private func container() throws -> URL {
        guard let container = resolveContainer() else { throw Failure.containerUnavailable }
        return container
    }

    private func url(for filename: String) throws -> URL {
        try container().appendingPathComponent(filename)
    }

    @_spi(SealboxInternal) public func read(_ filename: String) -> Data? {
        // DECISÃO (conferência F4.2): container indisponível aparece como "inexistente" num fluxo
        // só-leitura — o problema só se manifesta na 1ª ESCRITA (que propaga .containerUnavailable).
        // O probe de personal team rodou (11/06, probe-f5-2026-06.md, item 4: o contêiner existe); o read segue devolvendo nil.
        guard let url = try? url(for: filename) else { return nil }
        return try? Data(contentsOf: url)
    }

    /// TASK-113/TASK-110 (19/11): a leitura TIPADA — o contêiner indisponível é ausente, como no `read` (a decisão F4.2: só a 1ª escrita o acusa); o erro da
    /// leitura vai à tabela (`StoredReadFailure.classifying`): ausente, passageira ou permanente.
    @_spi(SealboxInternal) public func readTyped(_ filename: String) -> StoredRead {
        guard let url = try? url(for: filename) else { return .absent }
        do { return .read(try readFile(url)) } catch { return StoredReadFailure.classifying(error) }
    }

    /// Os primeiros `count` bytes, em laço: uma leitura curta do sistema não pode virar "prefixo menor que o cabeçalho". O erro em QUALQUER
    /// ponto do laço, depois de 0 ou de k bytes, devolve `nil` — nunca o prefixo curto — e a primitiva não é chamada de novo depois de lançar.
    @_spi(SealboxInternal) public func readPrefix(_ filename: String, count: Int) -> Data? {
        guard let url = try? url(for: filename), let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var prefix = Data()
        while prefix.count < count {
            guard let chunk = try? readChunk(handle, count - prefix.count) else { return nil }
            if chunk.isEmpty { break }
            prefix.append(chunk)
        }
        return prefix
    }

    /// A gravação e, logo depois, a marca fora do backup (§28.1b): a gravação atômica cria um inode novo e apagaria uma marca
    /// posta antes. A marca é orientação e só reduz (BS2): a falha dela não desfaz a gravação, que já aconteceu, e a próxima
    /// gravação ou a varredura da partida remarcam.
    @_spi(SealboxInternal) public func write(_ data: Data, to filename: String) throws {
        let target = try url(for: filename)
        try data.write(to: target, options: [.atomic, .completeFileProtection])
        try? BackupExclusion.mark(target)
    }

    /// Ausente não é falha; qualquer outra lança (G4 r23, KS2): o apagar calado escondia até o contêiner indisponível, e quem mata a
    /// chave antes do arquivo precisa saber se o arquivo saiu.
    @_spi(SealboxInternal) public func delete(_ filename: String) throws {
        do { try deleteReporting(filename) } catch where ShredderFileErrors.isMissing(error) {}
    }

    // §21.1 — o que o triturador usa: a listagem (a lógica mora no `RootFileListing`, testável) e o apagar que RELATA a falha.
    @_spi(SealboxInternal) public func rootFilenames() throws -> [String] { try RootFileListing.regularFiles(in: container()) }

    @_spi(SealboxInternal) public func deleteReporting(_ filename: String) throws {
        try FileManager.default.removeItem(at: url(for: filename))
    }

    /// §28.1b — a varredura da partida do app: marca fora do backup cada arquivo visível da raiz (os ocultos, que o sistema
    /// gerencia, ficam). Fecha a janela de queda entre gravar e marcar e marca os arquivos de antes da §28. Tenta todos e lança o
    /// primeiro erro no fim; quem chama (a fábrica do app) usa `try?`, porque a marca reduz, não guarda.
    @_spi(SealboxInternal) public func markAllExcluded() throws {
        let root = try container()
        var firstError: Error?
        for name in try RootFileListing.regularFiles(in: root) {
            do { try BackupExclusion.mark(root.appendingPathComponent(name)) } catch { firstError = firstError ?? error }
        }
        if let firstError { throw firstError }
    }

    /// O sentinela do lock (§19.11), criado com `O_CREAT`; só o triturador o apaga, por último (§21.1). Sem proteção de arquivo própria, de propósito: não guarda
    /// conteúdo, e o `flock` precisa abri-lo sempre que o app lê.
    @_spi(SealboxInternal) public static let lockSentinel = "session.lock"
    /// O sentinela do lock dos rascunhos (D, TASK-67): outro arquivo no mesmo contêiner, com a regra do `lockSentinel` (`O_CREAT`, a marca fora do backup, só o triturador o apaga, por último).
    @_spi(SealboxInternal) public static let draftsLockSentinel = "drafts.lock"
    /// Os dois sentinelas, na ordem em que o triturador os apaga: quem lista a raiz para apagar (a limpeza dos órfãos, o pânico) os pula, e só o pânico os apaga, por último.
    @_spi(SealboxInternal) public static let lockSentinels = [lockSentinel, draftsLockSentinel]
    /// Tentativas de `flock` sem bloquear e o intervalo entre elas: nunca esperar por um processo suspenso (L-D23-3 do desenho do D2.3;
    /// os números são medidos no E2E do aparelho).
    static let lockAttempts = 3
    static let lockRetryMicroseconds: useconds_t = 50_000

    @_spi(SealboxInternal) public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        // O contêiner nulo e o `open` que falha: o lock não foi obtido, mas ninguém o segura (`contended: false`, TASK-70).
        guard let sentinel = try? url(for: sentinelName) else { throw AppGroupLockBusy(contended: false) }
        let fd = open(sentinel.path, O_CREAT | O_RDWR, 0o644)
        guard fd >= 0 else { throw AppGroupLockBusy(contended: false) }
        defer { close(fd) }
        try? BackupExclusion.mark(sentinel)   // §28.1b: o sentinela também, uma chamada de atributo por aquisição
        var acquired = false
        var contended = false   // o `errno` da ÚLTIMA tentativa decide: só `EWOULDBLOCK` é conflito (sobrescrito a cada tentativa)
        for attempt in 0..<Self.lockAttempts {
            let err = tryLock(fd)
            if err == 0 { acquired = true; break }
            contended = (err == EWOULDBLOCK)
            if attempt + 1 < Self.lockAttempts { pause(Self.lockRetryMicroseconds) }
        }
        guard acquired else { throw AppGroupLockBusy(contended: contended) }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }
}

/// TASK-67 (§18.5) — a caixa da suspensão do gancho na restauração: uma por store (as cópias do `struct` dividem a referência). Só se lê e escreve com o
/// lock do store na mão; sem lock próprio.
final class SweepSection {
    var suspended = false
}

/// Store do App Group (modelo-de-seguranca "Cobertura do endpoint") — DUAS superfícies DISTINTAS,
/// em namespaces separados (`config.*` / `blob.*`):
/// - **(a) config NÃO-sensível em CLARO** (activeMode, autoBackupEnabled): a proteção
///   é a camada de arquivo (`NSFileProtectionComplete`, no FS real).
/// - **(b) blobs SENSÍVEIS cifrados pela metadataKey de sessão** (AES-256-GCM; a chave vem do
///   `SessionKeyProviding` — biométrica, 1×/sessão): o GRAFO do ContactStore (F4.3) mora aqui e
///   **resiste ao passcode**. AAD = nome do blob (anti-swap de arquivos no container — mesma
///   família do aeadID/keyId na AAD do §12.5). A camada de arquivo continua por cima.
@_spi(SealboxInternal) public struct AppGroupStore {
    @_spi(SealboxInternal) public enum Failure: Error, Equatable {
        case corruptedBlob   // tamper/swap/chave errada — o AEAD falhou (sem oráculo de causa)
    }

    private let fileSystem: any AppGroupFileSystem
    private let sessionKey: any SessionKeyProviding
    /// O recolhimento das chaves de gravação órfãs (órfão rotativo, spec A §6.2): a primeira linha de `writeRotatingBlob` o chama, sob o lock que o escritor já
    /// segura. Lançando, nada se cunha nem se grava, e a falha sobe ao chamador. O padrão `nil` deixa as construções que não o ligam como estão; a produção o liga
    /// no store de metadados (`SealboxGraph`), e o mecanismo é um só para as duas bases (§7.3 item 1).
    private let beforeRotatingWrite: (() throws -> Void)?
    /// TASK-67 (§18.5): ligada só dentro de `withSweepSuspended` (a restauração), quando as gravações rotativas não rodam o gancho.
    private let sweepSection = SweepSection()

    @_spi(SealboxInternal) public init(fileSystem: any AppGroupFileSystem, sessionKey: any SessionKeyProviding,
                                       beforeRotatingWrite: (() throws -> Void)? = nil) {
        self.fileSystem = fileSystem
        self.sessionKey = sessionKey
        self.beforeRotatingWrite = beforeRotatingWrite
    }

    // MARK: (a) config em claro

    /// O nome do arquivo de uma config (§22.1b, DRY): dono único do prefixo `config.`, usado pelas duas pontas — este store
    /// e o `ExpiryFiles` do passo de destruição sem SUK, que lê a janela de retenção sem instanciar um `AppGroupStore` (ele
    /// exige a chave de sessão no `init`, e só nasce depois da SUK).
    @_spi(SealboxInternal) public static func configName(_ key: String) -> String { "config.\(key)" }

    @_spi(SealboxInternal) public func deleteConfig(_ name: String) throws {
        try fileSystem.delete(Self.configName(name))
    }

    @_spi(SealboxInternal) public func readConfig(_ key: String) -> Data? {
        fileSystem.read(Self.configName(key))
    }

    /// TASK-140 (L1): o `readConfig` pela leitura TIPADA: nil só para o ausente; a falha do arquivo lança `StoredReadFailure` (passageira ou
    /// permanente), em vez de virar nil. Quem lê decide o que fazer com a permanente.
    @_spi(SealboxInternal) public func readConfigTyped(_ key: String) throws -> Data? {
        try fileSystem.readTyped(Self.configName(key)).data()
    }

    /// TASK-140 (L7, L8): o `readConfig` pelo ponto único deste store (`readFileKeepingPermanentAsBefore`), para os leitores de fora (as marcas do
    /// backup automático, a recusa do manual pela janela): nil para o ausente; a falha PASSAGEIRA lança `StoredReadFailure`; a PERMANENTE devolve
    /// nil, como o `readConfig`, até a decisão do TASK-140.
    @_spi(SealboxInternal) public func readConfigKeepingPermanentAsBefore(_ key: String) throws -> Data? {
        try readFileKeepingPermanentAsBefore(Self.configName(key))
    }

    @_spi(SealboxInternal) public func writeConfig(_ key: String, _ value: Data) throws {
        try fileSystem.write(value, to: Self.configName(key))
    }

    // MARK: (b) blobs cifrados

    @_spi(SealboxInternal) public func readBlob(named name: String) throws -> Data? {
        guard let onDisk = fileSystem.read("blob.\(name)") else { return nil }
        return try openLegacy(onDisk, named: name)
    }

    /// TASK-113/TASK-110 (19/11): o `readBlob` pela leitura TIPADA (`AppGroupFileSystem.readTyped`): nil só para o ausente; a falha do arquivo lança
    /// `StoredReadFailure` (passageira ou permanente), em vez de virar nil.
    @_spi(SealboxInternal) public func readBlobTyped(named name: String) throws -> Data? {
        guard let onDisk = try fileSystem.readTyped("blob.\(name)").data() else { return nil }
        return try openLegacy(onDisk, named: name)
    }

    /// TASK-140 (L2, L3, L4): o `readBlob` pelo ponto único deste store (`readFileKeepingPermanentAsBefore`), para os leitores de fora (a migração
    /// do antigo dos rascunhos, o índice do `KeychainVaultStore`, o grafo de contatos) e para o `updateBlob`: nil para o ausente; a falha PASSAGEIRA
    /// lança `StoredReadFailure`; a PERMANENTE devolve nil, como o `readBlob`, até a decisão do TASK-140.
    @_spi(SealboxInternal) public func readBlobKeepingPermanentAsBefore(named name: String) throws -> Data? {
        try readFileKeepingPermanentAsBefore("blob.\(name)").map { try openLegacy($0, named: name) }
    }

    /// O formato antigo sobre os bytes DADOS: AES-GCM sob a `metadataKey`, AAD = nome. TASK-139, C2b: a leitura nunca cunha — sem a chave da base
    /// (`existingMetadataKey()` nil), `corruptedBlob`, o mesmo veredito que o AES-GCM sob uma chave recém-cunhada dava.
    private func openLegacy(_ onDisk: Data, named name: String) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: onDisk)
            guard let key = try sessionKey.existingMetadataKey() else { throw Failure.corruptedBlob }
            return try AES.GCM.open(box, using: key, authenticating: Data(name.utf8))
        } catch let e as SessionKeyProvider.Failure {
            throw e                      // sessão travada/keychain — não é corrupção
        } catch {
            throw Failure.corruptedBlob
        }
    }

    /// Existência SEM decifrar (parede do boot, 12/07): lê os BYTES do disco e para — a
    /// sessionKey NUNCA é tocada (tocar = Face ID antes da parede). Blob presente ≠ blob válido;
    /// quem precisa do conteúdo continua no `readBlob`. TASK-140 (L1): pela leitura tipada, a falha PASSAGEIRA conta como presente (o idioma do
    /// kit: o que não se confirma ausente sobe a parede); a permanente, como antes (ausente). `transientAsAbsent` (só o `rotation.state` o passa,
    /// o par do `overwritingUnreadable`): a passageira vale ausente, como antes do L1, até a medida do G-D7 (§22.9).
    @_spi(SealboxInternal) public func blobExists(named name: String, transientAsAbsent: Bool = false) -> Bool {
        do { return try readFileKeepingPermanentAsBefore("blob.\(name)") != nil } catch { return !transientAsAbsent }
    }

    /// TASK-140 (L1): os bytes de um arquivo pela leitura TIPADA, para os leitores deste store: nil para o ausente; a falha PASSAGEIRA lança
    /// `StoredReadFailure` (quem chama não grava, não apaga nem aposenta nada por cima); a PERMANENTE devolve nil, o comportamento anterior (o nil
    /// do `read`), mantido de propósito até a decisão do TASK-140. O ponto único dessa regra no store.
    private func readFileKeepingPermanentAsBefore(_ filename: String) throws -> Data? {
        switch fileSystem.readTyped(filename) {
        case .absent: return nil
        case .read(let bytes): return bytes
        case .failed(let failure) where failure.kind == .permanent: return nil
        case .failed(let failure): throw failure
        }
    }

    /// §22.3 — os nomes lógicos dos blobs presentes, pela listagem da raiz. A listagem lança se falhar: ausência só se afirma
    /// com ela feita (o `read` devolve nil tanto para o ausente quanto para o ilegível).
    @_spi(SealboxInternal) public func blobNames() throws -> Set<String> {
        Set(try fileSystem.rootFilenames().compactMap { $0.hasPrefix("blob.") ? String($0.dropFirst("blob.".count)) : nil })
    }

    /// R28-K1 (K3-2) — as chaves das configs presentes, pela listagem da raiz, no molde do `blobNames()`: a única existência que não
    /// lê os bytes (o `readConfig` devolve nil tanto para o ausente quanto para o que não se lê). Lança se a listagem falhar.
    @_spi(SealboxInternal) public func configNames() throws -> Set<String> {
        let prefix = Self.configName("")
        return Set(try fileSystem.rootFilenames().compactMap { $0.hasPrefix(prefix) ? String($0.dropFirst(prefix.count)) : nil })
    }

    @_spi(SealboxInternal) public func writeBlob(named name: String, plaintext: Data) throws {
        let box = try AES.GCM.seal(plaintext, using: try sessionKey.metadataKey(),
                                   authenticating: Data(name.utf8))
        guard let combined = box.combined else { throw Failure.corruptedBlob }   // inatingível (nonce 12B)
        try fileSystem.write(combined, to: "blob.\(name)")
    }

    @_spi(SealboxInternal) public func deleteBlob(named name: String) throws {
        try fileSystem.delete("blob.\(name)")
    }

    /// O único caminho de ler → alterar → gravar um blob (§20.3): a chave é aquecida FORA do lock (a Face ID, se houver, nunca
    /// acontece com ele na mão); a leitura, a alteração e a gravação rodam dentro dele, e outra operação não grava no meio.
    /// A alteração recebe o conteúdo decifrado de agora (`nil` se o blob não existe) e devolve o novo, ou `nil` para não gravar
    /// nada (nada mudou). Lock ocupado ⇒ `AppGroupLockBusy`, e nada roda. Com `overwritingUnreadable` (§22.14.1; só o `rotation.state` o passa),
    /// o blob que não abre (`corruptedBlob`) vale ausente: a alteração recebe `nil` e grava por cima; a chave de metadados que falha segue subindo.
    /// TASK-140 (L1): a leitura é a tipada — sem a flag, a falha PASSAGEIRA do arquivo lança antes da alteração, e nada se grava. Com a flag, a
    /// passageira vale ausente, como antes do L1: a separação «ausente × ilegível» do `rotation.state` não se cria até a medida do G-D7 (§22.9, §22.14.1).
    @_spi(SealboxInternal) public func updateBlob(named name: String, overwritingUnreadable: Bool = false,
                                                  _ transform: (Data?) throws -> Data?) throws {
        try prepareKey()
        try fileSystem.withExclusiveLock {
            var current: Data?
            do { current = try readBlobKeepingPermanentAsBefore(named: name) }
            catch Failure.corruptedBlob where overwritingUnreadable { current = nil }
            catch is StoredReadFailure where overwritingUnreadable { current = nil }
            defer { current?.secureScrub() }   // TASK-35 (AT8-09): o claro lido se zera em todo caminho (o `nil`, o que lança, o gravado)
            guard var updated = try transform(current) else { return }
            defer { updated.secureScrub() }   // TASK-35 (AT8-09): o claro novo, depois de cifrado e gravado (ou da gravação que lança)
            try writeBlob(named: name, plaintext: updated)
        }
    }

    // MARK: (b') blobs com chave PRÓPRIA por gravação — crypto-shred por gravação (decisão de projeto, 16/09)
    /// Envelope: `0x02 ‖ id (16 B) ‖ id anterior (16 B; zeros quando não há) ‖ AES-256-GCM(K_id, plaintext, AAD = nome ‖ id)`; o registro do rascunho
    /// (TASK-113, §5.1) leva o rótulo no fim da AAD, `nome ‖ id ‖ rótulo`, e o envelope não muda. A chave
    /// K_id só existe embrulhada pela SUK, num item próprio do Keychain (`SessionKeyProviding.dataKey`); a gravação cunha uma chave nova,
    /// grava o blob e apaga a anterior — fora das falhas abaixo, nenhuma chave viva abre uma versão antiga do blob (o resíduo em disco fica sem chave). Uma queda
    /// entre gravar e apagar deixa a anterior viva até a leitura seguinte, que a recolhe pelo cabeçalho. Uma queda entre cunhar e gravar deixa uma chave
    /// que nenhum cabeçalho cita (e, se o temporário da gravação atômica ficou inteiro, um arquivo que ela abre): o gancho `beforeRotatingWrite`, a primeira
    /// linha de `writeRotatingBlob`, recolhe as chaves assim, sob o lock que o escritor já segura, antes de cunhar a nova, e se não conclui nada se cunha nem
    /// se grava; o grafo o liga ao store de metadados e ao dos rascunhos. Uma aposentadoria que falha
    /// deixa a chave citada pelo cabeçalho, e a gravação seguinte a aposenta antes de deixar de citá-la (G4 r23, KS2). Apagar o blob mata a chave
    /// antes do arquivo: uma queda no meio deixa o arquivo sem chave, que nada abre (`corruptedBlob`, como qualquer blob sem chave) e
    /// que apagar de novo recolhe. O formato antigo (sob a metadataKey) ainda lê, e migra na próxima gravação.
    static let rotatingVersion: UInt8 = 0x02
    static let rotatingIDSize = 16
    /// Quantos bytes do começo do arquivo bastam para ler o cabeçalho: o formato do envelope (`0x02 ‖ id ‖ id anterior ‖ …`) mais UM byte, porque o
    /// `rotatingHeader` exige `data.count > 1 + 2 * rotatingIDSize` — 33 bytes não são cabeçalho para ele. O 34º é o primeiro do trecho cifrado: um
    /// byte que o parse exige e não interpreta (órfão rotativo, §6.2). Nunca um literal.
    @_spi(SealboxInternal) public static let rotatingHeaderPrefixSize = 1 + 2 * rotatingIDSize + 1

    /// O que a leitura do cabeçalho de um arquivo listado diz, dos MESMOS bytes (órfão rotativo, §6.2): não se leu (E/S, proteção de arquivo) —
    /// desconhecido, nunca ausente —; lido sem cabeçalho rotativo (o formato antigo, bytes que não são envelope: não cita nada); ou lido com ele.
    /// Aninhado aqui, e não no `ExpiryFiles`: o Swift não deixa tipo aninhado em protocolo.
    @_spi(SealboxInternal) public enum RotatingHeaderState: Equatable {
        case unreadable
        case withoutRotatingHeader
        case cited(id: Data, previous: Data?)
    }

    @_spi(SealboxInternal) public static func rotatingHeader(_ data: Data) -> (id: Data, previous: Data?)? {
        let start = data.startIndex
        guard data.count > 1 + 2 * rotatingIDSize, data[start] == rotatingVersion else { return nil }
        let id = Data(data[(start + 1)..<(start + 1 + rotatingIDSize)])
        let previous = Data(data[(start + 1 + rotatingIDSize)..<(start + 1 + 2 * rotatingIDSize)])
        return (id, previous.allSatisfy { $0 == 0 } ? nil : previous)
    }

    /// §22.1 (achado 1 da 6ª revisão) — o predicado de DONO ÚNICO que reconhece um blob rotativo pelo NOME DO ARQUIVO, como a
    /// listagem da raiz o devolve (`rootFilenames()`, o `lastPathComponent`: `blob.draft.<uuid>`, `blob.session.state`,
    /// `config.*`, `session.lock`) — nunca pelo cabeçalho (um `contacts.graph`/`rotation.state`, AES-GCM comum com nonce
    /// aleatório, cujo primeiro byte comece em `0x02` daria falso positivo em ≈1/256 gravações, achado 2 da 5ª revisão). Devolve
    /// o nome LÓGICO — o que `writeRotatingBlob(named:)` recebe e prefixa com `blob.` — só quando o arquivo é `blob.` seguido
    /// de `session.state`, `drafts.index`, ou do prefixo `draft.` (com o ponto: `drafts.index` não casa
    /// com ele) seguido de um UUID válido (`DraftService.blobName`). Qualquer outro nome → nil.
    @_spi(SealboxInternal) public static func rotatingBlobName(fromFile filename: String) -> String? {
        guard filename.hasPrefix("blob.") else { return nil }
        let logical = String(filename.dropFirst("blob.".count))
        if logical == "session.state" || logical == "drafts.index" { return logical }
        if logical.hasPrefix("draft."), UUID(uuidString: String(logical.dropFirst("draft.".count))) != nil {
            return logical
        }
        return nil
    }

    @_spi(SealboxInternal) public func readRotatingBlob(named name: String) throws -> Data? {
        plain(of: try readRotatingRecord(named: name, label: nil))
    }

    /// TASK-113/TASK-110 (19/11): o `readRotatingBlob` pela leitura TIPADA (`readRotatingRecordTyped`): nil só para o ausente; a falha do arquivo lança
    /// `StoredReadFailure` (passageira ou permanente), em vez de virar nil.
    @_spi(SealboxInternal) public func readRotatingBlobTyped(named name: String) throws -> Data? {
        plain(of: try readRotatingRecordTyped(named: name, label: nil))
    }

    /// O conteúdo aberto, com ou sem rótulo (sem rótulo pedido, nada abre como `.labeled`): o dono único das duas leituras de cima.
    private func plain(of read: RotatingRead?) -> Data? {
        switch read {
        case nil: return nil
        case .labeled(let plain)?, .unlabeled(let plain)?: return plain   // sem rótulo pedido, nada abre como `.labeled`
        }
    }

    /// TASK-113 (§5.1) — o que a leitura com rótulo abriu: com a AAD `nome ‖ id ‖ rótulo` (o registro), ou sem ele (a AAD `nome ‖ id`, ou o
    /// formato antigo). O rótulo nunca está no plaintext: quem escolhe o texto não escolhe a AAD.
    @_spi(SealboxInternal) public enum RotatingRead: Equatable {
        case labeled(Data)
        case unlabeled(Data)
    }

    /// TASK-113 (§5.1) — a leitura que distingue o registro: o rotativo abre primeiro com a AAD `nome ‖ id ‖ rótulo` (`.labeled`); o GCM que não
    /// autentica tenta a AAD sem o rótulo (`.unlabeled`); sem cabeçalho ou sem a chave do id, o formato antigo (`.unlabeled`); nada abre ⇒
    /// `corruptedBlob`. Com `label` nil, só a AAD sem rótulo (o `readRotatingBlob`). A releitura do K2-2 vale igual.
    @_spi(SealboxInternal) public func readRotatingRecord(named name: String, label: Data?) throws -> RotatingRead? {
        try readRotatingRecord(named: name, label: label, load: { fileSystem.read($0) })
    }

    /// TASK-113/TASK-110 (19/11): o `readRotatingRecord` pela leitura TIPADA do arquivo (`AppGroupFileSystem.readTyped`): nil só para o ausente; a falha
    /// do arquivo lança `StoredReadFailure`, nas duas leituras (a primeira e a releitura do K2-2).
    @_spi(SealboxInternal) public func readRotatingRecordTyped(named name: String, label: Data?) throws -> RotatingRead? {
        try readRotatingRecord(named: name, label: label, load: { try fileSystem.readTyped($0).data() })
    }

    /// TASK-140 (L2): o `readRotatingRecord` pelo ponto único `readFileKeepingPermanentAsBefore`, nas duas leituras (a primeira e a releitura do K2-2):
    /// nil para o ausente e para a falha PERMANENTE (como antes); a PASSAGEIRA lança `StoredReadFailure`. Para os leitores de fora do store (o
    /// grampo do registro dos rascunhos).
    @_spi(SealboxInternal) public func readRotatingRecordKeepingPermanentAsBefore(named name: String, label: Data?) throws -> RotatingRead? {
        try readRotatingRecord(named: name, label: label, load: { try readFileKeepingPermanentAsBefore($0) })
    }

    private func readRotatingRecord(named name: String, label: Data?, load: (String) throws -> Data?) throws -> RotatingRead? {
        guard let onDisk = try load("blob.\(name)") else { return nil }
        do {
            return try openEither(onDisk, named: name, label: label)
        } catch Failure.corruptedBlob {
            // a leitura sem o lock (os rascunhos, o export do backup) pode pegar o arquivo de antes de uma gravação que trocou a chave (a gravação rotativa, ou a migração do antigo, §21.6); os bytes de agora, se mudaram, abrem-se uma vez (G4 r33, K2-2)
            guard let again = try load("blob.\(name)") else { return nil }
            guard again != onDisk else { throw Failure.corruptedBlob }
            return try openEither(again, named: name, label: label)
        }
    }

    private func openEither(_ onDisk: Data, named name: String, label: Data?) throws -> RotatingRead {
        if let read = try openRotating(onDisk, named: name, label: label) { return read }
        return .unlabeled(try openLegacy(onDisk, named: name))   // o formato antigo, sob a metadataKey — migra na próxima gravação
    }

    /// O formato rotativo sobre os bytes DADOS: nil quando o cabeçalho não parseia ou a chave do id não existe (cai no formato antigo).
    private func openRotating(_ onDisk: Data, named name: String, label: Data?) throws -> RotatingRead? {
        guard let header = Self.rotatingHeader(onDisk), let key = try sessionKey.dataKey(id: header.id) else { return nil }
        guard let box = try? AES.GCM.SealedBox(combined: onDisk.dropFirst(1 + 2 * Self.rotatingIDSize)),
              let read = Self.openWithOptionalLabel(box, key: key, aad: Data(name.utf8) + header.id, label: label) else { throw Failure.corruptedBlob }
        // o que uma queda deixou para trás; se não sair agora, o cabeçalho segue citando a chave, e a próxima abertura da SUK (o M5), leitura ou gravação a recolhe
        if let previous = header.previous { try? sessionKey.retireDataKey(id: previous) }
        return read
    }

    /// §21.6: o conteúdo SÓ se o blob está no formato rotativo de verdade — o cabeçalho parseia, a chave do id existe e o AES-GCM
    /// abre com a AAD `nome ‖ id ‖ rótulo` (TASK-113, §5.1, quando há rótulo) ou `nome ‖ id`; sem cair no formato antigo. É o teste de "migrado":
    /// olhar só o primeiro byte confundiria um blob antigo cujo nonce começa com 0x02 (1 em 256). A sessão trancada lança, como na leitura normal,
    /// e a falha PASSAGEIRA do arquivo também (TASK-140, L1): não se lê «não migrado» do que não se leu.
    @_spi(SealboxInternal) public func readRotatingOnly(named name: String, label: Data? = nil) throws -> Data? {
        guard let onDisk = try readFileKeepingPermanentAsBefore("blob.\(name)"), let header = Self.rotatingHeader(onDisk),
              let key = try sessionKey.dataKey(id: header.id),
              let box = try? AES.GCM.SealedBox(combined: onDisk.dropFirst(1 + 2 * Self.rotatingIDSize)) else { return nil }
        switch Self.openWithOptionalLabel(box, key: key, aad: Data(name.utf8) + header.id, label: label) {
        case nil: return nil
        case .labeled(let plain)?, .unlabeled(let plain)?: return plain
        }
    }

    /// TASK-113 (§5.1) — a tentativa da AAD com o rótulo e, se o GCM não autentica, sem ele: dono único do `openRotating` e do `readRotatingOnly`.
    /// Nil quando nenhuma das duas autentica.
    private static func openWithOptionalLabel(_ box: AES.GCM.SealedBox, key: SymmetricKey, aad: Data, label: Data?) -> RotatingRead? {
        if let label, let plain = try? AES.GCM.open(box, using: key, authenticating: aad + label) { return .labeled(plain) }
        return (try? AES.GCM.open(box, using: key, authenticating: aad)).map(RotatingRead.unlabeled)
    }

    /// TASK-113 (§6.1) — o começo do arquivo de um blob (o cabeçalho rotativo e um byte), sem decifrar: o que a varredura dos rascunhos guarda ANTES
    /// de ler o conteúdo, e o que a seção que remove, retira ou adota relê para saber se o arquivo ainda é o mesmo. Nil = não se leu ou sumiu: nada decide.
    @_spi(SealboxInternal) public func blobPrefix(named name: String) -> Data? {
        fileSystem.readPrefix("blob.\(name)", count: Self.rotatingHeaderPrefixSize)
    }

    /// TASK-113 (§4.2) — a sentinela da prova de destrancado: fora dos prefixos `blob.` e `config.` (nenhum predicado de dono único a reconhece, e o
    /// `blobNames` não a vê); conteúdo fixo de 1 byte, nenhum dado.
    @_spi(SealboxInternal) public static let unlockSentinel = "drafts.probe"

    /// TASK-113 (§4.2) — a prova de que o aparelho está destrancado agora, sob o lock que quem chama segura, para a cura sobrescrever um índice
    /// listado que leu nil duas vezes. O conteúdo primeiro: com `opened` (os nomes que a varredura abriu, na ordem dela) não vazio, verdadeiro no
    /// primeiro que se relê (a leitura vem DEPOIS do nil do índice; nada se grava), e falso se nenhum se relê. Vazio ⇒ a sentinela: grava (falhou ⇒
    /// falso), relê, pergunta a quem chama se o índice segue sem se ler, relê de novo e a apaga; verdadeiro só com as duas releituras e o índice nil.
    @_spi(SealboxInternal) public func provesUnlocked(rereading opened: [String], _ stillUnread: () throws -> Bool) throws -> Bool {
        guard opened.isEmpty else { return opened.contains { fileSystem.read("blob.\($0)") != nil } }
        let probe = Data([1])
        do { try fileSystem.write(probe, to: Self.unlockSentinel) } catch { return false }
        defer { try? fileSystem.delete(Self.unlockSentinel) }
        guard fileSystem.read(Self.unlockSentinel) == probe else { return false }
        let unread = try stillUnread()
        return fileSystem.read(Self.unlockSentinel) == probe && unread
    }

    /// LC-K3-7b — o resíduo rotativo morto: o cabeçalho rotativo parseia e a chave do id NÃO existe (o apagar aposentou a chave e caiu antes
    /// de tirar o arquivo). Arquivo ausente ou cabeçalho que não parseia ⇒ false; a sessão travada lança, e não decide nada; a falha PASSAGEIRA
    /// do arquivo também (TASK-140, L1).
    @_spi(SealboxInternal) public func rotatingKeyIsGone(named name: String) throws -> Bool {
        guard let onDisk = try readFileKeepingPermanentAsBefore("blob.\(name)"), let header = Self.rotatingHeader(onDisk) else { return false }
        return try sessionKey.dataKey(id: header.id) == nil
    }

    /// TASK-67 (§18.5) — as gravações do `body` numa seção do lock do store, sem o gancho; aninhada, não mexe na suspensão, e ela volta ao sair da
    /// seção mais externa, com ou sem erro. Só a restauração dos rascunhos a usa.
    @_spi(SealboxInternal) public func withSweepSuspended<T>(_ body: () throws -> T) throws -> T {
        try fileSystem.withExclusiveLock { () throws -> T in
            if sweepSection.suspended { return try body() }
            sweepSection.suspended = true
            defer { sweepSection.suspended = false }
            return try body()
        }
    }

    /// TASK-67 (§18.5) — a varredura explícita: roda o gancho sempre (quem chama já saiu da suspensão). Não toma lock: quem chama já o segura.
    @_spi(SealboxInternal) public func sweepOrphanKeys() throws {
        try beforeRotatingWrite?()
    }

    /// `label` (TASK-113, §5.1): o rótulo vai ao fim da AAD (`nome ‖ id ‖ rótulo`), nunca ao envelope nem ao cabeçalho; o padrão nil é a AAD de sempre.
    @_spi(SealboxInternal) public func writeRotatingBlob(named name: String, plaintext: Data, label: Data? = nil) throws {
        if !sweepSection.suspended { try beforeRotatingWrite?() }
        let current = try readFileKeepingPermanentAsBefore("blob.\(name)").flatMap(Self.rotatingHeader)
        // a chave que o cabeçalho de agora ainda cita como anterior (uma aposentadoria que falhou) morre ANTES de o cabeçalho novo deixar de
        // citá-la — senão ficava viva sem nada que a achasse (G4 r23, KS2); não saindo, nada muda e a gravação lança
        if let stale = current?.previous { try sessionKey.retireDataKey(id: stale) }
        let previous = current?.id
        let minted = try sessionKey.mintDataKey()
        let box = try AES.GCM.seal(plaintext, using: minted.key, authenticating: Data(name.utf8) + minted.id + (label ?? Data()))
        guard let combined = box.combined else { throw Failure.corruptedBlob }   // inatingível (nonce 12B)
        var envelope = Data([Self.rotatingVersion])
        envelope.append(minted.id)
        envelope.append(previous ?? Data(repeating: 0, count: Self.rotatingIDSize))
        envelope.append(combined)
        do {
            try fileSystem.write(envelope, to: "blob.\(name)")
        } catch {
            try? sessionKey.retireDataKey(id: minted.id)   // a chave cunhada não chegou a ser citada: sai com a falha (G4 r23, X8)
            throw error
        }
        // a chave da versão anterior deixa de existir viva; se não sair agora, o cabeçalho novo a cita, e a próxima abertura da SUK (o M5, que não a
        // espera), a gravação ou a leitura seguinte a recolhe (a mensagem já gravada não se perde por ela)
        if let previous { try? sessionKey.retireDataKey(id: previous) }
    }

    /// A chave morre antes do arquivo (§19.14): o id dela só existe no cabeçalho, e um arquivo apagado primeiro, numa queda antes de
    /// aposentar, deixaria a chave viva sem nada que a achasse. Na ordem certa a queda deixa o arquivo sem chave — resíduo que nada abre.
    /// A falha PASSAGEIRA da leitura do cabeçalho lança antes de aposentar e de apagar (TASK-140, L1): o apagar se repete com o cabeçalho lido.
    @_spi(SealboxInternal) public func deleteRotatingBlob(named name: String) throws {
        if let header = try readFileKeepingPermanentAsBefore("blob.\(name)").flatMap(Self.rotatingHeader) {
            try sessionKey.retireDataKey(id: header.id)
            if let previous = header.previous { try sessionKey.retireDataKey(id: previous) }
        }
        try fileSystem.delete("blob.\(name)")
    }

    // MARK: (c) o lock do estado de sessão e a chave

    /// O lock do estado de sessão (§19.11), do sistema de arquivos do grupo.
    @_spi(SealboxInternal) public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        try fileSystem.withExclusiveLock(body)
    }

    /// Aquece a chave de metadados (§19.11): a Face ID da primeira leitura do processo acontece aqui, fora do lock; cancelada, lança.
    @_spi(SealboxInternal) public func prepareKey() throws {
        do { _ = try sessionKey.metadataKey() }
        catch SessionUnlock.Failure.lockBusy { throw AppGroupLockBusy() }   // o ocupado do gancho é o do lock: quem mapeia o ocupado (T70, §6.4) já o trata
    }
}
