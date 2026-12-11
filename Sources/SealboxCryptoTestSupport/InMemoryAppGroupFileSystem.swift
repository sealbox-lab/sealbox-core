@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// Dublê em memória do boundary 1:1 do filesystem do App Group (`AppGroupFileSystem`). O REAL
/// (`RealAppGroupFileSystem`) depende do container do App Group — sem entitlement no runner
/// (`containerURL` nil); o probe em personal team foi feito em 11/06 (`AppGroupStore.swift`: o contêiner existe, no simulador). `files` é
/// inspecionável/manipulável pelos testes (ex.: provar que blob persiste CIFRADO; emular swap).
///
/// Seguro entre threads, como o real (a gravação dele é atômica: quem lê vê o arquivo velho ou o novo). A produção lê a config na
/// fila do backup automático enquanto a main a grava; sem os locks, o Thread Sanitizer derrubava a suíte do kit inteira nessa
/// corrida do dublê (auditoria de 26/09). Dois locks: o dos arquivos, e o do lock simulado — este nunca fica tomado durante o corpo
/// do `withExclusiveLock`, que lê e grava arquivos.
@_spi(TestSupport) public final class InMemoryAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    public init() {}

    private let filesLock = NSLock()
    private var storage: [String: Data] = [:]

    public var files: [String: Data] {
        get { filesLock.withLock { storage } }
        set { filesLock.withLock { storage = newValue } }
    }

    /// G4, etapa 4.1 (§2.4) — a fotografia: um dublê novo com os mesmos arquivos. INDEPENDENTE do original; o lock, os ganchos e os
    /// contadores não vão.
    public func clone() -> InMemoryAppGroupFileSystem {
        let copy = InMemoryAppGroupFileSystem()
        copy.files = files
        return copy
    }

    public func read(_ filename: String) -> Data? {
        onRead?(filename)
        return filesLock.withLock { storage[filename] }
    }
    /// Chamado em cada `read`, fora do lock dos arquivos, com o nome: o teste CONTA as leituras de um arquivo (TASK-144, a lista de contatos e as
    /// digitais numa leitura só do grafo).
    public var onRead: (@Sendable (String) -> Void)?
    /// Chamado no `write` ANTES de gravar, fora do lock dos arquivos, com o nome: o teste segura aqui uma gravação (G4 r41, a da janela
    /// sob o lock do automático).
    public var onWrite: (@Sendable (String) -> Void)?

    public func write(_ data: Data, to filename: String) throws {
        onWrite?(filename)
        filesLock.withLock { storage[filename] = data }
    }
    public func delete(_ filename: String) throws { filesLock.withLock { _ = storage.removeValue(forKey: filename) } }
    public func rootFilenames() throws -> [String] { filesLock.withLock { storage.keys.sorted() } }
    /// O ausente lança, como o `removeItem` real (§21.1): o triturador o registra como `ausente`.
    public func deleteReporting(_ filename: String) throws {
        let removed = filesLock.withLock { storage.removeValue(forKey: filename) }
        guard removed != nil else { throw CocoaError(.fileNoSuchFile) }
    }

    // O lock do estado de sessão em memória (§19.12). `holdsLockExternally` segura o lock por fora (quem o pede recebe `AppGroupLockBusy`); `isLocked` diz se
    // o corpo está rodando; `lockAcquisitions` conta as entradas.
    private let stateLock = NSLock()
    private var holdsExternally = false
    private var locked = false
    private var holder: pthread_t?   // a thread que está no corpo do lock (G0160)
    private var acquisitions = 0
    private var beforeNext: (() -> Void)?

    public var holdsLockExternally: Bool {
        get { stateLock.withLock { holdsExternally } }
        set { stateLock.withLock { holdsExternally = newValue } }
    }
    public var isLocked: Bool { stateLock.withLock { locked } }
    /// O lock está na mão DESTA thread (G0160, auditoria 19/10): `isLocked` é de qualquer thread, e uma gravação sem lock feita enquanto outra thread o segura
    /// daria "com lock" na régua.
    public var isHeldByCurrentThread: Bool { stateLock.withLock { locked && holder.map { pthread_equal($0, pthread_self()) != 0 } == true } }
    public var lockAcquisitions: Int { stateLock.withLock { acquisitions } }
    /// De disparo único: roda logo antes da próxima tomada do lock — outra operação que termina algo no instante em que este vai
    /// entrar (a janela entre uma leitura fora do lock e a seção crítica que a usa).
    public var beforeNextAcquisition: (() -> Void)? {
        get { stateLock.withLock { beforeNext } }
        set { stateLock.withLock { beforeNext = newValue } }
    }

    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        let hook: (() -> Void)? = stateLock.withLock {
            defer { beforeNext = nil }
            return beforeNext
        }
        hook?()
        try stateLock.withLock {
            guard !holdsExternally, !locked else { throw AppGroupLockBusy() }
            locked = true
            holder = pthread_self()
            acquisitions += 1
        }
        defer { stateLock.withLock { locked = false; holder = nil } }
        return try body()
    }
}

/// §22.1 — o dublê também é `ExpiryFiles` (o passo de destruição sem SUK o usa como `draftFiles` na fábrica efêmera): os
/// métodos vêm da extensão de `AppGroupFileSystem`; só a conformidade precisa ser dita por tipo (Swift não deixa uma
/// extensão de protocolo declarar que ele conforma a outro).
extension InMemoryAppGroupFileSystem: ExpiryFiles {}
