@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// §27.7 — o sistema de arquivos do App Group que falha, no molde do `LockObservingAppGroupFileSystem`: a gravação que falha — por
/// nome, ou toda, a partir do ponto em que o teste a liga (a linha 21 da 27.6), ou só a n-ésima dos nomes (AT20-01); os nomes que a listagem mostra e a leitura devolve
/// `nil`, o arquivo que existe e não se lê (as linhas 19b e 21b); e um gancho que roda antes de a listagem voltar, com os nomes já
/// lidos (a linha 24c: o desligar no meio da Fase B do triturador); e a listagem que lança (R29-KB, a linha 24e: a
/// `hasUnreadableContents` fail-closed); o apagar que falha por nome, SÓ no `delete` (o `deleteReporting` do triturador segue ao de
/// dentro: a marca do §46 que não sai); e a listagem que lança uma vez só (a cena da §46.9: o `.unknown` do boot e a listagem que volta).
/// O resto repassa ao de dentro.
@_spi(TestSupport) public final class FaultyAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    public enum WriteFailure: Equatable {
        case none
        case named(Set<String>)
        case all
        /// Só a n-ésima gravação (a partir de 1) dos nomes falha, contada desde que o teste ligou o modo; as outras passam, antes e depois dela.
        case nth(Int, of: Set<String>)
    }

    public struct Injected: Error { public init() {} }

    public let inner: InMemoryAppGroupFileSystem
    private let lock = NSLock()
    private var _writeFailure: WriteFailure = .none
    /// As gravações dos nomes do `nth` desde que ele foi ligado; ligar um modo zera a conta.
    private var _nthWrites = 0
    private var _unreadable: Set<String> = []
    private var _unreadableSurvivesWrite = false
    private var _unreadableOnce: Set<String> = []
    private var _unreadableWhole: Set<String> = []
    private var _beforeListingReturns: (() -> Void)?
    private var _beforeListingStarts: (() -> Void)?
    private var _listingFails = false
    private var _listingFailsOnce = false
    private var _deleteFailure: Set<String> = []
    private var _typedFailure: [String: StoredReadFailure] = [:]
    private var _typedFailureOnce: [String: StoredReadFailure] = [:]

    public var writeFailure: WriteFailure {
        get { lock.withLock { _writeFailure } }
        set { lock.withLock { _writeFailure = newValue; _nthWrites = 0 } }
    }
    public var unreadable: Set<String> {
        get { lock.withLock { _unreadable } }
        set { lock.withLock { _unreadable = newValue } }
    }
    /// Quando verdadeiro, `write(_:to:)` mantém o nome em `unreadable` (cenário MG1: o arquivo segue ilegível mesmo depois da gravação da cura).
    public var unreadableSurvivesWrite: Bool {
        get { lock.withLock { _unreadableSurvivesWrite } }
        set { lock.withLock { _unreadableSurvivesWrite = newValue } }
    }
    /// De tiro único, por nome (o molde do `listingFailsOnce`): a PRÓXIMA leitura de cada nome do conjunto devolve `nil` e ele sai do conjunto sozinho,
    /// de modo que a 2ª leitura leria os bytes — a cena do órfão rotativo (T22): «a 1ª leitura falha e a 2ª leria». A listagem o mostra, como no
    /// `unreadable`; o `readPrefix` passa pelo `read` (como o padrão do protocolo) e consome o tiro do mesmo jeito.
    public var unreadableOnce: Set<String> {
        get { lock.withLock { _unreadableOnce } }
        set { lock.withLock { _unreadableOnce = newValue } }
    }
    /// TASK-111 (AC #1a): o arquivo que existe, cujo PREFIXO lê e cujo conteúdo INTEIRO não: o `read` devolve `nil` e o `readPrefix` devolve os primeiros bytes
    /// (o que o `rotatingHeaderState` do coletor de órfãs lê). A listagem o mostra. Só o `read` falha; o `unreadable` segue derrubando os dois.
    public var unreadableWhole: Set<String> {
        get { lock.withLock { _unreadableWhole } }
        set { lock.withLock { _unreadableWhole = newValue } }
    }
    public var beforeListingReturns: (() -> Void)? {
        get { lock.withLock { _beforeListingReturns } }
        set { lock.withLock { _beforeListingReturns = newValue } }
    }
    /// Roda ANTES de a listagem ler a raiz (e depois dos `throw` da `listingFails`/`listingFailsOnce`): é a janela entre o `read`
    /// que devolveu `nil` e a listagem do `decodeIndexStrict` (F3.3c), onde o teste faz o arquivo nascer. O `beforeListingReturns`
    /// roda depois de a raiz ser lida, então não serve para esta cena.
    public var beforeListingStarts: (() -> Void)? {
        get { lock.withLock { _beforeListingStarts } }
        set { lock.withLock { _beforeListingStarts = newValue } }
    }
    public var listingFails: Bool {
        get { lock.withLock { _listingFails } }
        set { lock.withLock { _listingFails = newValue } }
    }
    /// De tiro único: só a PRÓXIMA `rootFilenames` lança, e a chave se desliga sozinha. O `beforeListingReturns` não roda quando a
    /// listagem falha (a §46.7 f), então ele não serve para esta cena.
    public var listingFailsOnce: Bool {
        get { lock.withLock { _listingFailsOnce } }
        set { lock.withLock { _listingFailsOnce = newValue } }
    }
    /// Os nomes cujo `delete` lança — SÓ ele: o `deleteReporting` (o do triturador e o da limpeza dos órfãos) repassa ao de dentro.
    public var deleteFailure: Set<String> {
        get { lock.withLock { _deleteFailure } }
        set { lock.withLock { _deleteFailure = newValue } }
    }

    /// TASK-113/TASK-110 (19/11): a leitura TIPADA que falha, por nome, com a falha dada (passageira ou permanente, `StoredReadFailure`): a `readTyped` a
    /// devolve e o `read` devolve `nil`, o contrato antigo em que ausente e ilegível se fundem. A listagem mostra o arquivo.
    public var typedFailure: [String: StoredReadFailure] {
        get { lock.withLock { _typedFailure } }
        set { lock.withLock { _typedFailure = newValue } }
    }

    /// TASK-118 (U4m, T-C2b): a falha TIPADA de tiro único, por nome (o molde do `unreadableOnce`): a PRÓXIMA leitura do nome falha — pelo `readTyped`
    /// com a falha dada, pelo `read` com `nil` — e o nome sai do conjunto sozinho, de modo que a 2ª leitura leria os bytes. O `unreadableOnce` não serve
    /// a esta cena: pelo `readTyped` ele vira ausente. O `readPrefix` passa pelo `read` e consome o tiro do mesmo jeito.
    public var typedFailureOnce: [String: StoredReadFailure] {
        get { lock.withLock { _typedFailureOnce } }
        set { lock.withLock { _typedFailureOnce = newValue } }
    }

    public init(inner: InMemoryAppGroupFileSystem = InMemoryAppGroupFileSystem()) { self.inner = inner }

    public func read(_ filename: String) -> Data? {
        if typedFailure[filename] != nil { return nil }
        if unreadable.contains(filename) || unreadableWhole.contains(filename) { return nil }
        if lock.withLock({ _unreadableOnce.remove(filename) != nil }) { return nil }
        if lock.withLock({ _typedFailureOnce.removeValue(forKey: filename) != nil }) { return nil }
        return inner.read(filename)
    }

    /// A falha tipada armada para o nome (a de sempre, depois a de tiro único); senão, o padrão do protocolo (o `read` deste dublê: nil ⇒ ausente,
    /// como o `unreadable` sempre foi).
    public func readTyped(_ filename: String) -> StoredRead {
        if let failure = typedFailure[filename] { return .failed(failure) }
        if let failure = lock.withLock({ _typedFailureOnce.removeValue(forKey: filename) }) { return .failed(failure) }
        return read(filename).map(StoredRead.read) ?? .absent
    }

    /// Fora do `unreadableWhole`, é o padrão do protocolo (passa pelo `read` deste dublê: `unreadable` e `unreadableOnce` valem como antes).
    public func readPrefix(_ filename: String, count: Int) -> Data? {
        if unreadable.contains(filename) { return nil }
        if lock.withLock({ _unreadableWhole.contains(filename) }) { return inner.read(filename).map { Data($0.prefix(count)) } }
        return read(filename).map { Data($0.prefix(count)) }
    }

    public func write(_ data: Data, to filename: String) throws {
        switch writeFailure {
        case .all: throw Injected()
        case .named(let names) where names.contains(filename): throw Injected()
        case .nth(let n, let names) where names.contains(filename):
            let current: Int = lock.withLock { _nthWrites += 1; return _nthWrites }
            if current == n { throw Injected() }
            try inner.write(data, to: filename)
        case .none, .named, .nth: try inner.write(data, to: filename)
        }
        // Espelha Data.write(.atomic) no iOS: a substituição atômica cria novo inode legível, exceto quando o teste pede persistência da falha.
        lock.withLock {
            if !_unreadableSurvivesWrite { _ = _unreadable.remove(filename) }
        }
    }

    public func delete(_ filename: String) throws {
        if deleteFailure.contains(filename) { throw Injected() }
        try inner.delete(filename)
    }

    public func rootFilenames() throws -> [String] {
        if listingFails { throw Injected() }
        if lock.withLock({ defer { _listingFailsOnce = false }; return _listingFailsOnce }) { throw Injected() }
        beforeListingStarts?()
        let names = try inner.rootFilenames()
        beforeListingReturns?()
        return names
    }

    public func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }

    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
}

/// O dublê também é `ExpiryFiles` (o `draftFileSystem` do grafo é `(any AppGroupFileSystem & ExpiryFiles)?`): no molde do
/// `InMemoryAppGroupFileSystem`, os métodos vêm da extensão de `AppGroupFileSystem`; só a conformidade se diz por tipo.
extension FaultyAppGroupFileSystem: ExpiryFiles {}
