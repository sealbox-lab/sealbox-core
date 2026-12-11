import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O store do estado de sessão em memória, para provar a seção crítica durável (`SessionStateSection`, §19.11, §19.12) sem arquivo, sem
/// Keychain e sem o lock real: guarda o «blob» (o `state`), registra a ORDEM das chamadas no instante em que acontecem (`events`) e tem
/// ganchos de falha (o `load` e o `save` que lançam, o lock ocupado). Com `handsOver`, entrega o estado uma vez e solta a referência
/// (no molde do `HandOverStore` do `SealboxFacadeTests`): a seção fica com as únicas cópias, e o teste de zeragem enxerga um buffer
/// que só ela segura. Só de teste.
@_spi(TestSupport) public final class InMemorySessionStateStore: SessionStateStoring {
    /// O que o teste lê da ordem: as chamadas do protocolo que a seção faz, e as anotações (`note`) que o corpo e o `afterSave` deixam.
    public enum Event: Equatable { case prepareKey, lockEnter, lockExit, load, save, note(String) }

    public private(set) var events: [Event] = []
    /// O blob: o que o `load` devolve e o `save` grava.
    public var state: SessionState?
    public var loadError: Error?
    public var saveError: Error?
    /// Lock ocupado: `withExclusiveLock` lança `AppGroupLockBusy` sem registrar nada e sem rodar o corpo.
    public var lockBusy = false
    public let handsOver: Bool

    public init(handsOver: Bool = false) { self.handsOver = handsOver }

    /// O teste registra aqui o que o corpo e o `afterSave` fizeram, na posição em que aconteceram.
    public func note(_ text: String) { events.append(.note(text)) }

    public func hasPersistedData() -> Bool { state != nil }
    public func load() throws -> SessionState? {
        events.append(.load)
        if let loadError { throw loadError }
        defer { if handsOver { state = nil } }
        return state
    }
    public func save(_ state: SessionState) throws {
        events.append(.save)
        if let saveError { throw saveError }
        if !handsOver { self.state = state }
    }
    public func loadInvites() throws -> SessionInvitesPart? { nil }
    public func saveInvites(_ part: SessionInvitesPart) throws {}
    public func wipeAll() throws { state = nil }
    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        if lockBusy { throw AppGroupLockBusy() }
        events.append(.lockEnter)
        defer { events.append(.lockExit) }
        return try body()
    }
    public func prepareKey() throws { events.append(.prepareKey) }
    public func markRestartPending() throws {}
    public func clearRestartPending() throws {}
    public func isRestartPending() throws -> Bool { false }
}
