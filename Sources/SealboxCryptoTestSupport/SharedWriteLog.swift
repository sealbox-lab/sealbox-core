import Foundation

/// Uma sequência só de eventos de vários armazenamentos (o sistema de arquivos do App Group, o Keychain), com o lock de cada um: a
/// régua da ORDEM entre eles (§20.13b — a âncora no `rotation.state` antes do índice no Keychain).
@_spi(TestSupport) public final class SharedWriteLog: @unchecked Sendable {
    public struct Event: Equatable {
        public let store: String
        public let name: String
        public let locked: Bool
        public init(store: String, name: String, locked: Bool) {
            self.store = store
            self.name = name
            self.locked = locked
        }
    }
    /// Sob um lock, como os dublês que escrevem aqui (auditoria de 26/09: a fila do backup grava ao mesmo tempo que o teste).
    private let lock = NSLock()
    private var recorded: [Event] = []
    public var events: [Event] { lock.withLock { recorded } }
    public init() {}
    public func append(_ store: String, _ name: String, locked: Bool) {
        lock.withLock { recorded.append(Event(store: store, name: name, locked: locked)) }
    }
}
