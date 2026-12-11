import Foundation

/// O relógio de parede do mundo da queda (G4, etapa 4.1): UM só, lido pelo grafo, pela fachada e pelo `creationDate` do Keychain em
/// memória. Entra na fotografia (`clone()`): o mundo que renasce parte do instante da morte, e não do relógio do sistema.
@_spi(TestSupport) public final class WorldClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    public init(_ now: Date = Date(timeIntervalSince1970: 1_800_000_000)) { current = now }

    public var now: Date {
        get { lock.withLock { current } }
        set { lock.withLock { current = newValue } }
    }

    /// Um relógio novo no mesmo instante, independente deste.
    public func clone() -> WorldClock { WorldClock(now) }
}
