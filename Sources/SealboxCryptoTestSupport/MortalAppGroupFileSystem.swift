@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// A porta mortal do sistema de arquivos do App Group (G4, etapa 4.1), a mesma regra da do Keychain: viva, encaminha ao de dentro; do
/// tick da morte em diante a mutação (`write`, `delete`, `deleteReporting`) lança `DeathClock.ProcessDied` e NÃO se aplica, o `read`
/// devolve `nil` e a listagem lança (`AppGroupStore.swift:9`: o `read` nulo é o ausente ou o ilegível). O lock é estado do processo, não
/// do disco: passa ao de dentro e não conta tick. Conforma `ExpiryFiles` por tipo, como o `InMemoryAppGroupFileSystem`: o passo
/// de destruição sem SUK (`delete(named:)`, `ExpiryFiles.swift`) cai no `delete` daqui, e qualquer outro chamador passa pelo mesmo tick.
@_spi(TestSupport) public final class MortalAppGroupFileSystem: AppGroupFileSystem {
    public static let port = "fs"

    public let inner: any AppGroupFileSystem
    public let clock: DeathClock

    public init(inner: any AppGroupFileSystem, clock: DeathClock) {
        self.inner = inner
        self.clock = clock
    }

    public func read(_ filename: String) -> Data? {
        clock.isDead ? nil : inner.read(filename)
    }

    public func write(_ data: Data, to filename: String) throws {
        try clock.mutate(port: Self.port, call: "write", name: filename,
                         apply: { try inner.write(data, to: filename) }, dead: { throw DeathClock.ProcessDied() })
    }

    public func delete(_ filename: String) throws {
        try clock.mutate(port: Self.port, call: "delete", name: filename,
                         apply: { try inner.delete(filename) }, dead: { throw DeathClock.ProcessDied() })
    }

    public func deleteReporting(_ filename: String) throws {
        try clock.mutate(port: Self.port, call: "deleteReporting", name: filename,
                         apply: { try inner.deleteReporting(filename) }, dead: { throw DeathClock.ProcessDied() })
    }

    public func rootFilenames() throws -> [String] {
        guard !clock.isDead else { throw DeathClock.ProcessDied() }
        return try inner.rootFilenames()
    }

    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T {
        try inner.withExclusiveLock(body)
    }
}

extension MortalAppGroupFileSystem: ExpiryFiles {}
