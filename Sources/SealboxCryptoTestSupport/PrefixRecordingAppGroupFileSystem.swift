@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// O dublê que registra o QUE se pediu do arquivo (T25 do órfão rotativo): o `count` de cada `readPrefix` e o nome de cada `read`
/// (o arquivo inteiro). O resto repassa ao `InMemoryAppGroupFileSystem` de dentro. O `readPrefix` NÃO cai no padrão do protocolo:
/// se caísse, ele passaria pelo `read` e o registro de "ninguém leu o arquivo inteiro" seria falso.
@_spi(TestSupport) public final class PrefixRecordingAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    public let inner: InMemoryAppGroupFileSystem
    private let lock = NSLock()
    private var _prefixRequests: [(filename: String, count: Int)] = []
    private var _fullReads: [String] = []

    /// Cada `readPrefix` recebido, na ordem: o nome e o `count` pedido.
    public var prefixRequests: [(filename: String, count: Int)] { lock.withLock { _prefixRequests } }
    /// Cada `read` recebido (o arquivo inteiro), na ordem.
    public var fullReads: [String] { lock.withLock { _fullReads } }

    public init(inner: InMemoryAppGroupFileSystem = InMemoryAppGroupFileSystem()) { self.inner = inner }

    public func read(_ filename: String) -> Data? {
        lock.withLock { _fullReads.append(filename) }
        return inner.read(filename)
    }

    public func readPrefix(_ filename: String, count: Int) -> Data? {
        lock.withLock { _prefixRequests.append((filename, count)) }
        return inner.read(filename).map { Data($0.prefix(count)) }
    }

    public func write(_ data: Data, to filename: String) throws { try inner.write(data, to: filename) }
    public func delete(_ filename: String) throws { try inner.delete(filename) }
    public func rootFilenames() throws -> [String] { try inner.rootFilenames() }
    public func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }
    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
}

extension PrefixRecordingAppGroupFileSystem: ExpiryFiles {}
