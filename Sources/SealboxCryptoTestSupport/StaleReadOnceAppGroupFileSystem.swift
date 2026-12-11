@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// G4 N-KR1 — o intercalamento de dois escritores visto por quem lê sem lock, sem concorrência real: a PRIMEIRA leitura de um arquivo
/// armado devolve os bytes de uma versão que o outro escritor já trocou, e todas as seguintes, o que está no disco. É o que o
/// intercalamento faz ao leitor (o triturador que leu o cabeçalho velho, o export que leu o blob velho); o teste arma o dublê DEPOIS
/// das gravações (o `writeRotatingBlob` também lê) e o resto, inclusive o lock, repassa ao sistema de arquivos de dentro.
@_spi(TestSupport) public final class StaleReadOnceAppGroupFileSystem: AppGroupFileSystem, @unchecked Sendable {
    private let inner: any AppGroupFileSystem
    private let lock = NSLock()
    private var stale: [String: Data] = [:]

    public init(inner: any AppGroupFileSystem) { self.inner = inner }

    /// A próxima leitura de `filename` devolve `bytes`, uma vez só.
    public func arm(_ filename: String, with bytes: Data) { lock.withLock { stale[filename] = bytes } }

    /// A leitura armada ainda não aconteceu? (o teste confere que o passo leu mesmo o velho)
    public func isArmed(_ filename: String) -> Bool { lock.withLock { stale[filename] != nil } }

    public func read(_ filename: String) -> Data? {
        if let bytes = lock.withLock({ stale.removeValue(forKey: filename) }) { return bytes }
        return inner.read(filename)
    }

    public func write(_ data: Data, to filename: String) throws { try inner.write(data, to: filename) }
    public func delete(_ filename: String) throws { try inner.delete(filename) }
    public func rootFilenames() throws -> [String] { try inner.rootFilenames() }
    public func deleteReporting(_ filename: String) throws { try inner.deleteReporting(filename) }
    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
}
