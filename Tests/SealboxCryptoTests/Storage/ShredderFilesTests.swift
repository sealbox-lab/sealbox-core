import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §21.1 — o que o triturador enxerga de um sistema de arquivos: listar os nomes da raiz e apagar RELATANDO a falha. O
/// `delete(_:)` de hoje, que tolera o ausente, não muda.
@Suite("ShredderFiles — listar a raiz e apagar relatando (§21.1)")
struct ShredderFilesTests {
    /// Um diretório temporário com dois arquivos regulares, um oculto (o que o sistema gerencia na raiz do contêiner) e um
    /// subdiretório com um arquivo dentro.
    private func diretorio() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("shredder-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("Library"), withIntermediateDirectories: true)
        try Data([1]).write(to: dir.appendingPathComponent("blob.contacts.graph"))
        try Data([2]).write(to: dir.appendingPathComponent("session.lock"))
        try Data([3]).write(to: dir.appendingPathComponent(".com.apple.mobile_container_manager.metadata.plist"))
        try Data([4]).write(to: dir.appendingPathComponent("Library/dentro"))
        return dir
    }

    @Test("a listagem da raiz: só os arquivos regulares visíveis, sem diretório, sem oculto e sem recursão, em ordem")
    func listagemDaRaiz() throws {
        let dir = try diretorio()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(try RootFileListing.regularFiles(in: dir) == ["blob.contacts.graph", "session.lock"])
    }

    @Test("a listagem de um diretório que não existe lança — nunca vira lista vazia em silêncio")
    func listagemSemDiretorioLanca() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("nao-existe-\(UUID().uuidString)")
        #expect(throws: (any Error).self) { _ = try RootFileListing.regularFiles(in: dir) }
    }

    @Test("um diretório comum: lista e apaga como a raiz do contêiner; o ausente não é falha na listagem, e o apagar do ausente lança")
    func diretorioComum() throws {
        let dir = try diretorio()
        defer { try? FileManager.default.removeItem(at: dir) }
        let files = DirectoryShredderFiles(directory: dir)
        #expect(try files.rootFilenames() == ["blob.contacts.graph", "session.lock"])
        try files.deleteReporting("session.lock")
        #expect(try files.rootFilenames() == ["blob.contacts.graph"])
        #expect(throws: CocoaError.self) { try files.deleteReporting("session.lock") }
        let ausente = DirectoryShredderFiles(directory: dir.appendingPathComponent("nao-existe"))
        #expect(try ausente.rootFilenames().isEmpty)
    }

    @Test("o dublê em memória: lista em ordem; apagar relatando remove, e o ausente lança; o delete de hoje segue tolerante")
    func dubleEmMemoria() throws {
        let fs = InMemoryAppGroupFileSystem()
        try fs.write(Data([1]), to: "b")
        try fs.write(Data([2]), to: "a")
        #expect(try fs.rootFilenames() == ["a", "b"])
        try fs.deleteReporting("a")
        #expect(fs.files["a"] == nil)
        #expect(throws: CocoaError.self) { try fs.deleteReporting("a") }
        try fs.delete("a")   // o de hoje: ausente não é erro
    }

    @Test("o decorador reentrante repassa as duas operações ao de dentro")
    func reentranteRepassa() throws {
        let inner = InMemoryAppGroupFileSystem()
        try inner.write(Data([1]), to: "x")
        let fs = ReentrantLockingFileSystem(inner: inner)
        #expect(try fs.rootFilenames() == ["x"])
        try fs.deleteReporting("x")
        #expect(inner.files.isEmpty)
        #expect(throws: CocoaError.self) { try fs.deleteReporting("x") }
    }

    @Test("o observador registra o apagar relatando em `deletes`, com o lock de dentro na mão ou não")
    func observadorRegistra() throws {
        let fs = LockObservingAppGroupFileSystem()
        try fs.write(Data([1]), to: "sob")
        try fs.write(Data([2]), to: "fora")
        try fs.withExclusiveLock { try fs.deleteReporting("sob") }
        try fs.deleteReporting("fora")
        #expect(fs.deletes.map(\.name) == ["sob", "fora"])
        #expect(fs.deletes.map(\.locked) == [true, false])
        #expect(try fs.rootFilenames().isEmpty)
    }
}
