import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §22.1 — o `ExpiryFiles` que o passo de destruição sem SUK enxerga: qualquer `AppGroupFileSystem` (o real, o decorador
/// reentrante, o dublê) já o satisfaz por extensão — `rotatingHeader(named:)`/`delete(named:)` prefixam "blob." como o
/// `AppGroupStore` faz, e `readConfig(_:)` lê só o namespace "config." (o mesmo nome que o `AppGroupStore.readConfig` monta).
/// Nenhum destes métodos decifra: o cabeçalho rotativo é claro por desenho, e a config também (`AppGroupStore.swift:118`).
@Suite("ExpiryFiles — qualquer AppGroupFileSystem já o satisfaz (§22.1)")
struct ExpiryFilesTests {

    @Test("rotatingHeader(named:) lê blob.<nome> e devolve o cabeçalho; ausente é nil")
    func rotatingHeaderReadsBlobPrefixed() throws {
        let fs = InMemoryAppGroupFileSystem()
        let files: any ExpiryFiles = fs
        var envelope = Data([0x02])
        let id = Data(repeating: 0xAA, count: 16)
        envelope.append(id)
        envelope.append(Data(repeating: 0, count: 16))   // sem anterior
        envelope.append(Data([1, 2, 3]))   // o corpo cifrado (irrelevante aqui — não se lê conteúdo)
        try fs.write(envelope, to: "blob.session.state")

        let header = files.rotatingHeader(named: "session.state")
        #expect(header?.id == id)
        #expect(header?.previous == nil)
        #expect(files.rotatingHeader(named: "ausente") == nil)
    }

    @Test("delete(named:) apaga blob.<nome>")
    func deleteRemovesBlobPrefixed() throws {
        let fs = InMemoryAppGroupFileSystem()
        let files: any ExpiryFiles = fs
        try fs.write(Data([1]), to: "blob.drafts.index")
        #expect(fs.files["blob.drafts.index"] != nil)
        try files.delete(named: "drafts.index")
        #expect(fs.files["blob.drafts.index"] == nil)
    }

    @Test("readConfig lê config.<chave> — o mesmo nome do AppGroupStore.readConfig")
    func readConfigReadsConfigPrefixed() throws {
        let fs = InMemoryAppGroupFileSystem()
        let files: any ExpiryFiles = fs
        try fs.write(Data([7]), to: "config.retention.window")
        #expect(files.readConfig("retention.window") == Data([7]))
        #expect(files.readConfig("ausente") == nil)
    }
}
