import Testing
import Foundation
@testable import SealboxCrypto

/// §52b.6 (T-b2) — a leitura limitada do pacote em arquivo: o teto é imposto NA LEITURA (`read(upToCount: teto + 1)`), nunca por consulta ao
/// tamanho do arquivo. O teto real (64 MiB) é grande demais para uma fixture, então o teste INJETA um teto pequeno (1024/1025) e prova a regra
/// do `>`; o número de produção é do T-b1 (o `afterDownload` do iCloud lê sem injetar) e do `BackupFileLoaderTests` do app.
@Suite("BackupPackage.boundedData — a leitura limitada do arquivo (§52b, T-b2)")
struct BackupPackageBoundedReadTests {
    private func makeFile(size: Int) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("v1-bounded-\(UUID().uuidString).sealboxbackup")
        try Data(repeating: 0xAB, count: size).write(to: url)
        return url
    }

    @Test("o arquivo de maxBytes → .data (o conteúdo inteiro); o de maxBytes + 1 → .tooLarge; o de maxBytes - 1 → .data")
    func theCeilingIsAnInclusiveBound() throws {
        let atCeiling = try makeFile(size: 1024)
        let above = try makeFile(size: 1025)
        let below = try makeFile(size: 1023)
        defer { for url in [atCeiling, above, below] { try? FileManager.default.removeItem(at: url) } }

        #expect(BackupPackage.boundedData(contentsOf: atCeiling, maxBytes: 1024) == .data(Data(repeating: 0xAB, count: 1024)))
        #expect(BackupPackage.boundedData(contentsOf: above, maxBytes: 1024) == .tooLarge)
        #expect(BackupPackage.boundedData(contentsOf: below, maxBytes: 1024) == .data(Data(repeating: 0xAB, count: 1023)))
    }

    @Test("o arquivo ausente → .unreadable; o diretório → .unreadable")
    func missingOrUnreadableIsUnreadable() {
        let dir = FileManager.default.temporaryDirectory
        #expect(BackupPackage.boundedData(contentsOf: dir.appendingPathComponent("nao-existe-\(UUID().uuidString)"), maxBytes: 1024) == .unreadable)
        #expect(BackupPackage.boundedData(contentsOf: dir, maxBytes: 1024) == .unreadable)
    }

    @Test("o padrão é o teto do pacote: sem o maxBytes, o arquivo de BackupPackage.maxBytes → .data e o de maxBytes + 1 → .tooLarge (esparsos)")
    func theDefaultIsThePackageCeiling() throws {
        let dir = FileManager.default.temporaryDirectory
        let atCeiling = dir.appendingPathComponent("v1-teto-\(UUID().uuidString).sealboxbackup")
        let above = dir.appendingPathComponent("v1-acima-\(UUID().uuidString).sealboxbackup")
        defer { for url in [atCeiling, above] { try? FileManager.default.removeItem(at: url) } }
        for (url, size) in [(atCeiling, BackupPackage.maxBytes), (above, BackupPackage.maxBytes + 1)] {
            try #require(FileManager.default.createFile(atPath: url.path, contents: nil), "o preparo: o arquivo não foi criado")
            let handle = try FileHandle(forWritingTo: url)
            try handle.truncate(atOffset: UInt64(size))   // esparso: o tamanho sem escrever os bytes
            try handle.close()
        }
        guard case .data(let data) = BackupPackage.boundedData(contentsOf: atCeiling) else {
            Issue.record("o arquivo de BackupPackage.maxBytes não voltou como .data")
            return
        }
        #expect(data.count == BackupPackage.maxBytes)
        #expect(BackupPackage.boundedData(contentsOf: above) == .tooLarge)
    }
}
