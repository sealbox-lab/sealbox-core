import Foundation

/// O que o triturador (§21.1) enxerga de um sistema de arquivos: listar os nomes da raiz e apagar RELATANDO a falha. Não há
/// operação de leitura — o pânico não lê nada (PG1). A listagem lança: um contêiner que não abre é passo que falhou, nunca uma
/// lista vazia em silêncio.
public protocol ShredderFiles {
    func rootFilenames() throws -> [String]
    func deleteReporting(_ filename: String) throws
}

/// "Ausente" num apagar da raiz: o arquivo já não estava lá (`CocoaError.fileNoSuchFile`, o que o `removeItem` real lança). O
/// mesmo critério na Fase B do triturador (§21.1, o `.ausente` do relatório) e na limpeza dos órfãos (§28.1c, que conta o ausente
/// como apagado) — mudam juntos.
@_spi(SealboxInternal) public enum ShredderFileErrors {
    @_spi(SealboxInternal) public static func isMissing(_ error: Error) -> Bool {
        let ns = error as NSError
        return ns.domain == NSCocoaErrorDomain && ns.code == CocoaError.fileNoSuchFile.rawValue
    }
}

/// A raiz do App Group como a destruição dela a vê (§27.1): o sistema de arquivos e os nomes que ela NÃO toca — os arquivos do
/// backup automático, cujo destino é do serviço, na fila dele. Vale só para esta raiz: um arquivo de mesmo nome noutra raiz sai.
/// Mora aqui, ao lado do `ShredderFiles`, porque o triturador da fachada (`SealboxKitCore`) e a limpeza dos órfãos da §28
/// (`SealboxCrypto`) recebem o MESMO, montado uma vez no grafo, e só a camada de cima enxerga a de baixo (27.10).
@_spi(SealboxInternal) public struct AppGroupRoot {
    @_spi(SealboxInternal) public let files: any ShredderFiles
    @_spi(SealboxInternal) public let keep: Set<String>

    @_spi(SealboxInternal) public init(files: any ShredderFiles, keep: Set<String>) {
        self.files = files
        self.keep = keep
    }
}

/// A listagem da raiz de um diretório: os arquivos regulares visíveis, sem diretórios, sem os ocultos (o que o sistema gerencia
/// na raiz do contêiner) e sem recursão, em ordem. Mora fora das fronteiras de zero lógica para ser testável no runner.
@_spi(SealboxInternal) public enum RootFileListing {
    @_spi(SealboxInternal) public static func regularFiles(in directory: URL) throws -> [String] {
        let urls = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isRegularFileKey],
                                                               options: [.skipsHiddenFiles])
        return try urls.filter { try $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true }
            .map(\.lastPathComponent)
            .sorted()
    }
}

/// Um diretório comum visto pelo triturador — as superfícies do app (§21.1): a mesma listagem da raiz e o `removeItem` que
/// lança. Diretório que não existe é "nada a apagar", não falha: o Application Support só nasce na primeira gravação. (O
/// contêiner do App Group é diferente: ele tem de existir, e o `RealAppGroupFileSystem` lança.)
public struct DirectoryShredderFiles: ShredderFiles {
    private let directory: URL

    public init(directory: URL) { self.directory = directory }

    public func rootFilenames() throws -> [String] {
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        return try RootFileListing.regularFiles(in: directory)
    }

    public func deleteReporting(_ filename: String) throws {
        try FileManager.default.removeItem(at: directory.appendingPathComponent(filename))
    }
}
