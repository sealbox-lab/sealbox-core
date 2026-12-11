import Foundation

/// §22.1 — o que o passo de destruição sem a SUK enxerga de um sistema de arquivos do App Group: listar a raiz, ler só o
/// cabeçalho em claro de um blob rotativo (nunca o conteúdo cifrado), apagar pelo nome lógico, e ler a config em claro. Sem
/// método de leitura de conteúdo — a DG2 por construção, como o `ShredderFiles` do triturador (§21.1). Refina `AppGroupLock`:
/// o passo roda sob o lock do App Group, reentrante, uma aquisição só.
@_spi(TestSupport) public protocol ExpiryFiles: AppGroupLock {
    func rootFilenames() throws -> [String]
    func rotatingHeader(named name: String) -> (id: Data, previous: Data?)?
    /// O estado do cabeçalho de um arquivo que a listagem da raiz mostrou, de UMA leitura do prefixo dele (órfão rotativo, §6.2): o `nil` da leitura é
    /// `.unreadable` (listado e não lido, nunca ausente), e o «sem cabeçalho» só existe com bytes na mão.
    func rotatingHeaderState(named name: String) -> AppGroupStore.RotatingHeaderState
    func delete(named name: String) throws
    func readConfig(_ key: String) -> Data?
}

/// Os métodos que qualquer `AppGroupFileSystem` (o real, o decorador reentrante do grafo, o dublê) já pode cumprir: o
/// cabeçalho rotativo e a config são claros por desenho (`AppGroupStore.swift`), então lê-los aqui não é ler conteúdo
/// cifrado — a DG2 segue intacta. O prefixo "blob." e o "config." são os MESMOS que o `AppGroupStore` monta
/// (`rotatingBlobName`/`configName`); o literal "blob." se repete aqui e lá, e o `RotatingBlobCatalogTests` o amarra (o passo lê o cabeçalho do que o escritor real gravou). A conformidade em si é por tipo (abaixo): Swift não deixa uma extensão de PROTOCOLO
/// declarar que ele conforma a outro protocolo.
extension AppGroupFileSystem {
    /// O cabeçalho de um blob rotativo, lido pelo MESMO caminho do `rotatingHeaderState` (uma regra só para o prefixo e o parse): `nil` para o não
    /// lido e para o sem cabeçalho, que este chamador (o M5, o `deleteIfStillCurrent`) não distingue.
    public func rotatingHeader(named name: String) -> (id: Data, previous: Data?)? {
        guard case .cited(let id, let previous) = rotatingHeaderState(named: name) else { return nil }
        return (id, previous)
    }

    /// Pede só o prefixo de `rotatingHeaderPrefixSize` bytes (`readPrefix`), nunca o arquivo inteiro: o cabeçalho é tudo o que o passo olha, e o
    /// `rotatingHeader` dá o mesmo resultado sobre o prefixo e sobre o arquivo (só olha o 1º byte, os dois ids e o limite de 33 bytes).
    public func rotatingHeaderState(named name: String) -> AppGroupStore.RotatingHeaderState {
        guard let prefix = readPrefix("blob.\(name)", count: AppGroupStore.rotatingHeaderPrefixSize) else { return .unreadable }
        guard let header = AppGroupStore.rotatingHeader(prefix) else { return .withoutRotatingHeader }
        return .cited(id: header.id, previous: header.previous)
    }

    public func delete(named name: String) throws {
        try delete("blob.\(name)")
    }

    public func readConfig(_ key: String) -> Data? {
        read(AppGroupStore.configName(key))
    }
}

extension ReentrantLockingFileSystem: ExpiryFiles {}
