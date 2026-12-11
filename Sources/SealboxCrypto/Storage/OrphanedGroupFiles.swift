import Foundation

/// §28.1c — a limpeza dos órfãos do contêiner na criação e no restore da identidade. Com o código de acesso desligado, o iOS
/// apaga os itens da classe da §28 (as chaves), e os arquivos que ficam no App Group são órfãos que nenhuma chave abre; uma
/// identidade nova conviveria com eles, e o primeiro pareamento falharia para sempre no blob velho do grafo de contatos. A
/// limpeza roda só no `commitIdentity` — na primeira linha dele e, de novo, no `catch` (§38.1: o que o restore gravou antes do bundle
/// sai com a falha) —, dentro da seção crítica da criação e do restore, depois do guard que confere a ausência do bundle — nunca
/// decide destruir fora do lock que protege o que pode destruir (a premissa do P4, 28.4).
/// Sem lógica de lock: quem a chama já está na seção crítica. Mora no `SealboxCrypto` e só usa o `SealboxCrypto`
/// (`ShredderFiles`, `AppGroupRoot`, o nome do sentinela); quem monta as raízes é o `SealboxGraph`, as MESMAS que o triturador
/// da fachada recebe.
@_spi(SealboxInternal) public struct OrphanedGroupFiles {
    /// Os nomes que não saíram, e as listagens que falharam (o molde do PG2: todos rodam, e o relatório diz quais falharam).
    @_spi(SealboxInternal) public struct Failure: Error, Equatable {
        @_spi(SealboxInternal) public let failed: [String]
        @_spi(SealboxInternal) public init(failed: [String]) { self.failed = failed }
    }

    /// A raiz do App Group com o que ela preserva; opcional só para a limpeza vazia dos testes (`none`).
    private let appGroup: AppGroupRoot?
    private let others: [any ShredderFiles]

    @_spi(SealboxInternal) public init(appGroup: AppGroupRoot, others: [any ShredderFiles]) {
        self.appGroup = appGroup
        self.others = others
    }

    private init() {
        appGroup = nil
        others = []
    }

    /// A limpeza vazia, só para os testes que montam o keystore à mão (o molde da §24): não apaga nada. Mora aqui, atrás do SPI
    /// de teste, porque o `init` sem raiz é privado.
    @_spi(TestSupport) public static var none: OrphanedGroupFiles { OrphanedGroupFiles() }

    /// Apaga cada arquivo da raiz de cada sistema de arquivos, com duas exceções: os sentinelas dos locks (o do estado de sessão e o dos rascunhos), em toda raiz (só o
    /// triturador o apaga, por último, e a criação segue com o lock na mão); e os nomes do `keep`, só na raiz do App Group (os
    /// arquivos do backup automático, cujo destino a §27 decide na fila dela; um de mesmo nome noutra raiz sai). "Ausente" conta
    /// como apagado. Tenta todos e, se algum falhou, lança no fim o `Failure` com os nomes.
    @_spi(SealboxInternal) public func deleteAll() throws {
        var failed: [String] = []
        if let appGroup { clean(appGroup.files, keep: appGroup.keep, root: "a raiz do App Group", into: &failed) }
        for (index, other) in others.enumerated() { clean(other, keep: [], root: "a raiz \(index + 1)", into: &failed) }
        if !failed.isEmpty { throw Failure(failed: failed) }
    }

    private func clean(_ files: any ShredderFiles, keep: Set<String>, root: String, into failed: inout [String]) {
        let names: [String]
        do { names = try files.rootFilenames() } catch {
            failed.append("\(root): a listagem")
            return
        }
        for name in names where !RealAppGroupFileSystem.lockSentinels.contains(name) && !keep.contains(name) {
            do { try files.deleteReporting(name) } catch {
                if !ShredderFileErrors.isMissing(error) { failed.append(name) }
            }
        }
    }
}
