import Foundation

/// §22.1 — o passo de destruição sem a SUK: roda antes de toda abertura dela (DG1, §22.2) e nunca lê nada cifrado nem pede
/// biometria (DG2 por construção do tipo — nenhum colaborador tem método de leitura de conteúdo, como a PG1 do pânico,
/// no cabeçalho do `PanicShredder.swift`). Do `PanicShredder`, que é `struct`, herda só o armazenamento: `private let`.
///
/// DG2 por regra textual (§22.8, `verify callsites`): este arquivo não nomeia `KeyRotation` nem `KeychainEnclaveKeyStore` — os
/// dois orquestradores concretos, que expõem leituras de segredo com Face ID em métodos vizinhos. Por isso a janela de
/// retenção chega por `init` (quem monta — o grafo — a lê de onde já pode nomear os dois).
///
/// §22.14.3 — a KEM antiga retida não sai daqui: o passo a julgava pela data de criação do item, que o aparelho não dá para o item com
/// controle de acesso (a F37, H4). Ela sai pela purga do `startSession` e pelo portão da decifra, pelas âncoras do estado de rotação.
public final class ExpiryShredder {
    private let files: any ExpiryFiles
    private let draftFiles: any ExpiryFiles
    private let metadataKeychain: any ExpiryKeychain
    private let draftKeychain: any ExpiryKeychain
    private let retentionWindowDays: () -> Int?

    @_spi(SealboxInternal) public init(files: any ExpiryFiles, draftFiles: any ExpiryFiles,
                metadataKeychain: any ExpiryKeychain, draftKeychain: any ExpiryKeychain,
                retentionWindowDays: @escaping () -> Int?) {
        self.files = files
        self.draftFiles = draftFiles
        self.metadataKeychain = metadataKeychain
        self.draftKeychain = draftKeychain
        self.retentionWindowDays = retentionWindowDays
    }

    /// Executa o passo, sob o lock do App Group (reentrante, uma aquisição — §22.7; nenhuma biometria dentro, §20.6): todo blob rotativo
    /// listado em `files`, recolhendo a chave anterior órfã SEMPRE (M5); depois, na seção do lock dos rascunhos (D, TASK-67: `draftFiles`), as chaves de
    /// gravação da base dos rascunhos que nenhum cabeçalho cita, a passada de `draftFiles`, que apaga também o rascunho vencido com a janela ligada (A1, só
    /// aqui: na produção os dois domínios veem a mesma raiz, e a passada 1 não toca rascunho por idade), e a idade das chaves dos rascunhos sem citação
    /// (TASK-113, B1-ii, `purgeAgedUncitedDraftKeys`); e por fim as chaves de gravação da base de metadados
    /// que nenhum cabeçalho cita (M6, `collectUncitedKeys`). Chamado pelo `beforeFetch` da SUK (§22.2). As passadas rodam mesmo que uma recuse (K3-4); D
    /// ocupado sobe no fim antes de qualquer outra falha (a seção dos rascunhos não rodou; o gancho converte o conflito do lock), senão a primeira falha. O M6
    /// vem DEPOIS, para o M5 aposentar primeiro as `previous` que puder.
    public func run(now: Date) throws {
        var firstFailure: Error?   // K3-4: as passadas rodam; a primeira falha de qualquer uma sobe no fim
        var draftLockBusy: AppGroupLockBusy?   // TASK-67 (R31): o ocupado de D vence a primeira falha
        try files.withExclusiveLock {
            func attempt(_ pass: () throws -> Void) {
                do { try pass() } catch { firstFailure = firstFailure ?? error }
            }
            attempt { try purgeRotatingBlobs(in: files, now: now, destroyingDrafts: false) }
            do {
                try draftFiles.withExclusiveLock {
                    attempt { try collectUncitedKeys(base: SessionKeyProvider.draftAccountBase, in: draftFiles, keychain: draftKeychain) }
                    attempt { try purgeRotatingBlobs(in: draftFiles, now: now, destroyingDrafts: true) }
                    attempt { try purgeAgedUncitedDraftKeys(now: now) }
                }
            } catch let busy as AppGroupLockBusy {
                draftLockBusy = busy
            } catch {
                firstFailure = firstFailure ?? error
            }
            attempt { try collectUncitedKeys(base: SessionKeyProvider.metadataAccountBase, in: files, keychain: metadataKeychain) }
        }
        if let draftLockBusy { throw draftLockBusy }
        if let firstFailure { throw firstFailure }
    }

    /// Por que o recolhimento de uma base não conclui (órfão rotativo, §6.2). Distintos do `SessionUnlock.Failure.keychainFailed` (a recusa do
    /// Keychain); os mesmos dois casos servem as duas bases.
    @_spi(SealboxInternal) public enum Failure: Error, Equatable {
        /// Um arquivo da base de metadados está listado e não se leu: o desconhecido decide, e nada se apagou (na base dos rascunhos, TASK-113 B2, a
        /// varredura conclui sem apagar).
        case undecided
        /// Depois de apagar, a nova listagem ainda mostra um candidato.
        case stillListed
    }

    /// O recolhimento M6 (órfão rotativo, spec A §6.3): apaga as chaves de gravação (`<base>.rot.<id>`) que NENHUM cabeçalho de blob da base cita — a
    /// chave que uma queda deixa entre cunhar e gravar. Só por atributos e por cabeçalhos em claro: nenhuma biometria, nenhuma leitura de conteúdo
    /// (DG2). GENÉRICO por base: serve os metadados (o `run` e o gancho da gravação) e os rascunhos (o run, na seção de D, e o gancho da gravação, TASK-67); varia a base, o par arquivos/Keychain e o lock.
    /// PRECONDIÇÃO: o lock que exclui os escritores DESSA base na mão. Lança o que a listagem do Keychain e a da raiz lançam, `Failure.undecided`
    /// (só na base de metadados), a primeira recusa do apagar (as outras chaves seguem) e `Failure.stillListed`.
    /// TASK-113 (B2, §6.6): na base dos rascunhos, o arquivo listado que não se leu não recusa: ele pode citar qualquer candidata, então nenhuma sai, e a
    /// varredura conclui. A órfã fica de pé com ou sem a recusa; recusando, só o «Guardar» falhava.
    @_spi(SealboxInternal) public func collectUncitedKeys(base: String, in files: any ExpiryFiles, keychain: any ExpiryKeychain) throws {
        // 1. o Keychain primeiro: uma chave cunhada DEPOIS desta listagem nunca é candidata (defesa em profundidade; sob o lock não ocorre)
        let listed = try keychain.accounts(service: SessionUnlock.service)
        // 2. e 3. a existência pela listagem da raiz e o conjunto citado, de UMA leitura do prefixo de cada blob da base (`citations`)
        let (cited, silent) = try citations(base: base, in: files)
        if silent.values.contains(.unreadable) {
            // só o NÃO LIDO é desconhecido (o lido sem cabeçalho rotativo não cita nada): na base de metadados ele decide
            guard base == SessionKeyProvider.draftAccountBase else { throw Failure.undecided }
            return   // B2 (TASK-113, §6.6): na dos rascunhos, nenhuma candidata sai, e a varredura conclui
        }
        // 4. os candidatos
        let candidates = Self.uncited(listed, base: base, cited: cited)
        guard !candidates.isEmpty else { return }
        // 5. apagar todos: a recusa de um não para os outros, e a primeira sobe no fim (o molde do KR9)
        var refused: Error?
        for account in candidates {
            do { try keychain.delete(service: SessionUnlock.service, account: account) }
            catch { refused = refused ?? error }
        }
        if let refused { throw refused }
        // 6. a ausência conferida por uma nova listagem: o apagar que devolveu sucesso e deixou o item não vale
        let remaining = Set(try keychain.accounts(service: SessionUnlock.service))
        if candidates.contains(where: remaining.contains) { throw Failure.stillListed }
    }

    /// O que os cabeçalhos dos blobs de uma base citam, de UMA leitura do prefixo de cada um (órfão rotativo, §6.2): as contas citadas (a atual e a
    /// anterior) e o estado de cada arquivo que não cita nada — o não lido (desconhecido, nunca ausente) e o lido sem cabeçalho rotativo. Lança o que a
    /// listagem da raiz lança (ausência só se afirma com a listagem feita). Dono único da regra, para o recolhimento e para a idade (TASK-113, B1-ii).
    private func citations(base: String, in files: any ExpiryFiles) throws -> (cited: Set<String>, silent: [String: AppGroupStore.RotatingHeaderState]) {
        var cited: Set<String> = []
        var silent: [String: AppGroupStore.RotatingHeaderState] = [:]
        for raw in try files.rootFilenames() {
            guard let logical = AppGroupStore.rotatingBlobName(fromFile: raw), Self.accountBase(for: logical) == base else { continue }
            let state = files.rotatingHeaderState(named: logical)
            guard case .cited(let id, let previous) = state else { silent[logical] = state; continue }
            cited.insert(SessionKeyProvider.rotatingAccount(base: base, id: id))
            if let previous { cited.insert(SessionKeyProvider.rotatingAccount(base: base, id: previous)) }
        }
        return (cited, silent)
    }

    /// As `.rot.` DESTA base (o prefixo da montagem do dono; o store de produção lista também as da outra base) fora do citado.
    private static func uncited(_ listed: [String], base: String, cited: Set<String>) -> [String] {
        let prefix = SessionKeyProvider.rotatingAccount(base: base, id: Data())
        return listed.filter { $0.hasPrefix(prefix) && !cited.contains($0) }
    }

    /// A1 (rascunhos) e M5 (a chave anterior), numa passada só pela listagem: o predicado de dono único
    /// (`AppGroupStore.rotatingBlobName(fromFile:)`) decide o nome lógico pelo NOME DO ARQUIVO — nunca pelo cabeçalho (§22.1).
    /// O rascunho cuja chave atual não existe (a queda entre os dois apagares) sai, com ou sem janela; a consulta que não se leu não
    /// decide nada. Arquivo sem cabeçalho rotativo (o formato antigo, M4) fica: só a migração o trata.
    /// O Keychain que recusa apagar uma chave (G4 r23, KR9): o arquivo dela fica — é por ele que a próxima passada a acha —, os outros
    /// seguem, e a primeira recusa sobe no fim (a falha do próprio passo, §22.3).
    /// `destroyingDrafts` (TASK-67): o A1 e o rascunho sem chave saem só com ele verdadeiro, na seção de D; a passada de `files` o passa falso.
    private func purgeRotatingBlobs(in fileSystem: any ExpiryFiles, now: Date, destroyingDrafts: Bool) throws {
        let window = retentionWindowDays()
        var refused: Error?   // KR9: a primeira recusa do Keychain, lançada no fim — as outras chaves e arquivos seguem
        for raw in try fileSystem.rootFilenames() {
            guard let logical = AppGroupStore.rotatingBlobName(fromFile: raw) else { continue }
            guard let header = fileSystem.rotatingHeader(named: logical) else { continue }
            let base = Self.accountBase(for: logical)
            let keychain = base == SessionKeyProvider.draftAccountBase ? draftKeychain : metadataKeychain

            if let previous = header.previous {
                // a recusa deixa o arquivo como está (nem vence nesta passada): é o cabeçalho dele que acha a anterior na próxima
                do { try keychain.delete(service: SessionUnlock.service, account: SessionKeyProvider.rotatingAccount(base: base, id: previous)) }
                catch { refused = refused ?? error; continue }
            }
            guard destroyingDrafts, Self.isDraft(logical) else { continue }
            let current = SessionKeyProvider.rotatingAccount(base: base, id: header.id)
            switch keychain.age(service: SessionUnlock.service, account: current) {
            case .absent:
                // a queda entre os dois apagares de uma passada anterior: a chave já morreu, e o arquivo é indecifrável — sai,
                // com ou sem janela (a pessoa pode tê-la desligado depois da queda; a revisão da §22, achado 4)
                // LC-K3-7: só com a draftKey ANTIGA morta. Enquanto ela existe (ou não se leu), a migração (§21.6) está pendente e o arquivo
                // pode ser um rascunho legado cujo nonce começa em 0x02 (cabeçalho falso, 1 em 256): fica
                guard legacyDraftKeyIsGone() else { continue }
                do { try deleteIfStillCurrent(logical, id: header.id, in: fileSystem) }
                catch { refused = refused ?? error; continue }   // G4 r25, C2c-1: o `unlink` que falha não para a passada; a próxima o refaz
            case .created(let created):
                guard let window, now.timeIntervalSince(created) > TimeInterval(window) * 86_400 else { continue }
                do { try keychain.delete(service: SessionUnlock.service, account: current) }
                catch { refused = refused ?? error; continue }   // a chave não morreu: o arquivo fica, e a próxima passada a acha por ele
                do { try deleteIfStillCurrent(logical, id: header.id, in: fileSystem) }   // a chave morre antes do arquivo
                catch { refused = refused ?? error; continue }   // G4 r25, C2c-1: a chave já morreu; a próxima passada a vê `.absent` e refaz o apagar
            case .unknown:
                continue                                // a consulta que não se leu não decide nada
            }
        }
        if let refused { throw refused }
    }

    /// TASK-113 (B1-ii, §6.6) — a idade das chaves dos rascunhos que nenhum cabeçalho lido cita: com a janela ligada, e com o índice citado por um
    /// cabeçalho lido NESTA passada (ou fora da listagem), toda `draft.key.rot.*` que nenhum cabeçalho lido cita (nem como atual nem como anterior), criada
    /// há mais que a janela, sai — a órfã de uma queda, e a chave atual ou a anterior de um rascunho que não se lê (vencido pelo mesmo relógio do A1: a
    /// chave nasce a cada gravação). O índice não lido, ou lido sem cabeçalho rotativo, não decide: a chave dele podia ser uma das candidatas, e ele não
    /// vence por idade — a regra não roda. A idade `.unknown` ou `.absent` não decide. O arquivo cuja chave saiu fica no disco, indecifrável. PRECONDIÇÃO:
    /// D na mão (a seção dos rascunhos do `run`). A recusa de um apagar não para os outros, e a primeira sobe no fim (o molde do KR9).
    private func purgeAgedUncitedDraftKeys(now: Date) throws {
        guard let window = retentionWindowDays() else { return }
        let base = SessionKeyProvider.draftAccountBase
        // o Keychain primeiro, como no recolhimento: uma chave cunhada depois desta listagem nunca é candidata
        let listed = try draftKeychain.accounts(service: SessionUnlock.service)
        let (cited, silent) = try citations(base: base, in: draftFiles)
        guard silent[Self.draftIndexName] == nil else { return }   // o índice sem cabeçalho lido: a regra não roda
        let limit = TimeInterval(window) * 86_400
        var refused: Error?
        for account in Self.uncited(listed, base: base, cited: cited) {
            guard case .created(let created) = draftKeychain.age(service: SessionUnlock.service, account: account),
                  now.timeIntervalSince(created) > limit else { continue }
            do { try draftKeychain.delete(service: SessionUnlock.service, account: account) }
            catch { refused = refused ?? error }
        }
        if let refused { throw refused }
    }

    /// LC-K3-7 — a draftKey antiga (§21.6) morreu quando TODAS as contas dela são `.absent`; `.created` (a migração pendente) ou `.unknown`
    /// (a consulta que não se leu) não decidem nada.
    private func legacyDraftKeyIsGone() -> Bool {
        SessionKeyProvider.legacyAccounts(base: SessionKeyProvider.draftAccountBase).allSatisfy {
            draftKeychain.age(service: SessionUnlock.service, account: $0) == .absent
        }
    }

    /// G4 N-KR1 — o cabeçalho lido no começo da volta pode ser de uma versão que um salvar do MESMO rascunho já trocou (o salvar não tomava
    /// o lock): a chave que a volta consultou é a da versão velha, aposentada, e o arquivo de agora é o novo, com a chave nova viva. Só se
    /// apaga o arquivo que ainda cita a chave decidida; senão ele fica, e a próxima passada o lê de novo. Com a passada dos rascunhos na seção
    /// de D (TASK-67), que todo escritor dos rascunhos também toma, o salvar não corre entre a releitura e o apagar: a releitura fica como defesa.
    private func deleteIfStillCurrent(_ logical: String, id: Data, in fileSystem: any ExpiryFiles) throws {
        guard fileSystem.rotatingHeader(named: logical)?.id == id else { return }
        try fileSystem.delete(named: logical)
    }

    /// A base da conta por gravação (§22.1b): draft.* e drafts.index → a dos rascunhos; o resto (session.state)
    /// → a de metadados. Dono único, lido só aqui — o nome lógico já veio do predicado.
    private static func accountBase(for logicalName: String) -> String {
        (logicalName == draftIndexName || logicalName.hasPrefix("draft.")) ? SessionKeyProvider.draftAccountBase
                                                                            : SessionKeyProvider.metadataAccountBase
    }

    /// O nome lógico do índice dos rascunhos (o `DraftService.indexBlobName`, que este alvo não enxerga).
    private static let draftIndexName = "drafts.index"

    private static func isDraft(_ logicalName: String) -> Bool { logicalName.hasPrefix("draft.") }
}
