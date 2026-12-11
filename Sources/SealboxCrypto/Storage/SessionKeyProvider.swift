import CryptoKit
import Foundation
import Security

/// DONO de uma chave de DADOS de sessão — a metadataKey do grafo (§11) OU a draftKey (§12.7). Desde
/// a chave de sessão (13/06), a chave de dados NÃO tem mais biometria própria: ela é EMBRULHADA por
/// uma `SessionUnlock` (a SUK, `.biometryCurrentSet`). O 1º acesso da sessão pede a SUK (1 biometria,
/// no SEP); todas as chaves de dados que compartilham a MESMA SUK desembrulham sem nova biometria —
/// 1 toque abre contatos E drafts. Cofres/compartilhadas/identidade NÃO compartilham a SUK (têm
/// `.biometryCurrentSet` próprio, cada uso). `lock()` zera o cache DESTA chave E tranca a SUK (`unlock.lock()`): esta chave só reabre com biometria nova. O cache da
/// OUTRA chave de dados que compartilha a SUK segue respondendo até o `lock()` dela; por isso `Sealbox.lockSession()` tranca as duas de uma vez, pelo `lock(_:)` (a SUK antes das chaves, AT111-01; background §13). A chave de dados é ESTÁVEL (reabre entre boots); o item
/// embrulhado guarda `AES-GCM(SUK, chave)` com AAD = account (anti-swap entre metadata/draft).
@_spi(SealboxInternal) public protocol SessionKeyProviding: AnyObject {
    func metadataKey() throws -> SymmetricKey
    func lock()
    // As chaves de dados POR GRAVAÇÃO (crypto-shred por gravação — decisão de projeto, 16/09: "uma chave que muda presa a uma
    // fixa é uma falha"): cada gravação do estado de sessão nasce sob uma chave nova, embrulhada pela SUK num item próprio, e a anterior é apagada
    // na mesma gravação; se o Keychain recusa o apagar, ela segue viva, citada pelo cabeçalho novo, até a próxima abertura da SUK (o M5), a leitura ou a gravação seguinte, que a recolhem (`AppGroupStore.writeRotatingBlob`).
    func dataKey(id: Data) throws -> SymmetricKey?
    func mintDataKey() throws -> (id: Data, key: SymmetricKey)
    func retireDataKey(id: Data) throws
    // TASK-139, C2b: a chave da base só se ela já existe (nil quando não há); a leitura do formato antigo nunca cunha
    func existingMetadataKey() throws -> SymmetricKey?
}
extension SessionKeyProviding {
    /// TASK-139, C2b: o padrão dos dublês de teste é o `metadataKey()` de sempre; o conformador de produção (`SessionKeyProvider`) não cunha.
    @_spi(SealboxInternal) public func existingMetadataKey() throws -> SymmetricKey? {
        try metadataKey()
    }
    @_spi(SealboxInternal) public func dataKey(id: Data) throws -> SymmetricKey? {
        throw SessionKeyProvider.Failure.keychainFailed(errSecUnimplemented)
    }
    @_spi(SealboxInternal) public func mintDataKey() throws -> (id: Data, key: SymmetricKey) {
        throw SessionKeyProvider.Failure.keychainFailed(errSecUnimplemented)
    }
    @_spi(SealboxInternal) public func retireDataKey(id: Data) throws {}
}

@_spi(SealboxInternal) public final class SessionKeyProvider: SessionKeyProviding {
    /// A falha da sessão é uma só, a da SUK (G4 r23, KS1): eram dois tipos gêmeos, e quem pegava um deixava o outro cair no
    /// genérico — o Face ID cancelado na leitura de um blob virava "blob corrompido" (`AppGroupStore.readBlob`).
    @_spi(SealboxInternal) public typealias Failure = SessionUnlock.Failure

    private static let service = SessionUnlock.service
    /// §22.1b — as duas bases de conta, com dono único: o passo de destruição sem SUK (§22.1) decide qual das duas
    /// `ExpiryKeychain` usar a partir do NOME do blob (draft.* e drafts.index → a de rascunhos; o resto → a de metadados),
    /// e usa a MESMA string que o `init` abaixo já usava como default e que o grafo já passava para os rascunhos.
    @_spi(SealboxInternal) public static let metadataAccountBase = "metadata.key"
    @_spi(SealboxInternal) public static let draftAccountBase = "draft.key"

    private let itemStore: any KeychainItemStore
    private let unlock: SessionUnlock
    private let account: String         // "metadata.key" ou "draft.key" (o ANTIGO; o novo é .wrapped)
    private let cache = SessionKeyCache()   // lido e trancado de threads diferentes (§13): sob lock, e a tranca pega

    /// A factory injeta a MESMA `SessionUnlock` nas duas instâncias (metadata + draft) — é o que faz
    /// 1 biometria abrir as duas. §22.10b: sem valor-padrão — o gancho `beforeFetch` da porta é decisão
    /// de quem monta (a forma sem `unlock:` mora só nos alvos de teste, `SealboxCryptoTestSupport`).
    @_spi(SealboxInternal) public init(itemStore: any KeychainItemStore, unlock: SessionUnlock, account: String = SessionKeyProvider.metadataAccountBase) {
        self.itemStore = itemStore
        self.unlock = unlock
        self.account = account
    }

    private var wrappedAccount: String { Self.wrappedAccount(base: account) }

    private static func wrappedAccount(base: String) -> String { base + ".wrapped" }

    /// As contas da chave de sessão ANTIGA de uma base (a de antes das chaves por gravação): o item sem embrulho e o `.wrapped`. Dono único da
    /// montagem — o passo de destruição sem SUK (§22.1) pergunta por elas para saber se a migração dos rascunhos ainda está pendente.
    @_spi(SealboxInternal) public static func legacyAccounts(base: String) -> [String] { [base, wrappedAccount(base: base)] }

    /// TASK-139 (`spec-t139-chave-de-sessao-sem-orfaos.md` §2 item 2) — a conta guarda um embrulho pela SUK: a `<base>.wrapped` ou uma `<base>.rot.<id>`
    /// das duas bases. Dono único do que conta no censo da SUK (`SessionUnlock.dependents`); as contas de sonda e o `atrest.*` não contam.
    @_spi(SealboxInternal) public static func isSessionWrapped(account: String) -> Bool {
        [metadataAccountBase, draftAccountBase].contains { base in
            account == wrappedAccount(base: base) || account.hasPrefix(rotatingAccount(base: base, id: Data()))
        }
    }

    /// TASK-139 (§2 item 3) — o censo da SUK numa função só: algum dos Keychains lista, no serviço da sessão, uma conta que `isSessionWrapped` aceita.
    /// Só por atributos (`ExpiryKeychain.accounts`: sem o segredo, sem Face ID); a listagem que falha lança, nunca vale vazia. O grafo, a forma de teste e
    /// as sondas a chamam; ninguém repete a composição.
    @_spi(SealboxInternal) public static func hasSessionWrapped(in keychains: [any ExpiryKeychain]) throws -> Bool {
        try keychains.contains { try $0.accounts(service: SessionUnlock.service).contains(where: isSessionWrapped) }
    }

    @_spi(SealboxInternal) public func metadataKey() throws -> SymmetricKey {
        let (hit, generation) = cache.lookup()
        if let hit { return hit }
        let suk = try unlock.key()   // 1 biometria/sessão (cacheada na SUK; compartilhada)
        if let key = try existingKey(with: suk) { cache.store(key, from: generation); return key }

        // (3) 1ª vez da VIDA: gera (CSPRNG §14) + embrulha. Dois chamadores frios podem chegar aqui juntos: o `add` do perdedor dá
        //     duplicado, e ele devolve a chave do vencedor, nunca a que gerou (a SUK lança o duplicado, `keychainFailed(errSecDuplicateItem)`: fail-closed, sem releitura).
        var key = SymmetricKey(size: .bits256)
        if try !persistWrapped(key, with: suk) { key = try winnerKey(with: suk) }
        cache.store(key, from: generation); return key
    }

    /// TASK-139, C2b (`spec-t139-chave-de-sessao-sem-orfaos.md` v1.1, §2 item 5) — a chave desta base só se ela já existe: os passos (1) e (2) do
    /// `metadataKey()`, nunca o (3); nil quando não há chave. O leitor do formato antigo (`AppGroupStore.openLegacy`) a usa: a leitura nunca cunha.
    @_spi(SealboxInternal) public func existingMetadataKey() throws -> SymmetricKey? {
        let (hit, generation) = cache.lookup()
        if let hit { return hit }
        let suk = try unlock.key()
        guard let key = try existingKey(with: suk) else { return nil }
        cache.store(key, from: generation); return key
    }

    /// Os passos (1) e (2) do `metadataKey()`, com a SUK já aberta: a chave embrulhada, ou a migração do item antigo; nil quando nenhum dos dois existe.
    private func existingKey(with suk: SymmetricKey) throws -> SymmetricKey? {
        // (1) já embrulhada por esta SUK?
        if let key = try readWrapped(with: suk) { return key }

        // (2) MIGRAÇÃO: item ANTIGO `.biometryCurrentSet` (pré-chave-de-sessão)? re-embrulha 1× e
        //     apaga o antigo — preserva os dados (a MESMA chave continua cifrando o grafo/drafts).
        let (old, oldResult) = itemStore.copyMatching(
            SecretItemAttributes.query(service: Self.service, account: account), under: .absent)
        if old == errSecSuccess {
            guard var oldData = oldResult.take() else { throw Failure.corruptedKey }
            defer { oldData.secureScrub() }   // espelho do VaultStore.material (auditoria B2-c)
            guard oldData.count == 32 else { throw Failure.corruptedKey }   // pós-defer: corrompido morre zerado
            var key = SymmetricKey(data: oldData)
            // Outra operação do app gravou a `.wrapped` primeiro: a dele é a verdade (G4 r29, K2-1) — o antigo sai do mesmo jeito.
            if try !persistWrapped(key, with: suk) { key = try winnerKey(with: suk) }
            let deleted = itemStore.delete(SecretItemAttributes.baseQuery(service: Self.service, account: account))
            guard deleted == errSecSuccess || deleted == errSecItemNotFound else { throw Failure.keychainFailed(deleted) }
            return key
        }
        guard old == errSecItemNotFound else { throw Failure.keychainFailed(old) }
        return nil
    }

    /// A chave embrulhada que já está no Keychain, aberta pela SUK; nil quando ainda não existe (`errSecItemNotFound`).
    private func readWrapped(with suk: SymmetricKey) throws -> SymmetricKey? {
        let (status, result) = itemStore.copyMatching(
            SecretItemAttributes.query(service: Self.service, account: wrappedAccount), under: .absent)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure.keychainFailed(status) }
        guard let blob = result.take() else { throw Failure.corruptedKey }
        return try unwrap(blob, with: suk)
    }

    /// A chave do processo que gravou a `.wrapped` antes (o nosso `add` deu duplicado). Sem ela na releitura, não há o que devolver:
    /// lança o duplicado, sem laço de retentativa.
    private func winnerKey(with suk: SymmetricKey) throws -> SymmetricKey {
        guard let key = try readWrapped(with: suk) else { throw Failure.keychainFailed(errSecDuplicateItem) }
        return key
    }

    // MARK: - as chaves de dados por gravação (crypto-shred por gravação, 16/09)

    /// A conta de uma chave por gravação: `<account>.rot.<id em hex>`, no MESMO service da SUK (o wipe do service as leva junto).
    /// A AAD do embrulho é a própria conta (anti-swap entre ids).
    @_spi(SealboxInternal) public static func rotatingAccount(base: String, id: Data) -> String {
        base + ".rot." + id.map { String(format: "%02x", $0) }.joined()
    }

    /// A chave de uma gravação, pelo id do cabeçalho do blob; nil quando o item não existe (apagado, ou id adulterado). Lida do
    /// Keychain a cada chamada — outra operação do app pode ter gravado (e trocado a chave) desde a última leitura. Delega à `dataKeyRead`
    /// (TASK-113, §6.1): o embrulho que não abre segue lançando `corruptedKey`, como antes.
    @_spi(SealboxInternal) public func dataKey(id: Data) throws -> SymmetricKey? {
        switch try dataKeyRead(id: id) {
        case .key(let key): return key
        case .absent: return nil
        case .undecipherable: throw Failure.corruptedKey
        }
    }

    /// TASK-113 (§6.1) — o que a leitura da chave de uma gravação achou: a chave; o item ausente (`errSecItemNotFound`, e só ele); ou o embrulho que
    /// não abre com a SUK já devolvida (sinal positivo e permanente: o embrulho só o app grava e a SUK de antes não volta, E4).
    @_spi(SealboxInternal) public enum DataKeyRead {
        case key(SymmetricKey)
        case absent
        case undecipherable
    }

    /// O único corpo da leitura da chave de uma gravação. A SUK primeiro: a malformada ou a travada lança o erro dela, nunca vira `.undecipherable`
    /// (o `catch` envolve só o desembrulho); o status que não é sucesso nem ausente lança `keychainFailed`. Fora do `SessionKeyProviding`: só o
    /// `DraftService` a chama (a varredura dos rascunhos), sobre o tipo concreto.
    @_spi(SealboxInternal) public func dataKeyRead(id: Data) throws -> DataKeyRead {
        let itemAccount = Self.rotatingAccount(base: account, id: id)
        let suk = try unlock.key()   // a SUK primeiro: travada, o erro é dela (não "item ausente")
        let (status, result) = itemStore.copyMatching(SecretItemAttributes.query(service: Self.service, account: itemAccount), under: .absent)
        if status == errSecItemNotFound { return .absent }
        guard status == errSecSuccess, let blob = result.take() else { throw Failure.keychainFailed(status) }
        do { return .key(try unwrap(blob, aad: itemAccount, with: suk)) } catch { return .undecipherable }
    }

    /// Uma chave nova (CSPRNG §14) com id próprio, gravada embrulhada pela SUK antes de o blob existir — uma queda entre os dois deixa
    /// um item órfão; se o temporário da gravação atômica ficou inteiro, ele o abre, e o recolhimento (`ExpiryShredder.collectUncitedKeys`) o apaga
    /// no começo da próxima gravação (o gancho `beforeRotatingWrite` do `AppGroupStore`, que o grafo liga ao store de metadados e ao dos rascunhos) e, na base
    /// de metadados e na dos rascunhos (esta na seção do lock dos rascunhos), a cada abertura da SUK (o `run` do `beforeFetch`).
    @_spi(SealboxInternal) public func mintDataKey() throws -> (id: Data, key: SymmetricKey) {
        let id = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        let key = SymmetricKey(size: .bits256)
        let itemAccount = Self.rotatingAccount(base: account, id: id)
        var raw = key.withUnsafeBytes { Data($0) }
        defer { raw.secureScrub() }
        let combined = try unlock.wrap(raw, aad: itemAccount)
        let add = itemStore.add(SecretItemAttributes.addWrapped(service: Self.service, account: itemAccount, data: combined))
        guard add == errSecSuccess else { throw Failure.keychainFailed(add) }
        return (id, key)
    }

    /// Apaga o item da chave de uma gravação — a versão antiga do blob deixa de ter chave viva. Ausente = já apagado; outro status
    /// lança (G4 r23, KS2): quem chama decide, e a chave segue citada no cabeçalho até sair.
    @_spi(SealboxInternal) public func retireDataKey(id: Data) throws {
        let status = itemStore.delete(SecretItemAttributes.baseQuery(service: Self.service, account: Self.rotatingAccount(base: account, id: id)))
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.keychainFailed(status) }
    }

    private func unwrap(_ blob: Data, with suk: SymmetricKey) throws -> SymmetricKey {
        try unwrap(blob, aad: account, with: suk)
    }

    /// O `blob` é o embrulho (cifrado pela SUK): não é segredo em claro, e quem o lê do Keychain não o zera — o segredo é o `plain`,
    /// zerado aqui (e o buffer do embrulho, como todo bloco, sai zerado pelo alocador, `ZeroingAllocator`).
    private func unwrap(_ blob: Data, aad: String, with suk: SymmetricKey) throws -> SymmetricKey {
        do {
            var plain = try unlock.unwrap(blob, aad: aad, using: suk)   // o dono do embrulho é a SUK (11/07); a já aberta, sem pedir de novo
            defer { plain.secureScrub() }
            guard plain.count == 32 else { throw Failure.corruptedKey }
            return SymmetricKey(data: plain)
        } catch { throw Failure.corruptedKey }   // tamper / SUK errada / forma inválida
    }

    /// Só `add`, nunca apaga (o `delete` levava a chave que outra operação do app acabou de gravar, e o grafo gravado sob ela virava
    /// `corruptedBlob` — G4 r29, K2-1). `true` = gravou; `false` = a conta já existia (outra operação do app gravou primeiro).
    private func persistWrapped(_ key: SymmetricKey, with suk: SymmetricKey) throws -> Bool {
        var raw = key.withUnsafeBytes { Data($0) }
        defer { raw.secureScrub() }
        let combined = try unlock.wrap(raw, aad: account, using: suk)
        let add = itemStore.add(SecretItemAttributes.addWrapped(
            service: Self.service, account: wrappedAccount, data: combined))
        if add == errSecDuplicateItem { return false }
        guard add == errSecSuccess else { throw Failure.keychainFailed(add) }
        return true
    }

    /// A chave de metadados já está aberta neste processo (sem pedir biometria para saber): o que os pontos de acerto da tabela de
    /// sessão conferem antes de ler o estado (§19.18.5), para nunca disparar um Face ID fora de hora.
    @_spi(SealboxInternal) public var isUnlocked: Bool { cache.isFilled }

    /// TASK-129: a SUK compartilhada está no cache (não esta chave de dados): o que o trancar do Compor confere antes de gravar o rascunho, sem buscar a SUK.
    @_spi(SealboxInternal) public var isSessionUnlockCached: Bool { unlock.isCached }

    /// Aquece SÓ a SUK (a busca que pode pedir Face ID), sem tocar a chave de dados nem a `.wrapped`: quem vai gravar sob um lock (o dos rascunhos)
    /// a busca antes dele, porque o `beforeFetch` recusa buscar a SUK com o lock na mão. O `metadataKey()` não serve: numa base de rascunhos ele cunha a `.wrapped`.
    @_spi(SealboxInternal) public func warmUnlock() throws { _ = try unlock.key() }

    /// TASK-136: o mesmo aquecimento, com a SUK lida sob o contexto do ato (`Sealbox.unlockSessionAndDecrypt`): é a leitura que pede o
    /// Face ID e avalia o contexto. Não guarda o contexto: ele só atravessa a chamada.
    @_spi(SealboxInternal) public func warmUnlock(context: borrowing AuthGrant) throws { _ = try unlock.key(context: context) }

    /// §13: zera o cache desta chave E a SUK compartilhada — é isso que faz a re-leitura seguinte
    /// re-pedir biometria. `Sealbox.lockSession()` tranca as duas instâncias de uma vez (`lock(_:)`, abaixo);
    /// a chave de dados, sozinha, reabre estável.
    @_spi(SealboxInternal) public func lock() { Self.lock([self]) }

    /// AT111-01 (TASK-35): o ponto único do trancar. Toda SUK sai do cache ANTES de qualquer chave de dados. A leitura que começa depois de a chave sair
    /// já não acha a SUK de antes; a que começou antes é barrada pela geração. E nenhuma limpeza da SUK, neste trancar, vem depois da de uma chave.
    /// O que isso garante, e só isso: ao fim do `lock(_:)`, nenhuma das chaves PASSADAS segue no cache com a SUK fria — nem a que estava lá antes dele,
    /// nem a que uma leitura começada antes da limpeza daquela chave guardaria. Não vale no meio (entre a limpeza da SUK e a da chave, a chave está no
    /// cache sem a SUK), nem para a chave que não foi passada (depois do `lock()` de uma instância só, a outra segue no cache com a SUK fria); com dois
    /// trancares intercalados, vale ao fim do último. E a leitura com o rosto aprovado depois da limpeza da SUK abre a SUK de novo, e também a chave se
    /// começou depois da limpeza dela: a sessão reabre no meio do trancar, as duas quentes (é o AT67-02, que segue aberto).
    /// `Sealbox.lockSession()` passa as duas juntas; duas chamadas a `lock()` limpam a SUK de novo entre as chaves. Medido no pacote 1130-213224, com a
    /// fachada trancando uma chave por vez: a chave de metadados fica no cache com a SUK fria (o caso `.metadata` do `SessionLockWindowFacadeTests`).
    /// A medida é de Debug, pelo `SessionKeyCache.afterClear`, que não existe no Release.
    @_spi(SealboxInternal) public static func lock(_ providers: [SessionKeyProvider]) {
        providers.forEach { $0.unlock.lock() }
        providers.forEach { $0.cache.clear() }
    }

    /// CRYPTO-SHREDDING (N35 "apagar tudo" dos drafts; só a draftKey o chama: `DraftService`):
    /// apaga o item EMBRULHADO desta chave — o blob cifrado por ela vira lixo indecifrável (NIST
    /// 800-88). NÃO toca a SUK (a outra chave de dados segue na mesma sessão). O próximo acesso
    /// REGENERA uma chave nova (conteúdo novo nasce limpo; o antigo ficou para trás, ilegível).
    /// O item antigo (pré-embrulho) sai junto: sem ele, o ramo da migração do `metadataKey` o re-embrulharia e devolveria a chave
    /// triturada (G4 r23, KS2).
    @_spi(SealboxInternal) public func shred() throws {
        // o antigo primeiro (G0155, auditoria 19/10): a recusa dele deixa a `.wrapped` e a chave inteiras; na ordem inversa sobrava só o antigo,
        // e a migração que não consegue apagá-lo derrubava a abertura da chave
        for target in [account, wrappedAccount] {
            let status = itemStore.delete(SecretItemAttributes.baseQuery(service: Self.service, account: target))
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.keychainFailed(status) }
        }
        cache.clear()   // e uma leitura em curso não devolve a chave triturada ao cache
    }
}
