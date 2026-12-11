import Foundation

/// O store do estado privado de sessão (§19.14): um blob, carregado inteiro e gravado inteiro — a fachada
/// carrega, muta e grava sob o lock da §19.11 (D2.3). `nil` no `load` = nunca gravado (ou apagado).
@_spi(SealboxInternal) public protocol SessionStateStoring: AnyObject {
    /// Há blob PERSISTIDO? Por existência, sem decifrar (parede do boot).
    func hasPersistedData() -> Bool
    /// O contrato do `load()` passa a dizer o que é "ilegível": lança `Failure.corruptedState` do store de sessão, e só ele, quando o
    /// estado não se lê (bytes que o AEAD não abre ou que o codec recusa, ou a marca de recomeço pendente de pé); chave, lock e E/S
    /// sobem como são.
    func load() throws -> SessionState?
    func save(_ state: SessionState) throws
    /// §62.5: SÓ a parte dos convites do arquivo, para o Meu QR emitir com a parte das sessões ilegível. `nil` = nunca gravado (ou apagado).
    /// O contrato do `load()` com duas diferenças: a parte das sessões fica como BYTES, sem decodificar, e a marca de recomeço pendente
    /// NÃO a recusa. Lança `Failure.corruptedState` do store de sessão só quando o arquivo não se lê, a moldura não parseia ou os convites
    /// recusam; chave, lock e E/S sobem como são.
    func loadInvites() throws -> SessionInvitesPart?
    /// §62.5: grava o arquivo a partir da parte dos convites — os convites da parte e os bytes das sessões como foram lidos, sem tocá-los —,
    /// pela mesma gravação atômica e com a mesma chave nova por gravação do `save`.
    func saveInvites(_ part: SessionInvitesPart) throws
    /// O blob inteiro some (§19.7/§19.14). O pânico e o "Apagar identidade" apagam pelo `PanicShredder.shredFiles` (lista a raiz: o `forPanic(stateLast:).shred()` e o `wipeEverything`); este método não tem chamador em produção.
    func wipeAll() throws
    /// A exclusão mútua do estado, sob o lock do App Group (§19.11): o corpo roda com o lock; ocupado ⇒ `AppGroupLockBusy`.
    func withExclusiveLock<T>(_ body: () throws -> T) throws -> T
    /// Aquece a chave que decifra o blob, fora do lock: a primeira leitura do processo pede a SUK.
    func prepareKey() throws
    /// §51 (item 9): a marca do recomeço pendente — o `load()` recusa enquanto ela estiver de pé.
    func markRestartPending() throws
    func clearRestartPending() throws
    func isRestartPending() throws -> Bool
}
