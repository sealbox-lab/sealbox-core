@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation
import Security

/// Keychain dublê que encaminha tudo a outro e roda um gancho ANTES de cada leitura de uma conta (sem reentrar: o que o gancho
/// fizer, mesmo lendo a mesma conta, não o dispara de novo). O export do backup lê primeiro a raiz: o gancho ali muda o bundle a
/// cada tentativa (§20.13b item 6). `failWith` faz a leitura da conta devolver aquele status, sem o item: é como chega um
/// segredo `.biometryCurrentSet` com o Face ID cancelado ou o app em segundo plano (o status exato no aparelho é do gate
/// G-face-id, §19.18.9b).
@_spi(TestSupport) public final class ReadHookKeychainItemStore: KeychainItemStore {
    public let inner: any KeychainItemStore
    /// `var`: o teste que só conhece a conta depois de gravar (a `rot.<id>` do estado de sessão, §51 T2d) a aponta depois.
    public var account: String
    /// Roda antes de toda leitura COM DADO da conta. A consulta quieta de existência (`copyMatchingQuiet`) NÃO o dispara (decisão de 10/11 19:00, «sobre o RED da U2»): o boot e o `open()` a fazem na `queue`, e um gancho que prende a
    /// leitura da K a prenderia (o `finishes { close }` do `AutoBackupHaltDuringExportR26Tests` penduraria). A quieta tem o contador próprio, `quietReads`.
    public var onRead: (() -> Void)?
    public var failWith: OSStatus?
    /// Roda antes de todo apagar, com a conta apagada (qualquer conta): quem precisa da ORDEM entre o apagar de uma chave e outra
    /// mudança (a §22.8: a chave do rascunho morre antes do arquivo) confere o outro lado no instante do apagar.
    public var onDelete: ((String) -> Void)?
    /// O status que o apagar DESTA conta devolve, sem apagar: o Keychain que recusa (o burn sem sinal, G4 r23 KR9).
    public var failDeleteWith: OSStatus?
    /// O próximo `add` de conta com este prefixo devolve `errSecIO` sem gravar, e volta a `nil`: a queda injetada (§39.8) — o molde do
    /// `failAdd(accountPrefix:)` do `ObservingItemStore`, para os mundos da fachada, do backup e do triturador.
    public var failAddPrefix: String?
    /// A próxima ESCRITA (`add` ou `update`) de conta com este prefixo devolve `errSecIO` sem gravar, e volta a `nil`: a rotação parada antes do
    /// bundle (§39.8). Desde a TASK-114 (U7) a rotação, o renomear e a reemissão gravam o bundle por `update` (`updatePublic`); o `failAddPrefix`
    /// sozinho não os para mais.
    public var failWritePrefix: String?
    /// O próximo `delete` de conta com este prefixo devolve `errSecIO` sem apagar, e volta a `nil`: o molde do `failAddPrefix` para o
    /// apagar de UMA conta entre várias (a primeira retida de uma purga que recusa, G4 r25).
    public var failDeletePrefixOnce: String?
    /// O próximo `delete` cuja consulta tem este `kSecAttrService` e NENHUMA conta (a consulta de serviço, `SecretItemAttributes.serviceQuery`) devolve
    /// `errSecIO` sem apagar, e volta a `nil`: o `deleteService` da identidade que recusa uma vez (TASK-114, U2, árbitro (m)).
    public var failDeleteServiceOnce: String?
    /// O mesmo, SEMPRE (não volta a `nil`): o Keychain que recusa o apagar do serviço a cada tentativa, inclusive na segunda passada do triturador
    /// (TASK-114, U3, árbitro (c): o E5).
    public var failDeleteService: String?
    /// TASK-139 (spec v1.1 §5) — a listagem do serviço (a consulta sem conta com `kSecMatchLimitAll`, `SecretItemAttributes.serviceListQuery`) devolve este
    /// status, sem resultado: o censo da SUK que não se lê (T4). `nil`, o padrão: encaminha ao de dentro.
    public var failListWith: OSStatus?
    /// TASK-139 (spec v1.1 §5) — a consulta quieta da conta vigiada devolve este status em vez de seguir o `failWith`: o ramo (a′), a leitura diz
    /// «ausente» e a quieta diz «presente» (T7, o (d) da U0 da TASK-119). `nil`, o padrão: a quieta segue o `failWith`, como antes.
    public var quietWith: OSStatus?
    private var inHook = false
    private let quietLock = NSLock()
    private var _quietReads = 0
    /// §55.7.1 (Q5) — quantas consultas quietas a conta vigiada recebeu: a regra do gancho (55.7.4) para os caminhos que só a existência percorre (o `onRead` não dispara nelas).
    public var quietReads: Int { quietLock.withLock { _quietReads } }

    public init(inner: any KeychainItemStore, account: String) {
        self.inner = inner
        self.account = account
    }

    public func add(_ attributes: [String: Any]) -> OSStatus {
        if let failAddPrefix, (attributes[kSecAttrAccount as String] as? String)?.hasPrefix(failAddPrefix) == true {
            self.failAddPrefix = nil
            return errSecIO
        }
        if failsWrite(attributes) { return errSecIO }
        return inner.add(attributes)
    }
    public func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
        if failsWrite(query) { return errSecIO }
        return inner.update(query, attributesToUpdate, under: context)
    }
    /// O `failWritePrefix` casou a conta: desarma e responde que a escrita falha.
    private func failsWrite(_ query: [String: Any]) -> Bool {
        guard let failWritePrefix, (query[kSecAttrAccount as String] as? String)?.hasPrefix(failWritePrefix) == true else { return false }
        self.failWritePrefix = nil
        return true
    }
    public func delete(_ query: [String: Any]) -> OSStatus {
        if let deleted = query[kSecAttrAccount as String] as? String { onDelete?(deleted) }
        if let failDeleteWith, (query[kSecAttrAccount as String] as? String) == account { return failDeleteWith }
        if let failDeletePrefixOnce, (query[kSecAttrAccount as String] as? String)?.hasPrefix(failDeletePrefixOnce) == true {
            self.failDeletePrefixOnce = nil
            return errSecIO
        }
        if let failDeleteServiceOnce, query[kSecAttrAccount as String] == nil,
           (query[kSecAttrService as String] as? String) == failDeleteServiceOnce {
            self.failDeleteServiceOnce = nil
            return errSecIO
        }
        if let failDeleteService, query[kSecAttrAccount as String] == nil,
           (query[kSecAttrService as String] as? String) == failDeleteService {
            return errSecIO
        }
        return inner.delete(query)
    }
    public func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        if let failListWith, query[kSecAttrAccount as String] == nil,
           (query[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String) { return (failListWith, KeychainResult(nil)) }
        guard (query[kSecAttrAccount as String] as? String) == account else { return inner.copyMatching(query, under: context) }
        runReadHook()
        if let failWith { return (failWith, KeychainResult(nil)) }
        return inner.copyMatching(query, under: context)
    }
    /// §55.7.1 (Q5) — a existência quieta segue a leitura no `failWith` (o item que lê -25300 segue existindo no de dentro) e é contada em `quietReads`; NÃO dispara o `onRead` (decisão de 10/11 19:00: só a leitura com dado o dispara).
    public func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
        guard (query[kSecAttrAccount as String] as? String) == account else { return inner.copyMatchingQuiet(query) }
        quietLock.withLock { _quietReads += 1 }
        if let quietWith { return quietWith }
        if let failWith { return failWith }
        return inner.copyMatchingQuiet(query)
    }
    private func runReadHook() {
        if !inHook, let hook = onRead {
            inHook = true
            hook()
            inHook = false
        }
    }
}
