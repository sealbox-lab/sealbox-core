import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Synchronization

/// O livro dos testes: vê cada ato abrir e fechar pelo número de série. Não recebe contexto nem passe.
@_spi(TestSupport) public protocol AuthObserving: AnyObject, Sendable {
    func opened(_ serial: UInt64, reason: String?)
    func closed(_ serial: UInt64)
}

/// De onde vem a autorização do ato. Copiável e Sendable porque NÃO carrega contexto: é só a escolha.
@_spi(SealboxInternal) public struct AuthOrigin: Sendable {
    fileprivate enum Kind: Sendable { case system, absent, counted(any AuthObserving) }
    fileprivate let kind: Kind
    fileprivate init(kind: Kind) { self.kind = kind }
    /// Produção: um `LAContext` do sistema por ato.
    public static let system = AuthOrigin(kind: .system)
    /// Sem contexto: o corpo recebe o passe ausente.
    public static let absent = AuthOrigin(kind: .absent)
    /// Testes: passe presente, com número de série e SEM `LAContext`; o livro vê o ato abrir e fechar.
    @_spi(TestSupport) public static func counted(by observer: any AuthObserving) -> AuthOrigin { AuthOrigin(kind: .counted(observer)) }
}

/// MS:67 requisito 1 (TASK-133; ordem do dono de 18/11: o ciclo de vida do contexto de autenticação num ponto só, SRP): o único lugar do kit
/// que cria um `LAContext`, fixa o tempo de reuso em zero, o põe a serviço do ato e o invalida na saída, por qualquer caminho (o retorno e o
/// erro: o `defer`).
/// TASK-134 (o passe não guardável): o ato não recebe o contexto, recebe um `AuthGrant` emprestado, que não se copia nem se guarda (quem
/// impede é o compilador), e a origem (`AuthOrigin`) diz de onde a autorização vem. Tudo o que toca `LAContext` neste arquivo é `private` ou
/// `fileprivate` (a forma final, desde a U6: a ponte e a API velha saíram; quem prova é o `verify naocompila`).
/// O reuso: «The default value is `0`, meaning that Touch ID authentication isn’t reused» (developer.apple.com,
/// `LAContext.touchIDAuthenticationAllowableReuseDuration`); a linha explícita tira a dependência do padrão.
/// O número de série sai de um contador atômico do processo: não é segredo nem identificador persistido; existe para o dublê dos testes
/// distinguir um ato do outro sem ver o contexto.
@_spi(SealboxInternal) public enum AuthContextScope {
    private static let counter = Atomic<UInt64>(0)

    /// O ato sob a origem `origin`, com o `reason` da caixa do Face ID. SEM origem padrão: quem abre um ato escreve de onde ele vem.
    public static func run<T>(_ origin: AuthOrigin, reason: String? = nil,
                              _ body: (borrowing AuthGrant) throws -> T) rethrows -> T {
        switch origin.kind {
        case .system: return try scoped(makeSystemAuthContext(reason), observer: nil, reason: reason, body)
        case .absent:
            let grant = AuthGrant(raw: nil, serial: nil)
            return try body(grant)
        case .counted(let observer): return try scoped(nil, observer: observer, reason: reason, body)
        }
    }

    /// O ciclo de vida de um ato. O passe nasce numa constante, nunca como temporário na chamada do corpo (a forma `body(AuthGrant(…))`
    /// derruba o compilador em `-O`).
    private static func scoped<T>(_ made: LAContext?, observer: (any AuthObserving)?, reason: String?,
                                  _ body: (borrowing AuthGrant) throws -> T) rethrows -> T {
        let serial = counter.add(1, ordering: .relaxed).newValue
        made?.touchIDAuthenticationAllowableReuseDuration = 0
        observer?.opened(serial, reason: reason)
        defer { made?.invalidate(); observer?.closed(serial) }
        let grant = AuthGrant(raw: made, serial: serial)
        return try body(grant)
    }

    /// A consulta quieta: o contexto quieto nasce, serve a UMA consulta e morre aqui. Só o adaptador do Keychain, neste arquivo, a chama.
    fileprivate static func quietConsult(_ consult: (LAContext) -> OSStatus) -> OSStatus { quietly(makeQuietAuthContext(), consult) }

    private static func quietly(_ made: LAContext, _ consult: (LAContext) -> OSStatus) -> OSStatus {
        made.touchIDAuthenticationAllowableReuseDuration = 0
        defer { made.invalidate() }
        return consult(made)
    }

    /// O contexto de produção dos atos: um `LAContext` novo, com o `localizedReason` quando o ato leva um.
    private static func makeSystemAuthContext(_ reason: String?) -> LAContext {
        let context = LAContext()
        if let reason { context.localizedReason = reason }
        return context
    }

    /// O contexto de produção da consulta quieta: um `LAContext` novo que não permite interação (nunca a folha do Face ID).
    private static func makeQuietAuthContext() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    // MARK: As sondas internas de teste (visíveis por `@testable`): nenhuma recebe nem devolve contexto.

    #if DEBUG
    /// O que a sonda do ciclo de vida anota: o reuso escrito (nasce em -1, que nenhum código de produção escreve) e os `invalidate()`.
    /// RF-F1-04: cercado sob `#if DEBUG` (com `LifecycleProbe`, `lifecycleForTest` e `quietLifecycleForTest`) para que o binário Release
    /// não contenha a subclasse de `LAContext` que suprime `super.invalidate()`.
    final class LifecycleCount {
        private(set) var reuse: Double = -1
        private(set) var invalidations = 0
        init() {}
        fileprivate func set(_ value: Double) { reuse = value }
        fileprivate func invalidated() { invalidations += 1 }
    }

    /// Um `LAContext` só alocado: o reuso e o `invalidate()` escrevem no contador, sem falar com o sistema.
    private final class LifecycleProbe: LAContext {
        let count: LifecycleCount
        init(_ count: LifecycleCount) {
            self.count = count
            super.init()
        }
        override var touchIDAuthenticationAllowableReuseDuration: TimeInterval {
            get { count.reuse }
            set { count.set(newValue) }
        }
        override func invalidate() { count.invalidated() }
    }

    /// O MESMO `scoped` da produção, sobre a sonda: o corpo do teste é repassado, como o `run` faz (sem fecho próprio em volta).
    static func lifecycleForTest<T>(_ count: LifecycleCount, _ body: (borrowing AuthGrant) throws -> T) rethrows -> T {
        try scoped(LifecycleProbe(count), observer: nil, reason: nil, body)
    }

    /// O MESMO `quietly` da produção, sobre a sonda.
    static func quietLifecycleForTest(_ count: LifecycleCount, _ consult: () -> OSStatus) -> OSStatus {
        quietly(LifecycleProbe(count)) { _ in consult() }
    }
    #endif

    /// A peça: o contexto do sistema leva o motivo.
    static func systemReasonForTest(_ reason: String?) -> String {
        let context = makeSystemAuthContext(reason)
        defer { context.invalidate() }
        return context.localizedReason
    }

    /// A peça: o contexto quieto não permite interação.
    static func quietSettingForTest() -> Bool {
        let context = makeQuietAuthContext()
        defer { context.invalidate() }
        return context.interactionNotAllowed
    }

    /// A fiação: o `run(.system)` de produção entrega passe com contexto.
    static func systemGrantCarriesContextForTest() -> Bool { run(.system) { grant in grant.rawContext() != nil } }

    /// A fiação: o passe da origem `origin` carrega contexto? (a ausente e a contada: não).
    static func grantCarriesContextForTest(_ origin: AuthOrigin) -> Bool { run(origin) { grant in grant.rawContext() != nil } }

    /// A fiação: a consulta quieta composta (o único caminho do adaptador até o contexto quieto) usa o contexto quieto.
    static func quietConsultSettingForTest() -> Bool {
        var seen = false
        _ = quietConsult { context in
            seen = context.interactionNotAllowed
            return errSecSuccess
        }
        return seen
    }

    /// A fiação do motivo: o `run(.system, reason:)` de produção põe o `reason` no contexto do passe (o texto da caixa do Face ID). Devolve só o
    /// texto (O3 da F7 da U4: a peça `systemReasonForTest` não prende a composição).
    static func systemReasonThroughRunForTest(_ reason: String) -> String? {
        run(.system, reason: reason) { grant in grant.rawContext()?.localizedReason }
    }
}

/// O passe. Não copiável: só existe emprestado, dentro do corpo do ato. Não tem operação.
@_spi(SealboxInternal) public struct AuthGrant: ~Copyable {
    // Guardadas `private`, lidas por método/calculada: o tipo não-copiável não expõe propriedade guardada (TASK-109)
    // nem propriedade calculada que devolva contexto (TASK-133).
    private let _raw: LAContext?
    private let _serial: UInt64?
    fileprivate func rawContext() -> LAContext? { _raw }
    /// O número de série do ato; `nil` = passe ausente.
    public var serial: UInt64? { _serial }
    fileprivate init(raw: LAContext?, serial: UInt64?) {
        _raw = raw
        _serial = serial
    }
    public static var absent: AuthGrant { AuthGrant(raw: nil, serial: nil) }
    public var isPresent: Bool { serial != nil }
}

/// TASK-134 (U2): o adaptador mora neste arquivo porque é ele quem entrega o contexto do passe à Apple (lê-o por `fileprivate`); o
/// protocolo `KeychainItemStore` segue em `KeychainItemStore.swift`.
/// O `SecItem*` REAL — 4 linhas e a existência quieta (§55.4.1, ~8), zero lógica (conferível por leitura; é exatamente o que não
/// roda no runner de sim). **Registro de exercício (condição 2, 10/06):** não-testável no
/// runner SPM (-34018, probe F3.0); exercitado ORGANICAMENTE no app da Fase 5 (que roda no
/// sim com Keychain real); FORMALIZADO na Fase 7 (device, §8.2).
@_spi(SealboxInternal) public struct SystemKeychainItemStore: KeychainItemStore {
    /// O grupo de acesso EXPLÍCITO (fix device 06/07 — F6.2→F7 manifestado): confiar no default
    /// "primeiro grupo do entitlement" FALHOU no device ("Chave ausente"); o sim nunca mostrou porque não impõe separação (P2b). Este
    /// adaptador é o PONTO ÚNICO do processo: injeta `kSecAttrAccessGroup` em toda escrita E
    /// consulta (Apple: itens compartilhados nomeiam o grupo). `nil` = comportamento antigo
    /// (testes/dublês não mudam).
    private let accessGroup: String?

    @_spi(SealboxInternal) public init(accessGroup: String? = nil) {
        self.accessGroup = accessGroup
    }

    func scoped(_ dict: [String: Any]) -> [String: Any] {
        guard let accessGroup, dict[kSecAttrAccessGroup as String] == nil else { return dict }
        var d = dict; d[kSecAttrAccessGroup as String] = accessGroup; return d
    }

    @_spi(SealboxInternal) public func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(scoped(attributes) as CFDictionary, nil)
    }
    /// TASK-134: o contexto do passe entra DEPOIS do `scoped`, no dicionário já com o grupo de acesso.
    @_spi(SealboxInternal) public func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        var scopedQuery = scoped(query)
        if let raw = context.rawContext() { scopedQuery[kSecUseAuthenticationContext as String] = raw }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(scopedQuery as CFDictionary, &result)
        return (status, KeychainResult(result))
    }
    /// §55.4.1 — o contexto quieto vive só nesta consulta (nenhum parâmetro, MS:67 requisito 1: o ponto único `AuthContextScope` o cria e o descarta): sem interação, a consulta de atributos (`returnData: false`) de item com controle de
    /// acesso volta -25308 em vez de pedir Face ID. A saída é descartada, como no `copyMatching`; só o status sai. É a forma da sonda (T22 `m3.*`).
    @_spi(SealboxInternal) public func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
        let scopedQuery = scoped(query)
        return AuthContextScope.quietConsult { quiet in
            var quietQuery = scopedQuery
            quietQuery[kSecUseAuthenticationContext as String] = quiet
            var discarded: CFTypeRef?
            return SecItemCopyMatching(quietQuery as CFDictionary, &discarded)
        }
    }
    @_spi(SealboxInternal) public func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
        var scopedQuery = scoped(query)
        if let raw = context.rawContext() { scopedQuery[kSecUseAuthenticationContext as String] = raw }
        return SecItemUpdate(scopedQuery as CFDictionary, attributesToUpdate as CFDictionary)
    }
    @_spi(SealboxInternal) public func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(scoped(query) as CFDictionary)
    }
}

/// TASK-134 (U3): a fábrica mora neste arquivo porque é ela quem entrega o contexto do passe ao Secure Enclave (lê-o por `fileprivate`); o
/// protocolo `OperationKeyMaterialFactory` segue em `OperationKeyMaterialFactory.swift`.
/// A fábrica REAL: chaves no Secure Enclave, SEMPRE com o AC do dono único — o default da API é
/// PROIBIDO (§7 regra (a); era a armadilha silenciosa que a leitura do .swiftinterface expôs).
/// NÃO-testável no runner de sim (criar chave SEP com AC biométrico = LA -1020, probe F3.0):
/// conferível por leitura (1:1 com o CryptoKit) e exercitada no device (Fase 7).
@_spi(SealboxInternal) public struct EnclaveOperationKeyFactory: OperationKeyMaterialFactory {
    // Espelho do init() sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init() {}

    @_spi(SealboxInternal) public func makeKemClassic() throws -> (publicKey: P256.KeyAgreement.PublicKey, blob: Data) {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: SealboxAccessControl.enclaveKey().ref)
        return (key.publicKey, key.dataRepresentation)
    }
    @_spi(SealboxInternal) public func makeSignQuantumHardware() throws -> (publicKey: MLDSA65.PublicKey, blob: Data) {
        let key = try SecureEnclave.MLDSA65.PrivateKey(
            accessControl: SealboxAccessControl.enclaveKey().ref)
        return (key.publicKey, key.dataRepresentation)
    }
    @_spi(SealboxInternal) public func makeKemQuantumHW() throws -> (publicKey: MLKEM768.PublicKey, blob: Data) {
        let key = try SecureEnclave.MLKEM768.PrivateKey(
            accessControl: SealboxAccessControl.enclaveKey().ref)
        return (key.publicKey, key.dataRepresentation)
    }

    /// LANÇA = a etapa de leitura (reconstruir a chave do Enclave sob o contexto do passe); `.failure` = a etapa de abertura (o `open` do HPKE).
    @_spi(SealboxInternal) public func kemClassicOpen(blob: Data, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: context.rawContext())
        return Result { try HPKEDHDecryption(privateKey: key).open(request) }
    }
    @_spi(SealboxInternal) public func decapsulateQuantumHW(blob: Data, encapsulated: Data, context: borrowing AuthGrant) throws -> SymmetricKey {
        try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blob, authenticationContext: context.rawContext()).decapsulate(encapsulated)
    }
    /// Sem contexto: o único chamador (a assinatura de mensagem do modo Hardware) nunca passou um.
    @_spi(SealboxInternal) public func signQuantumHardware(blob: Data) throws -> any Signing {
        MLDSA65EnclaveMessageSigning(privateKey: try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: nil))
    }
}
