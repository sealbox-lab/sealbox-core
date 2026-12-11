@_spi(TestSupport) import SealboxCrypto
import Foundation
import Security

/// §55.7.1 (Q2), §55.7.2 — o gate do Face ID do dublê do Keychain (`InMemoryKeychainItemStore.faceIDGate`, opt-in): em vez de CONTAR avaliações (o R55-1 passava hoje com a contagem certa na ordem errada), registra, em
/// ordem, um evento por operação sobre item COM controle de acesso (`guarded`) e por consulta quieta, com o número de série do passe que a operação levou (TASK-134: o ato, sem ver o contexto), se ela AVALIA o contexto e se PEDE Face ID. Assim o teste
/// prende o INSTANTE: o 1º evento com pedido é a leitura que avalia, e os seguintes encontram o MESMO contexto já avaliado.
/// As regras são as que a A8 e a T22 mediram num iPhone (SPEC-55, 55.1): a leitura com dado pede se não há contexto (T22 `m1.suk`) ou se o contexto ainda não foi avaliado, e então o AVALIA (P-a, A8 a1); sob um contexto
/// já avaliado não pede (A8 a2); atributos sem `UISkip` e sem contexto pedem (P-b); o `update` sem contexto pede (P-d) e com o avaliado não (P-f); `add` e `delete` não pedem (M2, P-e) e a consulta quieta nunca pede (M3).
/// `userApproves == true` entrega e marca o contexto como avaliado; `false` devolve `errSecUserCanceled` e não entrega nada (o caminho do atacante, R55-11).
/// NÃO medidos, escolhas do dublê: o `errSecUserCanceled`; o `update` sob um contexto NÃO avaliado (tratado como pedido, a leitura conservadora); a consulta de atributos COM contexto (não pede, como a D1 de hoje);
/// TASK-134 (§3.10): o livro é o conjunto dos números de série já avaliados. Passe ausente pede a cada leitura; passe presente pede uma vez por número de série. O passe não sobrevive ao ato (quem impede é o
/// compilador), e por isso não há mais o ramo do «contexto descartado»: depois do ato só se lê com outro passe, que tem outro número, ou sem passe.
/// Não registra a listagem sem `UISkip` (segue só no `wouldPrompt`) nem o `delete` de serviço: nenhum item da §55 os mede. O dublê chama o gate SOB o lock dele; o gate tem o lock próprio e nunca chama de volta.
@_spi(TestSupport) public final class FaceIDGate: @unchecked Sendable {
    public enum Kind: Equatable, Sendable { case read, update, attributes, quiet, add, delete }

    /// Um evento: a operação, o item, o número de série do passe da operação (`nil` se o passe era ausente), se a operação o AVALIOU, se PEDIU Face ID e o status que o dublê devolveu.
    public struct Event: Equatable, Sendable {
        public let kind: Kind
        public let service: String
        public let account: String
        public let serial: UInt64?
        public let evaluates: Bool
        public let prompt: Bool
        public let status: OSStatus
    }

    private let lock = NSLock()
    private var _userApproves: Bool
    private var _events: [Event] = []
    /// Os números de série já avaliados (o contador do ponto único nunca repete um número no processo).
    private var evaluated: Set<UInt64> = []

    public init(userApproves: Bool) { _userApproves = userApproves }

    /// O usuário aprova o Face ID que o código pede? Mutável: o R55-6 cancela e depois aprova no mesmo mundo.
    public var userApproves: Bool {
        get { lock.withLock { _userApproves } }
        set { lock.withLock { _userApproves = newValue } }
    }
    /// Os eventos, em ordem. Os testes filtram por serviço (a K, a identidade, o cofre) e aquecem a SUK antes de medir.
    public var events: [Event] { lock.withLock { _events } }
    /// Quantos eventos pediram Face ID.
    public var prompts: Int { lock.withLock { _events.filter(\.prompt).count } }

    /// A leitura com dado, o `update` e a consulta de atributos de item `guarded`: decide se PEDE e registra. Devolve o status que a operação deve ter: sucesso, ou `errSecUserCanceled` se pediu e o usuário não aprovou.
    func touch(_ kind: Kind, service: String, account: String, serial: UInt64?) -> OSStatus {
        lock.withLock {
            let known = serial.map { evaluated.contains($0) } ?? false
            let prompt = kind == .attributes ? serial == nil : !known
            let approved = prompt && _userApproves
            if approved, let serial { evaluated.insert(serial) }
            let status = prompt && !_userApproves ? errSecUserCanceled : errSecSuccess
            _events.append(Event(kind: kind, service: service, account: account, serial: serial,
                                 evaluates: approved && serial != nil, prompt: prompt, status: status))
            return status
        }
    }

    /// O `add` e o `delete` de item `guarded` e a consulta quieta: nunca pedem; registra com o status que o dublê já decidiu.
    func note(_ kind: Kind, service: String, account: String, status: OSStatus) {
        lock.withLock {
            _events.append(Event(kind: kind, service: service, account: account, serial: nil, evaluates: false, prompt: false, status: status))
        }
    }
}


/// O livro dos atos (TASK-134, §3.10): o `AuthObserving` dos testes. Anota, em ordem, cada ato que a origem `.counted(by:)` abre (com o motivo da caixa do Face ID) e fecha, pelo número de série do passe; não recebe
/// contexto nem passe. Mora aqui, ao lado do gate: o teste cruza o número de série do livro com o `serial` dos eventos do gate.
@_spi(TestSupport) public final class AuthBook: AuthObserving, @unchecked Sendable {
    public enum Entry: Equatable, Sendable { case opened(UInt64, String?), closed(UInt64) }
    private let lock = NSLock()
    private var written: [Entry] = []

    public init() {}

    /// As entradas, em ordem.
    public var entries: [Entry] { lock.withLock { written } }
    /// Os números de série dos atos abertos, na ordem em que nasceram.
    public var openedSerials: [UInt64] {
        entries.compactMap { if case .opened(let serial, _) = $0 { serial } else { nil } }
    }
    /// Os números de série dos atos fechados, na ordem em que fecharam.
    public var closedSerials: [UInt64] {
        entries.compactMap { if case .closed(let serial) = $0 { serial } else { nil } }
    }
    /// Os motivos dos atos abertos, na ordem.
    public var reasons: [String?] {
        entries.compactMap { if case .opened(_, let reason) = $0 { .some(reason) } else { nil } }
    }
    /// Quantas vezes o ato de número `serial` fechou (o ponto único fecha uma vez, na saída do ato).
    public func closes(of serial: UInt64) -> Int { closedSerials.filter { $0 == serial }.count }
    /// Todo ato aberto fechou, uma vez só, e nenhum fechou sem ter aberto.
    public var everyOpenedIsClosed: Bool { openedSerials.sorted() == closedSerials.sorted() && Set(openedSerials).count == openedSerials.count }
    /// Esquece o que já foi anotado: o teste que mede um ato começa daqui.
    public func reset() { lock.withLock { written.removeAll() } }

    public func opened(_ serial: UInt64, reason: String?) { lock.withLock { written.append(.opened(serial, reason)) } }
    public func closed(_ serial: UInt64) { lock.withLock { written.append(.closed(serial)) } }
}
