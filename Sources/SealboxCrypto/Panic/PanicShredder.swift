import Foundation
import Security

// §21.1 — o triturador: o núcleo comum do gesto de pânico e do "Apagar identidade". Só apaga; o que vem antes e depois é de
// cada chamador. Nenhuma dependência tem operação de leitura, então ele não decifra nada nem pede biometria (PG1).

/// O que o triturador enxerga do Keychain: apagar um serviço inteiro, ou um item por conta (o marco de commit da identidade, TASK-114).
public protocol ShredderKeychain {
    func deleteService(_ service: String) -> OSStatus
    func deleteItem(service: String, account: String) -> OSStatus
}

/// As preferências do app, apagadas só pela API (`removePersistentDomain`), nunca pelo `.plist` por baixo. Devolve, por
/// domínio, se o passo foi feito.
public protocol ShredderDefaults {
    func clearReporting() -> [String: Bool]
}

/// O que mora fora do contêiner do App Group e o kit não conhece: o app monta isto numa função só (`PanicSurfaces.app`).
public struct PanicSurfaces {
    public let appFiles: [any ShredderFiles]
    public let defaults: (any ShredderDefaults)?
    /// Os serviços do Keychain cujo dono mora no app (hoje o da compra): o kit não enxerga o app.
    public let keychainServices: [String]

    public init(appFiles: [any ShredderFiles], defaults: (any ShredderDefaults)?, keychainServices: [String]) {
        self.appFiles = appFiles
        self.defaults = defaults
        self.keychainServices = keychainServices
    }

    /// A fábrica efêmera: nada do app.
    public static var none: PanicSurfaces { PanicSurfaces(appFiles: [], defaults: nil, keychainServices: []) }
}

/// Um passo do pânico, na ordem em que roda.
public enum PanicStep: Equatable, Sendable {
    /// O bundle (o marco de commit da identidade), antes do lock (TASK-114, U1): sem ele a raiz lê «sem identidade».
    case commitMarker
    case keychain(String)
    /// O bundle de novo, no começo da Fase C.
    case commitMarkerSecondPass
    case keychainSecondPass(String)
    /// A listagem de uma raiz de arquivos, pelo índice: primeiro as do App Group, depois as do app.
    case listing(Int)
    case file(String)
    case defaults(String)
    // os passos do gesto (§21.1, "A sequência do gesto"), que o `PanicGesture` do app acrescenta
    case haltBackup
    case pasteboard
    case lockSession
}

public enum PanicOutcome: Equatable, Sendable {
    case ok
    case ausente
    /// O código do erro, quando há um.
    case falhou(Int?)
    /// Só o apagar remoto do backup: pedido, nunca "apagado".
    case pedido
}

/// O relatório do pânico: nunca vai a disco nem a log (inegociável 5); existe para o resultado do gesto e para os testes.
public struct PanicReport: Equatable, Sendable {
    public struct Entry: Equatable, Sendable {
        public let step: PanicStep
        public let outcome: PanicOutcome
    }

    public private(set) var entries: [Entry] = []

    public init() {}

    public mutating func record(_ step: PanicStep, _ outcome: PanicOutcome) { entries.append(Entry(step: step, outcome: outcome)) }

    /// O primeiro resultado registrado para o passo.
    public func outcome(of step: PanicStep) -> PanicOutcome? { entries.first { $0.step == step }?.outcome }

    /// "Incompleto" = algum passo falhou, menos a `.keychain(S)` que a segunda passada do próprio relatório apagou (§46.2 L1: a Fase C
    /// é a segunda passada da A; só o `.ok` recolhe — o `.ausente` não diz que o item saiu). O marco é um item DENTRO do serviço da
    /// identidade (TASK-114, U1): a falha dele é recolhida pelo `.ok` da segunda passada dele ou do serviço da identidade na C.
    public var isIncomplete: Bool {
        entries.contains { entry in
            guard case .falhou = entry.outcome else { return false }
            if case .keychain(let service) = entry.step, outcome(of: .keychainSecondPass(service)) == .ok { return false }
            if entry.step == .commitMarker, outcome(of: .commitMarkerSecondPass) == .ok { return false }
            if entry.step == .commitMarker || entry.step == .commitMarkerSecondPass,
               outcome(of: .keychainSecondPass(KeychainEnclaveKeyStore.service)) == .ok { return false }
            return true
        }
    }
}

/// O Keychain do triturador: a mesma consulta por serviço do wipe de hoje (`SecretItemAttributes.serviceQuery`), em cada
/// store. O primeiro status fora de sucesso e ausente vence; senão, sucesso se algum apagou; senão, ausente.
public struct KeychainServiceShredder: ShredderKeychain {
    private let stores: [any KeychainItemStore]

    @_spi(SealboxInternal) public init(stores: [any KeychainItemStore]) { self.stores = stores }

    public func deleteService(_ service: String) -> OSStatus {
        delete(SecretItemAttributes.serviceQuery(service: service))
    }

    /// A mesma semântica, sobre a consulta de UMA conta (`SecretItemAttributes.baseQuery`).
    public func deleteItem(service: String, account: String) -> OSStatus {
        delete(SecretItemAttributes.baseQuery(service: service, account: account))
    }

    private func delete(_ query: [String: Any]) -> OSStatus {
        var deleted = false
        for store in stores {
            let status = store.delete(query)
            switch status {
            case errSecSuccess: deleted = true
            case errSecItemNotFound: continue
            default: return status
            }
        }
        return deleted ? errSecSuccess : errSecItemNotFound
    }
}

public struct PanicShredder {
    /// Os serviços do Keychain cujo dono mora no núcleo aberto, a sessão primeiro (num passo só, contatos, rascunhos e estado de sessão
    /// ficam ilegíveis). Os do produto entram por `productServices:`; os do app, pelas superfícies.
    @_spi(SealboxInternal) public static let keychainServices: [String] = [
        SessionUnlock.service,
        KeychainEnclaveKeyStore.service,
    ]

    private let keychain: any ShredderKeychain
    /// A raiz do App Group e o que ela preserva (§27.1): a Fase B a lista primeiro e tira do laço os nomes do `keep`.
    private let appGroup: AppGroupRoot
    /// As outras raízes do grupo (na fábrica efêmera, o dublê dos rascunhos): apagadas inteiras, sem preservação possível.
    private let groupFiles: [any ShredderFiles]
    private let lock: any AppGroupLock
    private let surfaces: PanicSurfaces
    /// Os serviços do Keychain do produto (vault, compartilhado e backup), que o fechado entrega; sem valor-padrão em nenhum `init`.
    private let productServices: [String]
    /// Os nomes da raiz do App Group que a Fase B apaga por último, antes só do `session.lock` (TASK-114, U6), na ordem em que saem: só
    /// o `forPanic(stateLast:)` os preenche, com o `keep` que ele zera (os arquivos do automático e a marca do apagar pendente). Vazio na
    /// fachada e no `standalone`.
    private var deleteLast: [String] = []
    /// AT7-05 (TASK-35): o lock dos rascunhos (D), tomado pelo `shred()` DENTRO do lock do App Group e depois do marco — a ordem de hoje (G por fora,
    /// D por dentro: `ExpiryShredder.run`, o restore do `BackupService`) e o bundle antes de esperar qualquer lock (§21.1). Com ele, o escritor que já
    /// segura D (o export automático gravando um rascunho) termina antes da listagem da Fase B. nil: os rascunhos moram sob o G (ou não há).
    private var draftLock: (any AppGroupLock)?
    /// TASK-35 (§B.2/§D.1): a porta de escrita do grafo, fechada antes do marco em `shred()` e após G em `shredIfUncontended()`. nil no `standalone`.
    private var fence: WriteFence?

    /// O mesmo triturador segurando também o lock dos rascunhos no `shred()` (AT7-05): só a fachada do grafo o pede, com o D dela.
    @_spi(SealboxInternal) public func holdingDrafts(_ draftLock: (any AppGroupLock)?) -> PanicShredder {
        var copy = self
        copy.draftLock = draftLock
        return copy
    }

    /// O triturador do GESTO sobre as mesmas fronteiras e o mesmo lock do processo (G4 r23, X1): com a fachada viva, o gesto espera
    /// quem grava neste processo (a fase 2 de uma rotação), o que o lock próprio do `standalone` não faz; e não preserva nada (o
    /// `keep` vazio: o pânico não deixa marca nem os arquivos do backup automático, §21.3). Os nomes do `keep` saem por último na
    /// Fase B (`deleteLast`, TASK-114, U6), numa ordem fixa, não a da listagem: os outros pelo nome e `stateLast` (o arquivo de estado
    /// do automático, que o motor não sabe nomear) no fim (W6): a morte no meio da Fase B deixa esse estado para o recolhimento da
    /// abertura seguinte, que pede o apagar remoto de novo.
    @_spi(SealboxInternal) public func forPanic(stateLast: String) -> PanicShredder {
        var panic = PanicShredder(keychain: keychain, appGroup: AppGroupRoot(files: appGroup.files, keep: []), groupFiles: groupFiles, lock: lock,
                                  surfaces: surfaces, productServices: productServices, fence: fence)
        panic.deleteLast = appGroup.keep.subtracting([stateLast]).sorted() + (appGroup.keep.contains(stateLast) ? [stateLast] : [])
        panic.draftLock = draftLock   // AT7-05: o gesto segura o mesmo D da fachada
        return panic
    }

    @_spi(SealboxInternal) public init(keychain: any ShredderKeychain, appGroup: AppGroupRoot, groupFiles: [any ShredderFiles], lock: any AppGroupLock,
         surfaces: PanicSurfaces, productServices: [String], fence: WriteFence? = nil) {
        self.keychain = keychain
        self.appGroup = appGroup
        self.groupFiles = groupFiles
        self.lock = lock
        self.surfaces = surfaces
        self.productServices = productServices
        self.fence = fence
    }

    /// O marco de commit da identidade (o bundle) ANTES de esperar o lock (TASK-114, U1): é um item só, e quem o regrava depois
    /// (renomear, rotação, reemissão) só o atualiza (U7). Depois as fases A, B e C, cada passo isolado e relatado. Sob o lock do App
    /// Group quando dá; ocupado, a mesma sequência sem ele (§20.6) — o pânico nunca falha por lock. AT7-05: dentro dele, o lock dos rascunhos, com
    /// a mesma regra (ocupado, as fases sem ele). TASK-35 (§D.1): fecha a porta antes do marco, espera seções abertas depois do marco.
    public func shred() -> PanicReport {
        fence?.close()
        defer { fence?.finishDestroying() }
        var report = PanicReport()
        report.record(.commitMarker, deleteCommitMarker())
        fence?.drain()
        do {
            try lock.withExclusiveLock { phasesHoldingDrafts(into: &report) }
        } catch {
            phasesHoldingDrafts(into: &report)
        }
        return report
    }

    /// As fases sob o lock dos rascunhos quando há um e ele dá; sem ele ou ocupado, as mesmas fases (AT7-05).
    private func phasesHoldingDrafts(into report: inout PanicReport) {
        guard let draftLock else { return phases(into: &report) }
        do {
            try draftLock.withExclusiveLock { phases(into: &report) }
        } catch {
            phases(into: &report)
        }
    }

    /// O triturador do recolhimento do resíduo (TASK-114, U2): as fases A, B e C só com o lock na mão; ocupado, por qualquer causa (outra thread,
    /// outra instância, o sentinela que não abre), `nil` sem tocar o Keychain, os arquivos nem as preferências. Sem o marco antes do lock: o
    /// recolhimento só chega aqui com o bundle ausente, e um bundle que um commit acabou de gravar não se apaga fora do lock.
    /// TASK-35 (§D.1): só fecha a porta depois de adquirir G; ocupado, não fecha nada.
    @_spi(SealboxInternal) public func shredIfUncontended() -> PanicReport? {
        var report = PanicReport()
        do {
            try lock.withExclusiveLock {
                fence?.close()
                defer { fence?.finishDestroying() }
                fence?.drain()
                phases(into: &report)
            }
        } catch {
            return nil
        }
        return report
    }

    private var services: [String] { Self.keychainServices + productServices + surfaces.keychainServices }

    /// A lista sem o serviço da identidade, na mesma ordem: ele sai só no fim da Fase C (TASK-114, U1), e o `rotation.index` dele é a
    /// prova de resíduo até esse último passo.
    private var servicesBeforeIdentity: [String] { services.filter { $0 != KeychainEnclaveKeyStore.service } }

    private func phases(into report: inout PanicReport) {
        deleteServices(servicesBeforeIdentity, as: PanicStep.keychain, into: &report)   // Fase A, sem a identidade
        shredFiles(into: &report)                                                      // Fase B
        report.record(.commitMarkerSecondPass, deleteCommitMarker())                   // Fase C: o marco de novo, a segunda passada
        deleteServices(servicesBeforeIdentity + [KeychainEnclaveKeyStore.service],     // da A e, por último, a identidade
                       as: PanicStep.keychainSecondPass, into: &report)
    }

    private func deleteCommitMarker() -> PanicOutcome {
        Self.outcome(keychain.deleteItem(service: KeychainEnclaveKeyStore.service, account: KeychainEnclaveKeyStore.bundleAccount))
    }

    private func deleteServices(_ list: [String], as step: (String) -> PanicStep, into report: inout PanicReport) {
        for service in list { report.record(step(service), Self.outcome(keychain.deleteService(service))) }
    }

    /// Fase B (TASK-114, U6): primeiro as superfícies do app (o export do `tmp` decifra com a frase; o `vault-mode` identifica o uso),
    /// depois as preferências, depois as raízes do grupo, cujo cifrado a Fase A já deixou sem chave.
    private func shredFiles(into report: inout PanicReport) {
        shredAppFiles(into: &report)
        clearDefaults(into: &report)
        shredGroupRoots(into: &report)
    }

    /// As raízes do app, inteiras. No relatório elas seguem numeradas depois das do grupo (0 o App Group, depois as outras do grupo).
    private func shredAppFiles(into report: inout PanicReport) {
        for (offset, root) in surfaces.appFiles.enumerated() {
            guard let names = list(root, index: 1 + groupFiles.count + offset, into: &report) else { continue }
            for name in names { delete(name, in: root, into: &report) }
        }
    }

    private func clearDefaults(into report: inout PanicReport) {
        for (domain, done) in (surfaces.defaults?.clearReporting() ?? [:]).sorted(by: { $0.key < $1.key }) {
            report.record(.defaults(domain), done ? .ok : .falhou(nil))
        }
    }

    /// As raízes do grupo pela listagem — a do App Group primeiro (o índice 0 do relatório), sem os nomes do `keep`, cujo destino é do
    /// serviço do backup (§27.1), e sem os de `deleteLast`; depois as outras, inteiras —; depois os nomes de `deleteLast` que a MESMA
    /// listagem trouxe, na ordem de `deleteLast` (W6); e os sentinelas dos locks (`session.lock` e `drafts.lock`, TASK-67) de cada uma por último.
    private func shredGroupRoots(into report: inout PanicReport) {
        let sentinels = RealAppGroupFileSystem.lockSentinels
        let roots: [(files: any ShredderFiles, keep: Set<String>, last: Set<String>)] =
            [(appGroup.files, appGroup.keep, Set(deleteLast))] + groupFiles.map { ($0, [], []) }
        var deferred: [(files: any ShredderFiles, name: String)] = []
        var withSentinel: [(files: any ShredderFiles, names: [String])] = []
        for (index, root) in roots.enumerated() {
            guard let names = list(root.files, index: index, into: &report) else { continue }
            for name in names where !sentinels.contains(name) && !root.keep.contains(name) {
                if root.last.contains(name) { deferred.append((root.files, name)) } else { delete(name, in: root.files, into: &report) }
            }
            let present = sentinels.filter { names.contains($0) }
            if !present.isEmpty { withSentinel.append((root.files, present)) }
        }
        for name in deleteLast { for item in deferred where item.name == name { delete(item.name, in: item.files, into: &report) } }
        for root in withSentinel { for sentinel in root.names { delete(sentinel, in: root.files, into: &report) } }
    }

    /// A listagem relatada também no sucesso (R13 N2, TASK-35): sem o `.ok`, o `merge` não teria com que recolher a falha de listagem
    /// da passada anterior.
    private func list(_ root: any ShredderFiles, index: Int, into report: inout PanicReport) -> [String]? {
        do {
            let names = try root.rootFilenames()
            report.record(.listing(index), .ok)
            return names
        } catch {
            report.record(.listing(index), .falhou((error as NSError).code))
            return nil
        }
    }

    private func delete(_ name: String, in root: any ShredderFiles, into report: inout PanicReport) {
        do {
            try root.deleteReporting(name)
            report.record(.file(name), .ok)
        } catch {
            report.record(.file(name), ShredderFileErrors.isMissing(error) ? .ausente : .falhou((error as NSError).code))
        }
    }

    private static func outcome(_ status: OSStatus) -> PanicOutcome {
        switch status {
        case errSecSuccess: .ok
        case errSecItemNotFound: .ausente
        default: .falhou(Int(status))
        }
    }
}

extension PanicReport {
    /// Junta o relatório de outra fase (o gesto acrescenta o do triturador ao seu).
    public mutating func append(_ other: PanicReport) {
        for entry in other.entries { record(entry.step, entry.outcome) }
    }

    /// A passada seguinte do triturador sobre esta (G4 r23, X1): por passo, a falha da passada seguinte vale (o item segue lá); sem
    /// ela, "apagado" se alguma das duas apagou; senão, o da seguinte — menos sobre a falha desta, que só o `.ok` recolhe (F4-04, §46.2 L1:
    /// o `.ausente` não diz que o item saiu, e o relatório ficaria completo com o item talvez lá). Os passos que só esta tem ficam como estão.
    /// R13 N1 (TASK-35): o mesmo `.file(nome)` aparece uma vez por raiz em que o nome existe, então a seguinte vale pelo passo
    /// inteiro: uma falha dela em qualquer raiz vale para todas as entradas do passo aqui, e um `.ok` de outra raiz nunca a cobre.
    /// Pré-condição: a passada seguinte percorre as mesmas raízes e registra `.listing(i)` (`.ok` ou `.falhou`) para cada uma.
    public mutating func merge(laterPass later: PanicReport) {
        var merged: [PanicStep] = []
        for entry in later.entries where !merged.contains(entry.step) {
            merged.append(entry.step)
            let fromLater = later.entries.filter { $0.step == entry.step }
            let here = entries.indices.filter { entries[$0].step == entry.step }
            guard !here.isEmpty else { entries += fromLater; continue }
            if let failure = fromLater.first(where: { if case .falhou = $0.outcome { true } else { false } }) {
                for i in here { entries[i] = failure }
                continue
            }
            let outcome = fromLater.contains { $0.outcome == .ok } ? PanicOutcome.ok : entry.outcome
            // RF-F4-01: numa 2.ª passada sadia, a Fase A apaga o serviço `S` (`.keychain(S) == .ok`) — ou o marco
            // (`.commitMarker == .ok` / `.keychainSecondPass(identity) == .ok`) — antes da Fase C, que só pode responder `.ausente`.
            // Essa prova positiva da 2.ª passada promove `.falhou` para `.ok`; o `.ausente` sozinho segue preservando `.falhou` (F4-04).
            let deletedEarlierInLater: Bool
            switch entry.step {
            case .keychainSecondPass(let service):
                let phaseA = later.entries.filter { $0.step == .keychain(service) }
                deletedEarlierInLater = phaseA.contains { $0.outcome == .ok } && !phaseA.contains { if case .falhou = $0.outcome { true } else { false } }
            case .commitMarkerSecondPass:
                let earlier = later.entries.filter { $0.step == .commitMarker || $0.step == .keychainSecondPass(KeychainEnclaveKeyStore.service) }
                deletedEarlierInLater = earlier.contains { $0.outcome == .ok } && !earlier.contains { if case .falhou = $0.outcome { true } else { false } }
            default:
                deletedEarlierInLater = false
            }
            let promoted: PanicOutcome = (outcome == .ok || deletedEarlierInLater) ? .ok : outcome
            for i in here where entries[i].outcome != .ok {
                if case .falhou = entries[i].outcome {
                    if promoted == .ok {
                        entries[i] = Entry(step: entry.step, outcome: .ok)
                    }
                    continue
                }
                entries[i] = Entry(step: entry.step, outcome: outcome)
            }
        }
    }
}
