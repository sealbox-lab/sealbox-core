import Foundation

/// Porta de escrita do grafo (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §B.2–§B.4 e §D.2, TASK-35):
/// fecha antes do primeiro apagar de cada destruição, espera seções abertas até o limite,
/// só reabre no `lockSession` e impede que escritores começados antes da destruição gravem
/// ou desfaçam dados sobre a identidade nova.
///
/// Toda mudança de estado ocorre sob a `NSCondition` própria; nenhuma E/S nem `undo` roda com
/// a condição na mão (§B.2, §11.3).
@_spi(SealboxInternal) public final class WriteFence: @unchecked Sendable {
    /// Motivo da readmissão logo após o `lockSession` da própria destruição (§D.2).
    @_spi(SealboxInternal) public enum ReadmitKind: Sendable {
        /// Criar ou restaurar após `collectResidueBeforeCommit`: exige que o carimbo valesse no `close()`.
        case continuing
        /// `wipeEverything`: dispensa a validade prévia para gravar ou remover apenas a própria marca `wipe.pending`.
        case ownMark
    }

    /// Resultado de uma seção curta na porta: concluída (com o valor do corpo) ou recusada.
    @_spi(SealboxInternal) public enum SectionOutcome<T> {
        case completed(T)
        case refused
    }

    private struct CloseRecord {
        let stamp: OperationStamp
        let wasValid: Bool
        let wasSoleDestroyer: Bool
    }

    /// Limite padrão de espera do `drain()`: os 150 ms do `ReentrantLockingFileSystem.waitLimit` (Decisão 03(a)).
    @_spi(SealboxInternal) public static let defaultDrainLimit: TimeInterval = ReentrantLockingFileSystem.waitLimit

    private let drainLimit: TimeInterval
    private let condition = NSCondition()

    private var isOpenState: Bool = true
    private var destroyers: Int = 0
    private var validFromState: UInt64 = 0
    private var epoch: UInt64 = 0
    private var inFlight: [UInt64: Int] = [:]
    private var lastClose: CloseRecord?

    @_spi(SealboxInternal) public init(drainLimit: TimeInterval = WriteFence.defaultDrainLimit) {
        self.drainLimit = drainLimit
    }

    private func withCondition<T>(_ body: () -> T) -> T {
        condition.lock()
        defer { condition.unlock() }
        return body()
    }

    /// Estado atual da porta (leitura segura sob a condição, para diagnósticos e testes).
    @_spi(SealboxInternal) public var isOpen: Bool {
        withCondition { isOpenState }
    }

    /// Menor número de carimbo aceito pela porta (leitura segura sob a condição).
    @_spi(SealboxInternal) public var validFrom: UInt64 {
        withCondition { validFromState }
    }

    /// Quantas destruições estão em curso neste instante.
    @_spi(SealboxInternal) public var activeDestroyers: Int {
        withCondition { destroyers }
    }

    /// Fecha a porta sem espera e sem E/S (§B.2): soma 1 a `destroyers`, grava `lastClose`, fecha e sobe a época.
    @_spi(SealboxInternal) public func close() {
        let stamp = OperationStamp.current
        withCondition {
            let wasSole = (destroyers == 0)
            let wasValid = admitsLocked(stamp)
            destroyers += 1
            lastClose = stamp.map { CloseRecord(stamp: $0, wasValid: wasValid, wasSoleDestroyer: wasSole) }
            isOpenState = false
            epoch &+= 1
        }
    }

    /// Espera saírem as seções abertas de épocas anteriores, até `drainLimit` (§B.2).
    /// Não lança nem decide: ao voltar, a destruição segue.
    @_spi(SealboxInternal) public func drain() {
        withCondition {
            let targetEpoch = epoch
            let deadline = Date(timeIntervalSinceNow: drainLimit)
            while hasSectionsBeforeLocked(targetEpoch) {
                if !condition.wait(until: deadline) {
                    break
                }
            }
        }
    }

    /// Encerra uma destruição em curso (§B.2). Não reabre a porta.
    @_spi(SealboxInternal) public func finishDestroying() {
        withCondition {
            if destroyers > 0 {
                destroyers -= 1
            }
        }
    }

    /// Reabre a porta quando fechada e sem nenhuma destruição em curso (§B.2, Decisão 10).
    /// Sobe a época, define `validFrom = OperationStamp.tick()` e abre.
    @_spi(SealboxInternal) public func reopen() {
        withCondition {
            guard !isOpenState, destroyers == 0 else { return }
            epoch &+= 1
            validFromState = OperationStamp.tick()
            isOpenState = true
        }
    }

    /// Readmite apenas o objeto de carimbo isolado da própria destruição logo após o `lockSession` (§D.2).
    @_spi(SealboxInternal) public func readmit(_ kind: ReadmitKind) {
        guard let current = OperationStamp.current else { return }
        withCondition {
            guard isOpenState, let record = lastClose else { return }
            guard record.stamp === current else { return }
            guard record.wasSoleDestroyer else { return }
            if kind == .continuing && !record.wasValid { return }
            lastClose = nil
            current.updateNumber(validFromState)
        }
    }

    /// Confere se a porta está aberta e o carimbo atende a `validFrom` (§B.2, Decisão 06(c)).
    @_spi(SealboxInternal) public func admits(_ stamp: OperationStamp?) -> Bool {
        withCondition { admitsLocked(stamp) }
    }

    /// Seção curta de criação (`add` no Keychain ou escrita de arquivo, §B.2–§B.3):
    /// 1. Entrada atômica exige `admits(stamp)` e zero seções antigas;
    /// 2. Roda `body` fora da condição;
    /// 3. Saída atômica confere a época e sai num passo só;
    /// 4. Se a época mudou, continua contada enquanto roda `undo` fora da condição;
    ///    só sai da conta se `undo` devolver `true` (sucesso ou já ausente; Decisão 02(b)).
    @_spi(SealboxInternal) public func creating<T, E: Error>(
        stamp: OperationStamp?,
        undoOnThrow: Bool = false,
        body: () throws(E) -> T,
        created: (T) -> Bool = { _ in true },
        undo: () -> Bool
    ) throws(E) -> SectionOutcome<T> {
        guard let enteredEpoch: UInt64 = withCondition({
            guard admitsLocked(stamp), !hasOlderSectionsLocked() else { return nil }
            let e = epoch
            inFlight[e, default: 0] += 1
            return e
        }) else {
            return .refused
        }

        let result: Result<T, E>
        do {
            result = .success(try body())
        } catch {
            result = .failure(error)
        }

        let sameEpoch: Bool = withCondition {
            if epoch == enteredEpoch {
                leaveLocked(enteredEpoch)
                return true
            }
            // Época mudou: continua contada em `inFlight[enteredEpoch]` durante o `undo`.
            return false
        }
        if sameEpoch {
            switch result {
            case .success(let value): return .completed(value)
            case .failure(let error): throw error
            }
        }

        let needsUndo: Bool
        switch result {
        case .success(let value): needsUndo = created(value)
        case .failure: needsUndo = undoOnThrow
        }

        let undone = needsUndo ? undo() : true
        if undone {
            withCondition { leaveLocked(enteredEpoch) }
        }
        return .refused
    }

    /// Seção curta de atualização (`update` no Keychain, §B.2): sem `undo`; se a época mudou, devolve `.refused`.
    @_spi(SealboxInternal) public func updating<T, E: Error>(
        stamp: OperationStamp?,
        _ body: () throws(E) -> T
    ) throws(E) -> SectionOutcome<T> {
        guard let enteredEpoch: UInt64 = withCondition({
            guard admitsLocked(stamp), !hasOlderSectionsLocked() else { return nil }
            let e = epoch
            inFlight[e, default: 0] += 1
            return e
        }) else {
            return .refused
        }

        let result: Result<T, E>
        do {
            result = .success(try body())
        } catch {
            result = .failure(error)
        }

        let sameEpoch: Bool = withCondition {
            let same = (epoch == enteredEpoch)
            leaveLocked(enteredEpoch)
            return same
        }

        guard sameEpoch else { return .refused }
        switch result {
        case .success(let value): return .completed(value)
        case .failure(let error): throw error
        }
    }

    /// Seção curta de remoção (`delete` comum no Keychain ou contêiner, §B.4):
    /// - porta aberta com carimbo antigo: recusado;
    /// - porta fechada ou sem carimbo: passa;
    /// - conta como seção sem `undo` (se atravessar a reabertura, segura gravações novas até sair).
    @_spi(SealboxInternal) public func deleting<T, E: Error>(
        stamp: OperationStamp?,
        _ body: () throws(E) -> T
    ) throws(E) -> SectionOutcome<T> {
        guard let enteredEpoch: UInt64 = withCondition({
            if isOpenState, let stamp, stamp.number < validFromState {
                return nil
            }
            let e = epoch
            inFlight[e, default: 0] += 1
            return e
        }) else {
            return .refused
        }

        defer {
            withCondition { leaveLocked(enteredEpoch) }
        }
        return .completed(try body())
    }

    // MARK: - Auxiliares sob `condition`

    private func admitsLocked(_ stamp: OperationStamp?) -> Bool {
        isOpenState && (stamp?.number ?? 0) >= validFromState
    }

    private func hasOlderSectionsLocked() -> Bool {
        inFlight.contains { $0.key != epoch && $0.value > 0 }
    }

    private func hasSectionsBeforeLocked(_ targetEpoch: UInt64) -> Bool {
        inFlight.contains { $0.key < targetEpoch && $0.value > 0 }
    }

    private func leaveLocked(_ enteredEpoch: UInt64) {
        guard let count = inFlight[enteredEpoch] else { return }
        if count <= 1 {
            inFlight.removeValue(forKey: enteredEpoch)
        } else {
            inFlight[enteredEpoch] = count - 1
        }
        condition.broadcast()
    }
}
