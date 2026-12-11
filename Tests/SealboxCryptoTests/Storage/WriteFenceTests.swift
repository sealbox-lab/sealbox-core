import Foundation
import Testing
@_spi(SealboxInternal) @testable import SealboxCrypto

@Suite("T1 — WriteFence e OperationStamp (U1, §B.2–§B.4, §C.1, §D.2)")
struct WriteFenceTests {

    private enum SampleError: Error, Equatable {
        case boom
    }

    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var events: [String] = []
        private var refused = false

        func append(_ event: String) {
            lock.withLock { events.append(event) }
        }

        func markRefused() {
            lock.withLock { refused = true }
        }

        var snapshot: [String] {
            lock.withLock { events }
        }

        var wasRefused: Bool {
            lock.withLock { refused }
        }
    }

    @Test("T1: close + drain respeita o limite, undo roda antes da saída e vida nova só entra depois")
    func closeDrainUndoBeforeLeaveBlocksNewLife() throws {
        let fence = WriteFence(drainLimit: 0.04)
        let enteredBody = DispatchSemaphore(value: 0)
        let releaseBody = DispatchSemaphore(value: 0)
        let enteredUndo = DispatchSemaphore(value: 0)
        let releaseUndo = DispatchSemaphore(value: 0)
        let writerFinished = DispatchSemaphore(value: 0)
        let recorder = Recorder()

        let oldStamp = OperationStamp.captured()
        Thread {
            let outcome = fence.creating(
                stamp: oldStamp,
                body: {
                    recorder.append("old.body")
                    enteredBody.signal()
                    releaseBody.waitOrRecord("soltura do body antigo")
                    return 42
                },
                undo: {
                    recorder.append("old.undo")
                    enteredUndo.signal()
                    releaseUndo.waitOrRecord("soltura do undo antigo")
                    return true
                }
            )
            if case .refused = outcome { recorder.markRefused() }
            writerFinished.signal()
        }.start()

        try enteredBody.waitOrFail("entrada no body antigo")

        // Destruição fecha a porta e drena até o limite curto (sem travar)
        fence.close()
        #expect(!fence.isOpen)
        let drainDone = DispatchSemaphore(value: 0)
        Thread {
            fence.drain()
            drainDone.signal()
        }.start()
        try drainDone.waitOrFail("drain precisa voltar no limite sem travar", prazo: 10)
        fence.finishDestroying()
        fence.reopen()
        #expect(fence.isOpen)

        // Vida nova com carimbo fresco é recusada enquanto a seção antiga ainda está no body
        let newStamp = OperationStamp.captured()
        var newBodyRan = false
        let whileInBody = fence.creating(
            stamp: newStamp,
            body: { newBodyRan = true; return 1 },
            undo: { true }
        )
        if case .refused = whileInBody {} else { Issue.record("vida nova devia ser recusada com seção antiga no body") }
        #expect(!newBodyRan)

        // Solta o body antigo → entra no undo (ainda contada!)
        releaseBody.signal()
        try enteredUndo.waitOrFail("entrada no undo antigo")

        // Durante o undo, vida nova continua recusada
        let whileInUndo = fence.creating(
            stamp: newStamp,
            body: { newBodyRan = true; return 2 },
            undo: { true }
        )
        if case .refused = whileInUndo {} else { Issue.record("vida nova devia ser recusada durante o undo") }
        #expect(!newBodyRan)

        // Solta o undo → seção antiga sai → vida nova entra e conclui
        releaseUndo.signal()
        try writerFinished.waitOrFail("saída do escritor antigo")
        #expect(recorder.wasRefused)

        let afterUndo = fence.creating(
            stamp: newStamp,
            body: {
                recorder.append("new.body")
                return 99
            },
            undo: { true }
        )
        if case .completed(let value) = afterUndo {
            #expect(value == 99)
        } else {
            Issue.record("vida nova devia passar depois que o undo saiu")
        }
        #expect(recorder.snapshot == ["old.body", "old.undo", "new.body"])
    }

    @Test("T1: undo falho (decisão 02(b)) mantém a seção presa e bloqueia vida nova")
    func failedUndoKeepsSectionPinned() {
        let fence = WriteFence(drainLimit: 0.02)
        let oldStamp = OperationStamp.captured()

        let outcome = fence.creating(
            stamp: oldStamp,
            body: {
                fence.close()
                fence.finishDestroying()
                fence.reopen()
                return "criado"
            },
            undo: { false }
        )
        if case .refused = outcome {} else { Issue.record("devia recusar quando a época mudou") }

        let newStamp = OperationStamp.captured()
        var ran = false
        let next = fence.creating(
            stamp: newStamp,
            body: { ran = true; return "novo" },
            undo: { true }
        )
        if case .refused = next {} else { Issue.record("seção presa por undo falho deve recusar vida nova") }
        #expect(!ran)
    }

    @Test("T1: created == false não chama undo e libera a seção")
    func notCreatedSkipsUndo() {
        let fence = WriteFence(drainLimit: 0.02)
        var undoCalled = false
        let outcome = fence.creating(
            stamp: OperationStamp.captured(),
            body: {
                fence.close()
                fence.finishDestroying()
                fence.reopen()
                return false
            },
            created: { $0 },
            undo: { undoCalled = true; return true }
        )
        if case .refused = outcome {} else { Issue.record("devia recusar na mudança de época") }
        #expect(!undoCalled)

        let after = fence.creating(stamp: OperationStamp.captured(), body: { true }, undo: { true })
        if case .completed(let ok) = after { #expect(ok) } else { Issue.record("vida nova devia passar") }
    }

    @Test("T1: undoOnThrow chama undo quando body lança e a época mudou")
    func undoOnThrowRunsWhenEpochChanged() throws {
        let fence = WriteFence(drainLimit: 0.02)
        var undoCalled = false
        let outcome = try fence.creating(
            stamp: OperationStamp.captured(),
            undoOnThrow: true,
            body: { () throws(SampleError) -> Int in
                fence.close()
                fence.finishDestroying()
                fence.reopen()
                throw SampleError.boom
            },
            undo: { undoCalled = true; return true }
        )
        if case .refused = outcome {} else { Issue.record("devia recusar quando a época mudou") }
        #expect(undoCalled)
    }

    @Test("T1: updating recusa se fechada, carimbo velho ou época mudou no meio")
    func updatingRules() {
        let fence = WriteFence(drainLimit: 0.02)
        let oldStamp = OperationStamp.captured()

        let duringClose = fence.updating(stamp: oldStamp) {
            fence.close()
            fence.finishDestroying()
            fence.reopen()
            return 1
        }
        if case .refused = duringClose {} else { Issue.record("updating durante fechamento devia recusar") }

        var ran = false
        let stale = fence.updating(stamp: oldStamp) {
            ran = true
            return 2
        }
        if case .refused = stale {} else { Issue.record("updating com carimbo velho devia recusar") }
        #expect(!ran)
    }

    @Test("T1: deleting passa fechada e sem carimbo, recusa carimbo velho aberta, e segura vida nova se atravessar reopen")
    func deletingRules() throws {
        let fence = WriteFence(drainLimit: 0.02)
        let oldStamp = OperationStamp.captured()
        fence.close()

        // Fechada: passa mesmo com carimbo velho
        let whileClosed = fence.deleting(stamp: oldStamp) { 10 }
        if case .completed(let v) = whileClosed { #expect(v == 10) } else { Issue.record("delete com porta fechada devia passar") }

        fence.finishDestroying()
        fence.reopen()

        // Aberta com carimbo velho: recusa
        let staleOpen = fence.deleting(stamp: oldStamp) { 20 }
        if case .refused = staleOpen {} else { Issue.record("delete com carimbo velho e porta aberta devia recusar") }

        // Aberta sem carimbo: passa
        let nilStamp = fence.deleting(stamp: nil) { 30 }
        if case .completed(let v) = nilStamp { #expect(v == 30) } else { Issue.record("delete sem carimbo devia passar") }

        // Delete que atravessa reopen segura gravação nova até sair
        fence.close()
        let inDelete = DispatchSemaphore(value: 0)
        let releaseDelete = DispatchSemaphore(value: 0)
        let deleteDone = DispatchSemaphore(value: 0)
        Thread {
            _ = fence.deleting(stamp: nil) {
                inDelete.signal()
                releaseDelete.waitOrRecord("soltura do delete antigo")
            }
            deleteDone.signal()
        }.start()
        try inDelete.waitOrFail("entrada no delete antigo")
        fence.finishDestroying()
        fence.reopen()

        let blocked = fence.creating(stamp: OperationStamp.captured(), body: { 1 }, undo: { true })
        if case .refused = blocked {} else { Issue.record("gravação nova devia ser recusada com delete antigo em voo") }

        releaseDelete.signal()
        try deleteDone.waitOrFail("saída do delete antigo")

        let allowed = fence.creating(stamp: OperationStamp.captured(), body: { 2 }, undo: { true })
        if case .completed(let v) = allowed { #expect(v == 2) } else { Issue.record("gravação nova devia passar após saída do delete") }
    }

    @Test("T1: reopen exige destroyers == 0 e tick() devolve valor já somado")
    func reopenRequiresZeroDestroyersAndTickIncrements() {
        let before = OperationStamp.capture()
        let ticked = OperationStamp.tick()
        #expect(ticked > before)
        #expect(OperationStamp.capture() >= ticked)

        let fence = WriteFence(drainLimit: 0.02)
        fence.close()
        fence.close()
        fence.finishDestroying()
        fence.reopen()
        #expect(!fence.isOpen, "não pode reabrir com destroyers == 1")

        fence.finishDestroying()
        fence.reopen()
        #expect(fence.isOpen)
    }

    @Test("T1: readmit exige identidade do objeto, única destruição e validade para .continuing")
    func readmitIdentityAndConditions() {
        let fence = WriteFence(drainLimit: 0.02)

        // 1. Readmit .continuing válido com objeto isolado
        let outer = OperationStamp.captured()
        OperationStamp.resuming(outer) {
            OperationStamp.isolated(fresh: false) {
                let isolated = OperationStamp.current
                #expect(isolated != nil)
                #expect(isolated !== outer)
                fence.close()
                fence.finishDestroying()
                fence.reopen()
                #expect(!fence.admits(isolated))
                fence.readmit(.continuing)
                #expect(fence.admits(isolated))
            }
            // Carimbo externo continua velho!
            #expect(!fence.admits(outer))
        }

        // 2. Carimbo com mesmo número mas OUTRO objeto não é readmitido
        let stampA = OperationStamp.captured()
        let stampB = OperationStamp(number: stampA.number)
        OperationStamp.resuming(stampA) {
            fence.close()
            fence.finishDestroying()
            fence.reopen()
        }
        OperationStamp.resuming(stampB) {
            fence.readmit(.continuing)
            #expect(!fence.admits(stampB), "outro objeto com mesmo número não pode ser readmitido")
        }

        // 3. .continuing recusa carimbo que já era inválido no close; .ownMark admite
        let stale = OperationStamp(number: 0)
        OperationStamp.resuming(stale) {
            fence.close()
            fence.finishDestroying()
            fence.reopen()
            fence.readmit(.continuing)
            #expect(!fence.admits(stale), ".continuing exige que o carimbo valesse no close")
        }
        OperationStamp.resuming(stale) {
            fence.close()
            fence.finishDestroying()
            fence.reopen()
            fence.readmit(.ownMark)
            #expect(fence.admits(stale), ".ownMark dispensa validade prévia")
        }

        // 4. Segunda destruição substitui lastClose e impede readmissão da primeira
        let first = OperationStamp.captured()
        let second = OperationStamp.captured()
        OperationStamp.resuming(first) {
            fence.close()
            OperationStamp.resuming(second) {
                fence.close()
                fence.finishDestroying()
            }
            fence.finishDestroying()
            fence.reopen()
            fence.readmit(.ownMark)
            #expect(!fence.admits(first), "2.ª destruição deve invalidar readmissão da 1.ª")
        }
    }

    @Test("T1: OperationStamp enter/leave aninha preservando o de fora e isolated(fresh:) cria novo")
    func operationStampNestingAndIsolation() {
        #expect(OperationStamp.current == nil)
        let t1 = OperationStamp.enter()
        let s1 = OperationStamp.current
        #expect(s1 != nil)

        let t2 = OperationStamp.enter()
        #expect(OperationStamp.current === s1, "enter aninhado deve reutilizar o carimbo de fora")
        OperationStamp.leave(t2)
        #expect(OperationStamp.current === s1, "leave interno não remove o carimbo externo")

        _ = OperationStamp.tick()
        OperationStamp.isolated(fresh: false) {
            let isoSame = OperationStamp.current
            #expect(isoSame !== s1)
            #expect(isoSame?.number == s1?.number)
        }
        OperationStamp.isolated(fresh: true) {
            let isoFresh = OperationStamp.current
            #expect(isoFresh !== s1)
            #expect((isoFresh?.number ?? 0) > (s1?.number ?? 0))
        }
        #expect(OperationStamp.current === s1)

        OperationStamp.leave(t1)
        #expect(OperationStamp.current == nil)
    }
}
