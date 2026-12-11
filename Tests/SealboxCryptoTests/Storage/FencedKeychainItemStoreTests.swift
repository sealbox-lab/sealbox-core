import Foundation
import Security
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-35 (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §H.2 — T2, T3, T4 e T16 Keychain):
/// prova `FencedKeychainItemStore` em `add` (com `undo`, `-25300` e `errSecIO`), `update` e `delete` (incluindo AT20).
@Suite("TASK-35 — FencedKeychainItemStore (T2, T3, T4, T16)")
struct FencedKeychainItemStoreTests {
    private let service = "io.sealbox.test.fenced"

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var _value: T
        init(_ value: T) { _value = value }
        var value: T {
            get { lock.withLock { _value } }
            set { lock.withLock { _value = newValue } }
        }
    }

    private final class PausingKeychainItemStore: KeychainItemStore, @unchecked Sendable {
        let inner = InMemoryKeychainItemStore()
        private let lock = NSLock()
        var onAddAfterWrite: ((String) -> Void)?
        var onDeleteOverride: ((String) -> OSStatus?)?
        var onDeleteBefore: ((String) -> Void)?

        func add(_ attributes: [String: Any]) -> OSStatus {
            let status = inner.add(attributes)
            let account = attributes[kSecAttrAccount as String] as? String ?? ""
            let hook = lock.withLock { onAddAfterWrite }
            hook?(account)
            return status
        }

        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
            inner.copyMatching(query, under: context)
        }

        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
            inner.copyMatchingQuiet(query)
        }

        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
            inner.update(query, attributesToUpdate, under: context)
        }

        func delete(_ query: [String: Any]) -> OSStatus {
            let account = query[kSecAttrAccount as String] as? String ?? ""
            let before = lock.withLock { onDeleteBefore }
            before?(account)
            if let override = lock.withLock({ onDeleteOverride })?(account) {
                return override
            }
            return inner.delete(query)
        }
    }

    @Test("T2: add parado durante close/reopen bloqueia vida nova até o undo terminar; depois vida nova grava e fica")
    func t2AddInFlightBlocksNewLifeUntilUndoCompletes() throws {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence(drainLimit: 0.02)
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        let enteredAdd = DispatchSemaphore(value: 0)
        let releaseOld = DispatchSemaphore(value: 0)
        let oldFinished = DispatchSemaphore(value: 0)

        raw.onAddAfterWrite = { account in
            guard account == "conta-t2" else { return }
            enteredAdd.signal()
            _ = releaseOld.wait(timeout: .now() + .seconds(5))
        }

        let oldStatus = Box<OSStatus>(errSecSuccess)
        Thread {
            OperationStamp.isolated(fresh: true) {
                let st = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-t2", data: Data("velho".utf8)))
                oldStatus.value = st
            }
            oldFinished.signal()
        }.start()

        try #require(enteredAdd.wait(timeout: .now() + .seconds(5)) == .success, "controle: escritor velho não entrou no add")

        fence.close()
        fence.drain()
        fence.finishDestroying()
        fence.reopen()

        // Enquanto o velho ainda está na seção, a vida nova é recusada na mesma conta
        OperationStamp.isolated(fresh: true) {
            let stNewBlocked = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-t2", data: Data("novo".utf8)))
            #expect(stNewBlocked == errSecInteractionNotAllowed, "vida nova não pode gravar enquanto seção antiga ainda não desfez")
        }

        raw.onAddAfterWrite = nil
        releaseOld.signal()
        try #require(oldFinished.wait(timeout: .now() + .seconds(5)) == .success, "escritor velho não terminou")

        #expect(oldStatus.value == errSecInteractionNotAllowed, "add velho devia ser recusado após mudança de época")
        let afterUndo = raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "conta-t2"), under: .absent)
        #expect(afterUndo.status == errSecItemNotFound, "undo não apagou o item velho")

        // Agora a vida nova grava e fica
        OperationStamp.isolated(fresh: true) {
            let stNew = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-t2", data: Data("novo".utf8)))
            #expect(stNew == errSecSuccess, "vida nova devia gravar depois do undo")
        }
        let persisted = raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "conta-t2"), under: .absent)
        #expect(persisted.status == errSecSuccess)
        #expect(persisted.result.take() == Data("novo".utf8))
    }

    @Test("T2 (-25300) + T16 contraprova: fase apaga item antes do undo (-25300) libera seção e vida nova grava")
    func t2MissingItemOnUndoCountsAsUndone() throws {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence(drainLimit: 0.02)
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let done = DispatchSemaphore(value: 0)

        raw.onAddAfterWrite = { account in
            guard account == "conta-25300" else { return }
            entered.signal()
            _ = release.wait(timeout: .now() + .seconds(5))
        }

        let status = Box<OSStatus>(errSecSuccess)
        Thread {
            OperationStamp.isolated(fresh: true) {
                status.value = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-25300", data: Data("v".utf8)))
            }
            done.signal()
        }.start()

        try #require(entered.wait(timeout: .now() + .seconds(5)) == .success)
        fence.close()
        fence.drain()
        // Simula Fase A/C apagando o item no Keychain cru antes de o escritor voltar
        let del = raw.inner.delete(SecretItemAttributes.serviceQuery(service: service))
        try #require(del == errSecSuccess)
        fence.finishDestroying()
        fence.reopen()

        raw.onAddAfterWrite = nil
        release.signal()
        try #require(done.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(status.value == errSecInteractionNotAllowed)

        // Como -25300 conta como desfeito, a seção saiu e a vida nova grava
        OperationStamp.isolated(fresh: true) {
            let stNew = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-25300", data: Data("novo".utf8)))
            #expect(stNew == errSecSuccess, "-25300 no undo não pode prender a vida nova")
        }
    }

    @Test("T2: add sem serviço/conta recusa antes de gravar; add duplicado não apaga item existente no undo")
    func t2AddMissingKeysAndDuplicateNoUndo() {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence(drainLimit: 0.02)
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        #expect(store.add([kSecValueData as String: Data([1])]) == errSecInteractionNotAllowed)

        // Grava item existente
        #expect(raw.inner.add(SecretItemAttributes.addWrapped(service: service, account: "dup", data: Data("existente".utf8))) == errSecSuccess)

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let done = DispatchSemaphore(value: 0)
        raw.onAddAfterWrite = { account in
            guard account == "dup" else { return }
            entered.signal()
            _ = release.wait(timeout: .now() + .seconds(5))
        }
        Thread {
            OperationStamp.isolated(fresh: true) {
                _ = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "dup", data: Data("outro".utf8)))
            }
            done.signal()
        }.start()

        #expect(entered.wait(timeout: .now() + .seconds(5)) == .success)
        fence.close()
        fence.drain()
        fence.finishDestroying()
        fence.reopen()
        raw.onAddAfterWrite = nil
        release.signal()
        #expect(done.wait(timeout: .now() + .seconds(5)) == .success)

        // Como add retornou errSecDuplicateItem (created == false), undo NÃO apagou o item existente
        let check = raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "dup"), under: .absent)
        #expect(check.status == errSecSuccess)
        #expect(check.result.take() == Data("existente".utf8))
    }

    @Test("T3: update com carimbo velho recusa com -25308 e preserva item novo")
    func t3StaleUpdatePreservesNewValue() {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence()
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        let oldStamp = OperationStamp.captured()
        fence.close()
        fence.finishDestroying()
        fence.reopen()

        OperationStamp.isolated(fresh: true) {
            #expect(store.add(SecretItemAttributes.addWrapped(service: service, account: "u1", data: Data("novo".utf8))) == errSecSuccess)
        }
        OperationStamp.resuming(oldStamp) {
            let st = store.update(SecretItemAttributes.baseQuery(service: service, account: "u1"),
                                  [kSecValueData as String: Data("velho".utf8)], under: .absent)
            #expect(st == errSecInteractionNotAllowed)
        }
        let check = raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "u1"), under: .absent)
        #expect(check.result.take() == Data("novo".utf8))
    }

    @Test("T4 (inclui AT20): delete velho com porta aberta recusa; com porta fechada ou sem carimbo passa")
    func t4DeleteRulesAndAT20Probe() {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence()
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        let oldStamp = OperationStamp.captured()
        // Porta fechada: delete do item de prova (AT20) passa
        #expect(raw.inner.add(SecretItemAttributes.addWrapped(service: service, account: "probe-at20", data: Data("p".utf8))) == errSecSuccess)
        fence.close()
        OperationStamp.resuming(oldStamp) {
            #expect(store.delete(SecretItemAttributes.baseQuery(service: service, account: "probe-at20")) == errSecSuccess)
        }
        fence.finishDestroying()
        fence.reopen()

        // Vida nova grava no mesmo id
        OperationStamp.isolated(fresh: true) {
            #expect(store.add(SecretItemAttributes.addWrapped(service: service, account: "probe-at20", data: Data("vida-nova".utf8))) == errSecSuccess)
        }
        // Porta aberta + carimbo velho: recusa e preserva material da vida nova
        OperationStamp.resuming(oldStamp) {
            #expect(store.delete(SecretItemAttributes.baseQuery(service: service, account: "probe-at20")) == errSecInteractionNotAllowed)
        }
        #expect(raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "probe-at20"), under: .absent).result.take() == Data("vida-nova".utf8))

        // Sem carimbo (nil): passa (§B.4)
        OperationStamp.resuming(nil) {
            #expect(store.delete(SecretItemAttributes.baseQuery(service: service, account: "probe-at20")) == errSecSuccess)
        }
        #expect(raw.inner.copyMatching(SecretItemAttributes.query(service: service, account: "probe-at20"), under: .absent).status == errSecItemNotFound)
    }

    @Test("T16 (Keychain): undo falhando com errSecIO prende seção e recusa vida nova (Decisão 02(b))")
    func t16FailedUndoHoldsSectionOpen() throws {
        let raw = PausingKeychainItemStore()
        let fence = WriteFence(drainLimit: 0.02)
        let store = FencedKeychainItemStore(inner: raw, fence: fence)

        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let done = DispatchSemaphore(value: 0)

        raw.onAddAfterWrite = { account in
            guard account == "conta-io" else { return }
            entered.signal()
            _ = release.wait(timeout: .now() + .seconds(5))
        }
        raw.onDeleteOverride = { account in
            account == "conta-io" ? errSecIO : nil
        }

        Thread {
            OperationStamp.isolated(fresh: true) {
                _ = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "conta-io", data: Data("v".utf8)))
            }
            done.signal()
        }.start()

        try #require(entered.wait(timeout: .now() + .seconds(5)) == .success)
        fence.close()
        fence.drain()
        fence.finishDestroying()
        fence.reopen()
        raw.onAddAfterWrite = nil
        release.signal()
        try #require(done.wait(timeout: .now() + .seconds(5)) == .success)

        // Seção ficou presa: vida nova é recusada
        OperationStamp.isolated(fresh: true) {
            let stNew = store.add(SecretItemAttributes.addWrapped(service: self.service, account: "outra-conta", data: Data("n".utf8)))
            #expect(stNew == errSecInteractionNotAllowed, "undo falho (errSecIO) deve prender a seção e recusar vida nova")
        }
    }
}
