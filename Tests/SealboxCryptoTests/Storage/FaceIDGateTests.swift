import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §55.7.1 (Q2) e §55.7.2 (B3) — o `faceIDGate` do dublê do Keychain PRENDE O MOMENTO do Face ID: em vez de contar avaliações (o R55-1 «contava» e passava hoje, 55.7.3), registra, em
/// ordem, um evento por operação sobre item COM controle de acesso (`guarded`) e por consulta quieta, com o número de série do passe da operação (TASK-134: o ato; `nil` = passe ausente), se a operação AVALIA o ato e se
/// PEDE Face ID. As regras são as que a A8 e a T22 mediram (55.1): a leitura sem contexto pede (T22 `m1.suk`); a leitura sob um contexto ainda não avaliado pede e o AVALIA (P-a, A8 a1); sob
/// um já avaliado não pede (A8 a2); o contexto novo pede de novo (A8 b); atributos sem `UISkip` e sem contexto pedem (P-b); o `update` sem contexto pede (P-d) e com o avaliado não (P-f);
/// `add` e `delete` não pedem (M2, P-e). Um usuário que NÃO aprova (`userApproves == false`) recebe `errSecUserCanceled` e nada se entrega — o caminho do atacante (R55-11, B3).
/// O gate é opt-in: sem ele o dublê responde como antes (os ~630 mundos efêmeros não mudam). NÃO prova o Keychain real: o dublê imita o que foi medido num aparelho e numa versão; o
/// cancelamento (`errSecUserCanceled`) e o `update` sob contexto não avaliado (tratado como pedido) são escolhas do dublê, NÃO medidas.
/// TASK-134 (§3.10): «um contexto» do teste é UM ATO da origem contada (`AuthContextScope.run(.counted(by:))`): o passe tem número de série e não tem `LAContext`; o gate conta por número de série.
@Suite("FaceIDGate — o dublê prende o momento do Face ID (§55.7.1 Q2, §55.7.2 B3)")
struct FaceIDGateTests {

    private let service = "svc"
    private let book = AuthBook()

    /// O evento do gate numa forma comparável (os campos do evento, com os padrões do que não pede nada).
    private struct Row: Equatable {
        let kind: FaceIDGate.Kind
        let account: String
        let serial: UInt64?
        let evaluates: Bool
        let prompt: Bool
        let status: OSStatus

        init(_ event: FaceIDGate.Event) {
            kind = event.kind; account = event.account; serial = event.serial
            evaluates = event.evaluates; prompt = event.prompt; status = event.status
        }

        init(_ kind: FaceIDGate.Kind, _ account: String, _ serial: UInt64? = nil, evaluates: Bool = false, prompt: Bool = false,
             status: OSStatus = errSecSuccess) {
            self.kind = kind; self.account = account; self.serial = serial
            self.evaluates = evaluates; self.prompt = prompt; self.status = status
        }
    }

    private func rows(_ gate: FaceIDGate) -> [Row] { gate.events.map { Row($0) } }

    /// Um dublê com os itens dados (todos COM controle de acesso) e mais um SEM; o gate entra DEPOIS de gravar, para o 1º evento ser o do teste.
    private func world(guarded accounts: [String] = ["k"], userApproves: Bool = true) throws -> (InMemoryKeychainItemStore, FaceIDGate) {
        let items = InMemoryKeychainItemStore()
        for (index, account) in accounts.enumerated() {
            #expect(items.add(try SecretItemAttributes.add(service: service, account: account, data: Data([UInt8(index + 1), 2, 3]))) == errSecSuccess)
        }
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "plain", data: Data([9, 9, 9]))) == errSecSuccess)
        let gate = FaceIDGate(userApproves: userApproves)
        items.faceIDGate = gate
        return (items, gate)
    }

    /// Um ato da origem contada: o corpo recebe o passe presente (com número de série, sem `LAContext`).
    private func act<T>(_ body: (borrowing AuthGrant) throws -> T) rethrows -> T {
        try AuthContextScope.run(.counted(by: book), body)
    }

    private func readItem(_ items: InMemoryKeychainItemStore, _ account: String) -> (status: OSStatus, result: KeychainResult) {
        readItem(items, account, under: .absent)
    }

    private func readItem(_ items: InMemoryKeychainItemStore, _ account: String, under grant: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        items.copyMatching(SecretItemAttributes.query(service: service, account: account, returnData: true), under: grant)
    }

    private func updateItem(_ items: InMemoryKeychainItemStore, _ account: String, _ attributes: [String: Any]) -> OSStatus {
        updateItem(items, account, under: .absent, attributes)
    }

    private func updateItem(_ items: InMemoryKeychainItemStore, _ account: String, under grant: borrowing AuthGrant, _ attributes: [String: Any]) -> OSStatus {
        items.update(SecretItemAttributes.baseQuery(service: service, account: account), attributes, under: grant)
    }

    private let newValue: [String: Any] = [kSecValueData as String: Data([7, 7, 7])]

    // MARK: o dublê sem gate

    @Test("Q2 — sem o gate (o padrão) o dublê responde como antes: a leitura de item com controle de acesso, sem contexto, entrega o dado, e nada se registra")
    func withoutTheGateTheDoubleAnswersAsBefore() throws {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "k", data: Data([1, 2, 3]))) == errSecSuccess)
        #expect(items.faceIDGate == nil)
        let (status, result) = readItem(items, "k")
        #expect(status == errSecSuccess)
        #expect(result.take() == Data([1, 2, 3]))
    }

    // MARK: a leitura com dado

    @Test("Q2 (T22 m1.suk) — a leitura com dado de item com controle de acesso, SEM contexto, pede Face ID e, aprovada, entrega o dado")
    func readWithoutContextPrompts() throws {
        let (items, gate) = try world()
        let (status, result) = readItem(items, "k")
        #expect(status == errSecSuccess)
        #expect(result.take() == Data([1, 2, 3]))
        #expect(rows(gate) == [Row(.read, "k", prompt: true)])
        #expect(gate.prompts == 1)
    }

    @Test("Q2 (A8 a1, a2, b) — a 1ª leitura sob um ato o AVALIA e pede; a 2ª leitura sob o MESMO ato não pede; um ato novo pede de novo")
    func theFirstReadEvaluatesTheContextAndTheNextOneIsFree() throws {
        let (items, gate) = try world(guarded: ["k1", "k2", "k3"])
        let underX = act { grant in (serial: grant.serial, first: readItem(items, "k1", under: grant).status, second: readItem(items, "k2", under: grant).status) }
        let underControl = act { grant in (serial: grant.serial, status: readItem(items, "k3", under: grant).status) }
        #expect(underX.first == errSecSuccess && underX.second == errSecSuccess && underControl.status == errSecSuccess)
        let x = try #require(underX.serial)
        let control = try #require(underControl.serial)
        #expect(x != control)
        #expect(rows(gate) == [Row(.read, "k1", x, evaluates: true, prompt: true),
                               Row(.read, "k2", x),
                               Row(.read, "k3", control, evaluates: true, prompt: true)])
        #expect(gate.prompts == 2)
    }

    @Test("B3 (T22 m1) — sob o MESMO ato, a K é a 1ª leitura e a avalia; as 7 privadas encontram o ato avaliado e não pedem: 1 pedido no total. Na ordem invertida o 1º pedido é de uma privada")
    func theFirstPromptingReadIsTheOneThatEvaluates() throws {
        let privates = (1...7).map { "p\($0)" }
        let (items, gate) = try world(guarded: ["k"] + privates)
        let x = act { grant in
            _ = readItem(items, "k", under: grant)
            for account in privates { _ = readItem(items, account, under: grant) }
            return grant.serial
        }
        let events = gate.events
        #expect(events.count == 8)
        let first = try #require(events.first)   // sem o `#require`, o gate cego à leitura deixa `events` vazio e o subscript derruba o runner (m18)
        #expect(first.account == "k" && first.kind == .read && first.evaluates && first.prompt)
        #expect(x != nil && events.dropFirst().allSatisfy { $0.serial == x && !$0.evaluates && !$0.prompt })
        #expect(gate.prompts == 1)

        let (invertedItems, invertedGate) = try world(guarded: ["k"] + privates)
        act { grant in
            for account in privates { _ = readItem(invertedItems, account, under: grant) }
            _ = readItem(invertedItems, "k", under: grant)
        }
        #expect(invertedGate.events.first { $0.prompt }?.account == "p1", "na ordem invertida quem avalia é a 1ª privada, e a K não pede")
        #expect(invertedGate.events.last?.account == "k" && invertedGate.events.last?.prompt == false)
    }

    @Test("Q2 — a leitura, o `update` e a consulta de atributos de item SEM controle de acesso (a `wrapped`) e de item ausente não são eventos do gate e não pedem Face ID, nem com o usuário que não aprova")
    func operationsOnAnUnguardedOrAbsentItemAreNotGateEvents() throws {
        let (items, gate) = try world(userApproves: false)
        #expect(readItem(items, "plain").status == errSecSuccess)
        let underAct = act { grant in readItem(items, "plain", under: grant).status }
        #expect(underAct == errSecSuccess)
        #expect(items.copyMatching(SecretItemAttributes.query(service: service, account: "plain", returnData: false), under: .absent).status == errSecSuccess)
        #expect(updateItem(items, "plain", newValue) == errSecSuccess)
        #expect(readItem(items, "ausente").status == errSecItemNotFound)
        #expect(updateItem(items, "ausente", newValue) == errSecItemNotFound)
        #expect(gate.events.isEmpty)
        #expect(gate.prompts == 0)
    }

    // MARK: a consulta de atributos

    @Test("Q2 (P-b, P-c) — atributos de item com controle de acesso, sem UISkip e sem contexto, pedem; sob um ato não pedem (não medido: o que a D1 já faz); com UISkip o item sai como ausente, sem evento")
    func attributesPromptOnlyWithoutContextAndWithoutUISkip() throws {
        let (items, gate) = try world()
        #expect(items.copyMatching(SecretItemAttributes.query(service: service, account: "k", returnData: false), under: .absent).status == errSecSuccess)
        let underX = act { grant in   // fora do `#expect`: a macro não recebe o fecho com o passe
            (serial: grant.serial, status: items.copyMatching(SecretItemAttributes.query(service: service, account: "k", returnData: false), under: grant).status)
        }
        #expect(underX.status == errSecSuccess)
        #expect(items.copyMatching(SecretItemAttributes.attributesQuery(service: service, account: "k"), under: .absent).status == errSecItemNotFound)
        let x = try #require(underX.serial)
        #expect(rows(gate) == [Row(.attributes, "k", prompt: true), Row(.attributes, "k", x)])
    }

    // MARK: o update

    @Test("Q2 (P-d, P-f) — o `update` de item com controle de acesso: sem contexto pede; sob o ato JÁ avaliado não pede; sob um ato NÃO avaliado pede e o avalia (a leitura conservadora, não medida)")
    func updatePromptsUnlessTheContextWasEvaluated() throws {
        let (items, gate) = try world()
        #expect(updateItem(items, "k", newValue) == errSecSuccess)
        // o ato X fica aberto enquanto o ato Y corre (aninhado), como os dois contextos vivos de antes
        let seen = act { x in
            let read = readItem(items, "k", under: x).status
            let underX = updateItem(items, "k", under: x, newValue)
            let underY = act { y in
                (serial: y.serial, first: updateItem(items, "k", under: y, newValue), second: updateItem(items, "k", under: y, newValue))
            }
            return (x: x.serial, y: underY.serial, statuses: [read, underX, underY.first, underY.second], value: readItem(items, "k", under: x).result.take())
        }
        #expect(seen.statuses == [errSecSuccess, errSecSuccess, errSecSuccess, errSecSuccess])
        let x = try #require(seen.x)
        let y = try #require(seen.y)
        #expect(Array(rows(gate).prefix(5)) == [Row(.update, "k", prompt: true),
                                                Row(.read, "k", x, evaluates: true, prompt: true),
                                                Row(.update, "k", x),
                                                Row(.update, "k", y, evaluates: true, prompt: true),
                                                Row(.update, "k", y)])
        #expect(seen.value == Data([7, 7, 7]), "o update aprovado muda o valor")
    }

    // MARK: add e delete

    @Test("Q2 (M2) — o `add` com controle de acesso é evento SEJA QUAL FOR o status (o errSecDuplicateItem inclusive) e nunca pede; o `add` sem controle de acesso não é evento")
    func addIsAnEventWhateverTheStatus() throws {
        let (items, gate) = try world()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "novo", data: Data([5, 5, 5]))) == errSecSuccess)
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "novo", data: Data([6, 6, 6]))) == errSecDuplicateItem)
        #expect(items.add(SecretItemAttributes.addWrapped(service: service, account: "embrulhado", data: Data([8, 8, 8]))) == errSecSuccess)
        #expect(rows(gate) == [Row(.add, "novo"), Row(.add, "novo", status: errSecDuplicateItem)])
        #expect(gate.prompts == 0)
    }

    @Test("Q2 (P-e) — o `delete` de item com controle de acesso é evento e não pede; o de item ausente e o de item sem controle de acesso não são eventos")
    func deleteOfAGuardedItemIsAnEventWithoutPrompt() throws {
        let (items, gate) = try world()
        #expect(items.delete(SecretItemAttributes.baseQuery(service: service, account: "ausente")) == errSecItemNotFound)
        #expect(items.delete(SecretItemAttributes.baseQuery(service: service, account: "plain")) == errSecSuccess)
        #expect(gate.events.isEmpty)
        #expect(items.delete(SecretItemAttributes.baseQuery(service: service, account: "k")) == errSecSuccess)
        #expect(rows(gate) == [Row(.delete, "k")])
        #expect(gate.prompts == 0)
    }

    // MARK: a consulta quieta

    @Test("Q2 (M3, R55-3) — a consulta quieta é evento (sem contexto, sem pedido), ausente ou presente: o gate não conta Face ID nenhum, e o status é o da classificação")
    func quietQueriesAreEventsThatNeverPrompt() throws {
        let (items, gate) = try world()
        let existence = SecretItemAttributes.query(service: service, account: "k", returnData: false)
        #expect(items.copyMatchingQuiet(existence) == errSecInteractionNotAllowed)
        #expect(items.copyMatchingQuiet(SecretItemAttributes.query(service: service, account: "ausente", returnData: false)) == errSecItemNotFound)
        #expect(rows(gate) == [Row(.quiet, "k", status: errSecInteractionNotAllowed), Row(.quiet, "ausente", status: errSecItemNotFound)])
        #expect(gate.prompts == 0)
    }

    // MARK: o usuário que não aprova

    @Test("Q2 (R55-6, cancelar) — com `userApproves == false` a leitura devolve errSecUserCanceled, nada se entrega e o ato NÃO fica avaliado; aprovada depois, a mesma leitura pede e avalia")
    func aDeniedReadDeliversNothingAndEvaluatesNothing() throws {
        let (items, gate) = try world(userApproves: false)
        let seen = act { grant in
            let (status, result) = readItem(items, "k", under: grant)
            let denied = (status: status, data: result.take())
            gate.userApproves = true
            return (serial: grant.serial, denied: denied, approved: readItem(items, "k", under: grant).status)
        }
        #expect(seen.denied.status == errSecUserCanceled)
        #expect(seen.denied.data == nil)
        #expect(seen.approved == errSecSuccess)
        let x = try #require(seen.serial)
        #expect(rows(gate) == [Row(.read, "k", x, prompt: true, status: errSecUserCanceled),
                               Row(.read, "k", x, evaluates: true, prompt: true)])
    }

    @Test("Q2 (R55-6) — com `userApproves == false` o `update` e a consulta de atributos devolvem errSecUserCanceled e o valor guardado não muda")
    func aDeniedUpdateAndAttributesChangeNothing() throws {
        let (items, gate) = try world(userApproves: false)
        #expect(updateItem(items, "k", newValue) == errSecUserCanceled)
        #expect(items.copyMatching(SecretItemAttributes.query(service: service, account: "k", returnData: false), under: .absent).status == errSecUserCanceled)
        gate.userApproves = true
        let kept = act { grant in readItem(items, "k", under: grant).result.take() }
        #expect(kept == Data([1, 2, 3]), "o update negado não gravou")
        #expect(gate.events.prefix(2).allSatisfy { $0.prompt && $0.status == errSecUserCanceled && !$0.evaluates })
    }

    @Test("R55-11 (B3, o caminho do atacante) — a conta da K lida sem contexto, ou sob um ato ainda não avaliado, com o usuário que não aprova, não entrega o dado: o item é `guarded` e os eventos são leituras com pedido negado")
    func theAttackerReadingTheKeyWithoutAnApprovedContextGetsNothing() throws {
        let (items, gate) = try world(userApproves: false)
        #expect(items.inventory.filter { $0.service == service && $0.account == "k" }.map(\.guarded) == [true])
        let withoutContext = readItem(items, "k")
        let underToken = act { grant in
            let (status, result) = readItem(items, "k", under: grant)
            return (serial: grant.serial, status: status, data: result.take())
        }
        #expect(withoutContext.status != errSecSuccess && withoutContext.result.take() == nil)
        #expect(underToken.status != errSecSuccess && underToken.data == nil)
        let token = try #require(underToken.serial)
        #expect(rows(gate) == [Row(.read, "k", prompt: true, status: errSecUserCanceled),
                               Row(.read, "k", token, prompt: true, status: errSecUserCanceled)])
    }

    // MARK: o descarte (TASK-133, T1d; TASK-134, §3.10)

    @Test("T1d (TASK-133, na forma da TASK-134) — o ato avaliado fecha no livro e não autoriza mais leitura: o passe não sai do ato, e a leitura seguinte, sem passe, PEDE e, sem aprovação, não entrega o dado; um ato novo também pede")
    func aClosedActNoLongerAuthorizes() throws {
        let (items, gate) = try world(guarded: ["k1", "k2", "k3"])
        let underX = act { grant in (serial: grant.serial, first: readItem(items, "k1", under: grant).status, second: readItem(items, "k2", under: grant).status) }
        #expect(underX.first == errSecSuccess && underX.second == errSecSuccess)
        let x = try #require(underX.serial)
        #expect(book.entries == [.opened(x, nil), .closed(x)], "o ato não abriu e fechou no livro")
        gate.userApproves = false
        let afterDiscard = readItem(items, "k3")
        #expect(afterDiscard.status == errSecUserCanceled && afterDiscard.result.take() == nil)
        let underNew = act { grant in (serial: grant.serial, status: readItem(items, "k3", under: grant).status) }
        let fresh = try #require(underNew.serial)
        #expect(underNew.status == errSecUserCanceled && fresh != x)
        #expect(book.everyOpenedIsClosed)
        #expect(rows(gate) == [Row(.read, "k1", x, evaluates: true, prompt: true),
                               Row(.read, "k2", x),
                               Row(.read, "k3", prompt: true, status: errSecUserCanceled),
                               Row(.read, "k3", fresh, prompt: true, status: errSecUserCanceled)])
    }
}
