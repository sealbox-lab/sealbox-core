import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-134 (spec do passe não guardável, §3.1, §3.7, §9.1) — o ponto único na forma nova: o ato recebe um PASSE (`AuthGrant`, não copiável), nunca
/// o contexto. O ciclo de vida (reuso em 0 antes do ato, `invalidate()` uma vez na saída, no retorno e no erro) é conferido pelas sondas internas do
/// `AuthContextScope`, que rodam o MESMO `scoped`/`quietly` da produção sem entregar contexto ao teste; a fiação (`run(.system)`, `quietConsult`)
/// é conferida por um booleano. O que esta suíte NÃO prova: que o `LAContext` real da Apple obedece ao reuso 0 e ao `invalidate()` (medida do
/// aparelho), nem as linhas do adaptador real do Keychain (U2).
@Suite("TASK-134 — o ponto único entrega o passe, não o contexto")
struct AuthGrantScopeTests {
    private struct Planted: Error {}

    #if DEBUG
    @Test("o ciclo de vida: reuso em 0 já escrito dentro do ato, passe presente, e o contexto invalidado uma vez só depois do ato (m1, m2)")
    func lifecycleReturn() {
        let count = AuthContextScope.LifecycleCount()
        let inside = AuthContextScope.lifecycleForTest(count) { grant in
            (present: grant.isPresent, serial: grant.serial, reuse: count.reuse, invalidations: count.invalidations)
        }
        #expect(inside.present && inside.serial != nil, "o passe do ato com contexto não saiu presente")
        #expect(inside.reuse == 0, "o reuso não estava em 0 dentro do ato")
        #expect(inside.invalidations == 0, "o contexto foi invalidado antes de o ato terminar")
        #expect(count.invalidations == 1, "o contexto não foi invalidado exatamente uma vez no retorno")
    }

    @Test("o ato que lança: o erro sobe tal qual e o contexto é invalidado uma vez")
    func lifecycleError() {
        let count = AuthContextScope.LifecycleCount()
        #expect(throws: Planted.self) {
            try AuthContextScope.lifecycleForTest(count) { _ -> Int in throw Planted() }
        }
        #expect(count.invalidations == 1, "o ato que lançou não invalidou o contexto exatamente uma vez")
    }

    @Test("a consulta quieta: reuso em 0 dentro da consulta, o status devolvido tal qual, invalidado uma vez")
    func quietLifecycle() {
        let count = AuthContextScope.LifecycleCount()
        var inside: (reuse: Double, invalidations: Int)?
        let status = AuthContextScope.quietLifecycleForTest(count) {
            inside = (count.reuse, count.invalidations)
            return errSecInteractionNotAllowed
        }
        #expect(status == errSecInteractionNotAllowed, "o status da consulta não saiu tal qual")
        #expect(inside?.reuse == 0, "o reuso não estava em 0 dentro da consulta")
        #expect(inside?.invalidations == 0, "o contexto quieto foi invalidado antes de a consulta terminar")
        #expect(count.invalidations == 1, "a consulta não invalidou o contexto exatamente uma vez")
    }
    #endif

    @Test("as peças: o contexto do sistema leva o motivo; o quieto não permite interação (m5)")
    func madeContexts() {
        #expect(AuthContextScope.systemReasonForTest("renovar o certificado") == "renovar o certificado")
        #expect(AuthContextScope.quietSettingForTest(), "o contexto quieto permite interação")
    }

    @Test("a fiação: a origem do sistema entrega passe COM contexto (m11); a consulta quieta composta usa o contexto quieto (m12)")
    func wiring() {
        #expect(AuthContextScope.systemGrantCarriesContextForTest(), "a origem do sistema entrega passe sem contexto")
        #expect(AuthContextScope.quietConsultSettingForTest(), "a consulta quieta composta não usa o contexto quieto")
    }

    /// O3 da F7 da U4: a peça (`systemReasonForTest`) não prende a composição; o mutante `scoped(makeSystemAuthContext(nil), …)` no `case .system`
    /// passava por ela e pela fiação acima. Esta sonda roda o `run(.system, reason:)` de produção e devolve só o texto do contexto do passe.
    @Test("a fiação do motivo: o ato de produção com motivo entrega passe cujo contexto leva esse motivo (a caixa do Face ID)")
    func systemReasonWiring() {
        #expect(AuthContextScope.systemReasonThroughRunForTest("renovar o certificado") == "renovar o certificado",
                "o motivo do ato não chegou ao contexto do passe")
    }

    @Test("a origem ausente: o corpo roda com o passe ausente, sem número de série e sem contexto")
    func absentOrigin() {
        let seen = AuthContextScope.run(.absent) { grant in
            (present: grant.isPresent, serial: grant.serial)
        }
        #expect(!seen.present && seen.serial == nil)
        #expect(!AuthContextScope.grantCarriesContextForTest(.absent), "a origem ausente entregou passe com contexto")
        let absent = AuthGrant.absent
        #expect(!absent.isPresent && absent.serial == nil)
    }

    /// T-m3 (spec §8.4): o mutante «o `.absent` entrega passe com número de série» faria a 2.ª leitura sair sem pedido (1 no lugar de 2). O teste do
    /// `KES` (a chave de hardware quântico sem contexto recebido) NÃO discrimina: lá o ramo ausente abre um ato próprio e dá 1 pedido nos dois.
    @Test("T-m3 — a origem ausente não autoriza nada: duas leituras do MESMO item com controle de acesso, no mesmo ato ausente, são 2 pedidos de Face ID")
    func absentOriginPromptsOnEveryRead() throws {
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: "svc", account: "k", data: Data([1, 2, 3]))) == errSecSuccess)
        let gate = FaceIDGate(userApproves: true)
        items.faceIDGate = gate
        let query = SecretItemAttributes.query(service: "svc", account: "k", returnData: true)
        let seen = AuthContextScope.run(.absent) { g in
            (present: g.isPresent, first: items.copyMatching(query, under: g).status, second: items.copyMatching(query, under: g).status)
        }
        #expect(!seen.present, "o passe da origem ausente saiu presente")
        #expect(seen.first == errSecSuccess && seen.second == errSecSuccess)
        #expect(gate.prompts == 2, "ausente: 2 leituras, 2 pedidos")
        #expect(gate.events.map(\.serial) == [nil, nil], "a leitura sob o passe ausente levou número de série")
    }

    @Test("a origem contada: o livro vê o ato abrir (com o motivo) antes do corpo e fechar depois, pelo número do passe; sem contexto (m4)")
    func countedOrigin() {
        let book = AuthBook()
        let inside = AuthContextScope.run(.counted(by: book), reason: "renovar") { grant in
            (present: grant.isPresent, serial: grant.serial, entries: book.entries)
        }
        let serial = inside.serial ?? 0
        #expect(inside.present && inside.serial != nil, "o passe contado não saiu presente")
        #expect(!AuthContextScope.grantCarriesContextForTest(.counted(by: AuthBook())), "a origem contada entregou passe com contexto")
        #expect(inside.entries == [.opened(serial, "renovar")], "o livro não viu o ato aberto, com o motivo, antes do corpo")
        #expect(book.entries == [.opened(serial, "renovar"), .closed(serial)], "o livro não viu o ato fechar depois do corpo")
    }

    @Test("a origem contada: o ato que lança fecha no livro; dois atos têm números de série diferentes")
    func countedErrorAndSerials() {
        let book = AuthBook()
        #expect(throws: Planted.self) {
            try AuthContextScope.run(.counted(by: book)) { _ -> Int in throw Planted() }
        }
        let second = AuthContextScope.run(.counted(by: book)) { grant in grant.serial }
        let entries = book.entries
        #expect(entries.count == 4, "o livro não tem dois atos abertos e fechados")
        guard entries.count == 4, case .opened(let first, nil) = entries[0], let second else {
            Issue.record("o livro não começa com o primeiro ato aberto, sem motivo: \(entries)")
            return
        }
        #expect(entries == [.opened(first, nil), .closed(first), .opened(second, nil), .closed(second)])
        #expect(first != second, "dois atos saíram com o mesmo número de série")
    }
}
