import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A seção crítica durável do estado de sessão (§19.11, §19.12; `SessionStateSection`): o momento em que o estado SEM a chave da
/// mensagem fica gravado antes de a mensagem sair. Cada teste existe para pegar um mutante da seção (U4 do núcleo aberto).
@Suite("SessionStateSection — a seção crítica durável (§19.11, §19.12): grava só se mudou, ordem, falha fechada, zeragem")
struct SessionStateSectionTests {
    private let t0: UInt64 = 1_700_000_000
    private struct Falha: Error {}
    private struct Ilegivel: Error {}

    /// A seção sobre o dublê do teste; o relógio e a config da janela entram por `init`, como no `SessionService`.
    private func section(_ s: InMemorySessionStateStore, at: UInt64 = 1_800_000_000, window: Data? = nil) -> SessionStateSection {
        SessionStateSection(store: s, clock: { Date(timeIntervalSince1970: TimeInterval(at)) }, windowConfig: { window })
    }

    @Test("T1 — sem mudança não regrava; o corpo que lança sem mudar não grava; o que muda e lança grava e relança o mesmo erro (§19.11)")
    func salvaSoQuandoMudou() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        // O fixture não é ponto fixo do `expire` do carregamento: a tabela de lookup (F8) apara as posições abaixo do contador de
        // recepção (43 contra 51 no log do 1º GREEN); o grampo dos convites não muda nada aqui. O estado-base já passou pelo `expire`.
        var base = w.state
        base.expire(now: Date(timeIntervalSince1970: 1_800_000_000))

        let a = InMemorySessionStateStore()
        a.state = base
        try section(a).run { _ in }
        #expect(!a.events.contains(.save), "a seção sem mudança regravou")
        #expect(a.state == base)

        let b = InMemorySessionStateStore()
        b.state = base
        #expect(throws: Falha.self) { try section(b).run { _ in throw Falha() } }
        #expect(!b.events.contains(.save), "a seção que lançou sem mudar gravou")

        let c = InMemorySessionStateStore()
        c.state = base
        #expect(throws: Falha.self) { try section(c).run { $0.purge(contact: w.contactA); throw Falha() } }
        #expect(c.events.filter { $0 == .save }.count == 1, "o corpo que mudou e lançou não gravou uma vez só")
        #expect(c.state != base, "o estado mudado não ficou gravado")
        #expect(c.state?.groups.contains { $0.pairedContact == w.contactA } == false, "o grupo pareado do contato purgado continua gravado")
    }

    @Test("T2 — expira no carregamento (§19.14): o convite vencido some na primeira seção; o TTL vem da janela de retenção (ligada ⇒ a sessão antiga some; ilegível ou ausente ⇒ não expira)")
    func expiraNoCarregamento() throws {
        // (a) o convite emitido e vencido sem parear some na primeira seção (o estado do `sessionStateExpiresOnLoad`)
        var s = SessionState()
        try s.addInviteGroup(id: Data(repeating: 0x7A, count: 16), notAfter: 1_700_000_000, usedInviteID: Invite.noUsedInviteID,
                             openings: try PendingOpening.invite(), pairedWith: nil, now: Date(timeIntervalSince1970: 1_690_000_000))
        let a = InMemorySessionStateStore()
        a.state = s
        try section(a).run { _ in }
        #expect(a.state?.groups.isEmpty == true, "o convite vencido continuou no estado")

        // (b) a janela de 1 dia (`Data([1])`) encerra a sessão sem uso há mais de 24 h; `Data([2])` (ilegível) e `nil` (ausente) não
        let w = try TestFixtures.makeSessionState(now: t0)
        let closingID = w.state.sessions[0].sessionID
        let late = t0 + 86_401
        for (window, expected) in [(Data([1]), false), (Data([2]), true), (nil, true)] as [(Data?, Bool)] {
            let store = InMemorySessionStateStore()
            store.state = w.state
            try section(store, at: late, window: window).run { _ in }
            let kept = store.state?.sessions.contains { $0.sessionID == closingID } == true
            #expect(kept == expected, "a janela \(String(describing: window)): a sessão vencida \(expected ? "sumiu" : "continuou")")
        }
    }

    @Test("T3 — a ordem: prepareKey ANTES do lock; load, corpo, save e afterSave DENTRO do lock, nessa ordem")
    func ordemDaSecao() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let store = InMemorySessionStateStore()
        store.state = w.state
        try section(store).run({ s in
            store.note("body")
            s.purge(contact: w.contactA)
        }, afterSave: { store.note("afterSave") })
        #expect(store.events == [.prepareKey, .lockEnter, .load, .note("body"), .save, .note("afterSave"), .lockExit])
    }

    @Test("T4 — o corpo que lança não roda o afterSave, com ou sem mudança no estado")
    func corpoQueLancaNaoRodaOAfterSave() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let a = InMemorySessionStateStore()
        a.state = w.state
        #expect(throws: Falha.self) { try section(a).run({ _ in throw Falha() }, afterSave: { a.note("afterSave") }) }
        #expect(!a.events.contains(.note("afterSave")), "o afterSave rodou depois do corpo que lançou sem mudar")

        let b = InMemorySessionStateStore()
        b.state = w.state
        #expect(throws: Falha.self) { try section(b).run({ $0.purge(contact: w.contactA); throw Falha() }, afterSave: { b.note("afterSave") }) }
        #expect(!b.events.contains(.note("afterSave")), "o afterSave rodou depois do corpo que mudou e lançou")
    }

    @Test("T5 — o ilegível não vira vazio (classe N3): o load lança ⇒ a seção lança o mesmo erro, o corpo não roda, nada se grava e o blob de antes fica")
    func ilegivelNaoViraVazio() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let store = InMemorySessionStateStore()
        store.state = w.state
        store.loadError = Ilegivel()
        #expect(throws: Ilegivel.self) { try section(store).run { _ in store.note("body") } }
        #expect(!store.events.contains(.note("body")), "o corpo rodou sobre o estado ilegível")
        #expect(!store.events.contains(.save), "o estado ilegível foi regravado")
        #expect(store.state == w.state, "o blob de antes não ficou")
    }

    @Test("T6 — falha fechada: o save lança depois de um corpo que mudou ⇒ a seção lança, o afterSave não roda e o resultado do corpo (o texto que sairia) nunca é devolvido")
    func falhaDeGravacaoNaoDevolveOTexto() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let store = InMemorySessionStateStore()
        store.state = w.state
        store.saveError = Falha()
        var saiu: String? = nil
        #expect(throws: Falha.self) {
            saiu = try section(store).run({ s in
                s.purge(contact: w.contactA)
                store.note("body")
                return "texto"
            }, afterSave: { store.note("afterSave") })
        }
        #expect(saiu == nil, "o texto saiu apesar de o estado não ter sido gravado")
        #expect(store.events.filter { $0 == .save }.count == 1)
        #expect(!store.events.contains(.note("afterSave")), "o afterSave rodou depois da gravação que falhou")
        #expect(store.state == w.state, "o estado mudado ficou no blob apesar da falha")
    }

    @Test("T7 — zera as duas cópias: o CK de uma sessão que o corpo não toca, num buffer do teste, sai zerado (COW)")
    func zeraAsDuasCopias() throws {
        var w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        let index = try #require(w.state.sessions.firstIndex { $0.send != nil })
        let chain = try #require(w.state.sessions[index].send?.chain)
        chain.ck.withUnsafeBytes { buffer.copyMemory(from: $0) }
        w.state.sessions[index].send?.chain = SessionChain(direction: chain.direction, round: chain.round,
                                                           ck: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                                                           counter: chain.counter, sessionID: chain.sessionID)
        let store = InMemorySessionStateStore(handsOver: true)
        store.state = w.state
        w.state = SessionState()
        #expect(buffer.contains { $0 != 0 })
        try section(store).run { _ in }
        #expect(buffer.allSatisfy { $0 == 0 }, "o CK sobreviveu no buffer: uma das cópias da seção não foi zerada")
    }

    @Test("T8 — lock ocupado: AppGroupLockBusy sobe sem o corpo, sem load e sem save (só a chave foi aquecida)")
    func lockOcupadoNaoLeNemGrava() throws {
        let w = try TestFixtures.makeSessionState(now: 1_800_000_000)
        let store = InMemorySessionStateStore()
        store.state = w.state
        store.lockBusy = true
        #expect(throws: AppGroupLockBusy.self) { try section(store).run { _ in store.note("body") } }
        #expect(store.events == [.prepareKey])
    }
}
