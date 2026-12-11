import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §26.1 — o prazo do material vivo da sessão: `SessionState.expire(now:sessionTTL:)`. `sessionTTL` em segundos, `nil` = a
/// janela desligada, nada abaixo roda (o perfil normal). Com a janela ligada: o grampo do instante no futuro, quem encerra
/// (decidido uma vez, antes de qualquer mudança) e o encerramento de cada uma (zera, sai da lista, marca a tabela).
@Suite("SessionState.expire(sessionTTL:) — §26.1: o prazo da sessão")
struct SessionStateExpireTTLTests {
    private let t0: UInt64 = 1_700_000_000
    private let oneDay: UInt64 = 86_400
    private func date(_ s: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(s)) }

    /// A próxima posição de RODADA do passo que a sessão espera (com `dk`), no molde de `SessionCipherLastUseTests`: usada
    /// para conferir que a tabela da sessão sobrevivente continua achável depois do `expire`.
    private func expectedStepLabel(_ s: StoredSession) -> Data {
        SessionDerivation.roundLabel(lk: s.root.nextRoundLabelKey(), counter: 0, keyID: TestFixtures.sessionKeyID(s.mode))
    }

    @Test("a janela desligada (sessionTTL nil) não encerra nada, mesmo com o último uso muito antigo")
    func windowOffClosesNothing() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let count = w.state.sessions.count
        w.state.expire(now: date(t0 + 365 * oneDay))
        #expect(w.state.sessions.count == count, "sem sessionTTL, uma sessão fechou")
    }

    @Test("PS1 — a sessão sem uso há mais de 24h sai do estado, com a raiz zerada no buffer em que morava ANTES da remoção (o molde do purge: removeAll pode realocar o array, então o buffer é PRÓPRIO do teste, como o CK do purgeContact)")
    func closesSessionAndZerosRootBeforeRemoving() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        let root = w.state.sessions[0].root
        root.rk.withUnsafeBytes { buffer.copyMemory(from: $0) }
        w.state.sessions[0].root = SessionRoot(rk: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                                               sessionID: root.sessionID, round: root.round)
        #expect(buffer.contains { $0 != 0 })
        let closingID = w.state.sessions[0].sessionID
        w.state.expire(now: date(t0 + oneDay + 1), sessionTTL: oneDay)
        #expect(!w.state.sessions.contains { $0.sessionID == closingID }, "a sessão vencida continuou no estado")
        #expect(buffer.allSatisfy { $0 == 0 }, "a raiz não foi zerada no buffer em que morava, antes da remoção")
    }

    @Test("PS1 e as posições — a sessão encerrada tem as posições vivas marcadas .closed na tabela")
    func closingMarksLiveTablePositions() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let sid = w.state.sessions[0].sessionID
        let livePositions = w.state.table.allPositions.filter { $0.session == sid && $0.state == .live }
        #expect(!livePositions.isEmpty, "o fixture não tem posição viva da sessão 0")
        w.state.expire(now: date(t0 + oneDay + 1), sessionTTL: oneDay)
        for p in livePositions {
            guard let l = p.labels.first else { continue }
            #expect(w.state.table.find(l.label) == .closedSession, "a posição \(p) não respondeu sessão encerrada")
        }
    }

    @Test("várias na mesma passada — duas sessões vencidas CONSECUTIVAS (índices 0 e 1) saem; a terceira (usada agora) fica intacta (mutante: remoção por índice dentro do laço pularia a sessão seguinte à removida)")
    func closesConsecutiveSessionsInOnePass() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        #expect(w.state.sessions.count == 3, "o fixture mudou: o teste depende de 3 sessões, as duas primeiras do mesmo contato")
        let closing0 = w.state.sessions[0].sessionID
        let closing1 = w.state.sessions[1].sessionID
        let survivorIndex = 2
        let recent = t0 + 25 * 3600
        w.state.sessions[survivorIndex].lastAccepted = recent
        w.state.sessions[survivorIndex].lastSent = recent
        let survivorID = w.state.sessions[survivorIndex].sessionID
        let survivorLabel = expectedStepLabel(w.state.sessions[survivorIndex])
        #expect(w.state.table.find(survivorLabel) != .miss, "a posição do passo esperado da sobrevivente não está na tabela")

        w.state.expire(now: date(recent + 1), sessionTTL: oneDay)

        #expect(w.state.sessions.map(\.sessionID) == [survivorID], "a remoção não pegou as duas consecutivas, ou tocou a sobrevivente")
        #expect(w.state.table.allPositions.filter { $0.session == closing0 || $0.session == closing1 }.allSatisfy { $0.state == .closed })
        #expect(w.state.table.find(survivorLabel) != .miss, "a sobrevivente foi tocada pelo encerramento das outras")
    }

    @Test("o último uso nos dois sentidos — a sessão que só envia (o lastAccepted antigo, o lastSent recente) fica, e a que só recebe também; a sem uso nos dois fecha (mutante: o prazo por um campo só encerraria uma sessão em uso)")
    func lastUseCountsBothDirections() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        #expect(w.state.sessions.count == 3, "o fixture mudou: o teste depende de 3 sessões")
        let now = t0 + 3 * oneDay, recent = t0 + 3 * oneDay - 60
        w.state.sessions[0].lastAccepted = t0; w.state.sessions[0].lastSent = recent   // só envia
        w.state.sessions[1].lastAccepted = recent; w.state.sessions[1].lastSent = t0   // só recebe
        w.state.sessions[2].lastAccepted = t0; w.state.sessions[2].lastSent = t0       // sem uso nos dois sentidos
        let sendsOnly = w.state.sessions[0].sessionID, receivesOnly = w.state.sessions[1].sessionID
        let idle = w.state.sessions[2].sessionID

        w.state.expire(now: date(now), sessionTTL: oneDay)

        #expect(w.state.sessions.contains { $0.sessionID == sendsOnly }, "a sessão que só envia fechou: o prazo não contou o envio")
        #expect(w.state.sessions.contains { $0.sessionID == receivesOnly }, "a sessão que só recebe fechou: o prazo não contou a recepção")
        #expect(!w.state.sessions.contains { $0.sessionID == idle }, "a sessão sem uso nos dois sentidos continuou")
    }

    @Test("PS4 — o prazo nunca toca outra sessão do MESMO contato (outro modo): a que segue em uso fica intacta, e o lastConsumedSeries não muda")
    func anotherSessionOfTheSameContactStaysIntact() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // s1 (índice 0) e s2 (índice 1) são do MESMO contato (contactA), em modos diferentes (§19.15: uma por lado por modo)
        #expect(w.state.sessions[0].contact == w.contactA && w.state.sessions[1].contact == w.contactA)
        let seriesBefore = w.state.table.consumedSeries
        w.state.sessions[0].lastAccepted = t0; w.state.sessions[0].lastSent = t0   // vencida
        w.state.sessions[1].lastAccepted = t0 + oneDay + 1000; w.state.sessions[1].lastSent = t0 + oneDay + 1000   // em uso
        let survivorID = w.state.sessions[1].sessionID
        w.state.expire(now: date(t0 + oneDay + 1), sessionTTL: oneDay)
        #expect(w.state.sessions.contains { $0.sessionID == survivorID }, "a sessão do mesmo contato, em uso, foi encerrada por engano")
        #expect(w.state.table.consumedSeries == seriesBefore, "o encerramento tocou o anti-rollback (lastConsumedSeries)")
    }

    @Test("o grampo do instante no futuro: o relógio para trás não deixa a sessão sobreviver além do prazo contado da PASSADA — não do instante gravado (mutante: grampo ausente atrasa até o instante gravado + prazo; grampo invertido não baixa o instante)")
    func clampsFutureInstantAndDelaysNoLongerThanNecessary() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let future = t0 + 10_000   // o relógio gravou isto — um adiantamento que será corrigido depois
        w.state.sessions[0].lastAccepted = future
        w.state.sessions[0].lastSent = future
        let sid = w.state.sessions[0].sessionID
        // o relógio agora está ATRÁS do que foi gravado (o recuo)
        w.state.expire(now: date(t0), sessionTTL: oneDay)
        #expect(w.state.sessions.contains { $0.sessionID == sid }, "o relógio para trás encerrou a sessão sem motivo")
        #expect(w.state.sessions.first { $0.sessionID == sid }?.lastAccepted == t0, "o grampo não baixou o lastAccepted para o now desta passada")
        #expect(w.state.sessions.first { $0.sessionID == sid }?.lastSent == t0, "o grampo não baixou o lastSent para o now desta passada")
        // P depois DESSA passada (t0), não do instante gravado (future): o instante gravado + P só venceria bem mais tarde
        w.state.expire(now: date(t0 + oneDay + 1), sessionTTL: oneDay)
        #expect(!w.state.sessions.contains { $0.sessionID == sid }, "a sessão não encerrou P depois do grampo — o grampo não limitou o atraso")
    }

    @Test("a soma não dá a volta — um instante no teto do decode (2^53) com a janela de 7 dias não crasha e não encerra antes da hora")
    func sumNeverWrapsNearTheDecodeCeiling() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let ceiling: UInt64 = 1 << 53   // par — o `Date` (Double) só representa exato os pares a partir daqui (a lição do N19)
        w.state.sessions[0].lastAccepted = ceiling
        w.state.sessions[0].lastSent = ceiling
        let sid = w.state.sessions[0].sessionID
        let sevenDays: UInt64 = 7 * oneDay   // par (604 800)
        // bem abaixo do vencimento: a sessão continua (a margem +2 fica par, exata no Double)
        w.state.expire(now: date(ceiling + 2), sessionTTL: sevenDays)
        #expect(w.state.sessions.contains { $0.sessionID == sid })
        // depois do prazo inteiro: encerra, sem crash na soma (ceiling + sevenDays « UInt64.max)
        w.state.expire(now: date(ceiling + sevenDays + 2), sessionTTL: sevenDays)
        #expect(!w.state.sessions.contains { $0.sessionID == sid })
    }
}
