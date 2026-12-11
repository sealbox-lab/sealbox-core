import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §29 — o grampo nos instantes vizinhos: o registro da chave pulada (B5) e a validade do grupo de convite não pareado (B6).
/// `SessionState.expire(now:sessionTTL:)` baixa o instante no futuro (o relógio que recuou depois de gravar) para o agora da passada
/// — sempre, com ou sem a janela, porque os dois prazos valem em todos os perfis.
@Suite("SessionState.expire — §29: o grampo da chave pulada e do convite não pareado")
struct SessionStateClampTests {
    private let t0: UInt64 = 1_700_000_000
    private let oneDay: UInt64 = 86_400
    private func date(_ s: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(s)) }
    private func label0(_ p: PendingOpening) -> Data {
        SessionDerivation.openingLabel(publicKey: p.publicKeyBytes, counter: 0, keyID: TestFixtures.sessionKeyID(p.opening.key.publicKey.mode))
    }

    @Test("G1 — a chave pulada registrada no futuro baixa para o agora da passada e vence 24 h depois DELA, com a entrada da posição; a do passado não muda; sem a janela (mutantes: sem grampo; grampo só com a janela; grampo que sobe; grampo que carimba toda chave)")
    func skippedKeyInTheFutureIsClamped() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // s1: recepção na rodada 1, contador 5; a tabela tem os contadores 0…`receiveWindow` − 1 dela, registrados em t0
        let sid = w.state.sessions[0].sessionID
        let chainEntries = w.state.table.allPositions.filter { $0.session == sid && $0.form == .chain }
        func label(_ counter: UInt32) throws -> Data { try #require(chainEntries.first(where: { $0.counter == counter })).smallestLabel }
        let l2 = try label(2), l3 = try label(3)
        let future = t0 + 10_000   // gravado com o relógio adiantado; o relógio agora voltou para t0
        w.state.sessions[0].skipped = [SkippedKey(round: 1, counter: 2, mk: Data(count: 32), registeredAt: future),
                                       SkippedKey(round: 1, counter: 3, mk: Data(count: 32), registeredAt: t0 - 3_600)]

        w.state.expire(now: date(t0))
        #expect(w.state.sessions[0].skipped.map(\.registeredAt) == [t0, t0 - 3_600],
                "o registro no futuro não baixou para o agora da passada, ou o do passado mudou")

        // 24 h depois da passada, menos 1 s: a baixada fica; a do passado (t0 − 1 h) já venceu
        w.state.expire(now: date(t0 + oneDay - 1))
        #expect(w.state.sessions[0].skipped.map(\.counter) == [2])
        #expect(w.state.table.find(l2) != .miss && w.state.table.find(l3) == .miss)

        // 24 h depois da passada: vence — não 24 h depois do registro gravado (future + 24 h)
        w.state.expire(now: date(t0 + oneDay + 1))
        #expect(w.state.sessions[0].skipped.isEmpty, "a chave baixada sobreviveu além de 24 h da passada")
        #expect(w.state.table.find(l2) == .miss, "a entrada da posição pulada ficou depois de a chave vencer")
    }

    @Test("G2 — o grupo não pareado além da validade baixa para o agora + a validade e vence aí, com os rótulos; o de dentro da validade não sobe; o do limite exato fica; o pareado não se toca (mutantes: sem grampo; grampo no pareado; grampo que sobe; o limite no agora)")
    func unpairedGroupBeyondValidityIsClamped() throws {
        let v = PreparedInvite.validity
        var s = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let far = try PendingOpening.invite(), near = try PendingOpening.invite()
        let edge = try PendingOpening.invite(), paired = try PendingOpening.invite()
        let farID = Data(repeating: 0xF1, count: 16), nearID = Data(repeating: 0xF2, count: 16)
        let edgeID = Data(repeating: 0xF3, count: 16), pairedID = Data(repeating: 0xF4, count: 16)
        let farAway = t0 + 400 * oneDay
        try s.addInviteGroup(id: farID, notAfter: t0 + 40 * oneDay, usedInviteID: Invite.noUsedInviteID, openings: far,
                             pairedWith: nil, now: date(t0))
        try s.addInviteGroup(id: nearID, notAfter: t0 + 3_600, usedInviteID: Invite.noUsedInviteID, openings: near,
                             pairedWith: nil, now: date(t0))
        try s.addInviteGroup(id: edgeID, notAfter: t0 + v, usedInviteID: Invite.noUsedInviteID, openings: edge,
                             pairedWith: nil, now: date(t0))
        try s.addInviteGroup(id: pairedID, notAfter: farAway, usedInviteID: Invite.noUsedInviteID, openings: paired,
                             pairedWith: UUID(), now: date(t0))
        func notAfter(_ id: Data) -> UInt64? { s.groups.first { $0.id == id }?.notAfter }
        for p in far {   // antes do vencimento a busca derivada acha a abertura do grupo não pareado (o grupo não tem posição na tabela, §62)
            let mode = p.opening.key.publicKey.mode
            #expect(s.lookup(label0(p)) == .unpairedOpening(mode: mode, series: p.opening.series, counter: 0, keyID: TestFixtures.sessionKeyID(mode)))
        }

        s.expire(now: date(t0))
        #expect(notAfter(farID) == t0 + v, "o não pareado além da validade não baixou para o agora + a validade")
        #expect(notAfter(nearID) == t0 + 3_600, "o grampo subiu o não pareado de dentro da validade")
        #expect(notAfter(edgeID) == t0 + v, "o do limite exato mudou")
        #expect(notAfter(pairedID) == farAway, "o grampo tocou o grupo pareado")

        s.expire(now: date(t0 + 3_601))
        #expect(notAfter(nearID) == nil && notAfter(farID) == t0 + v)

        s.expire(now: date(t0 + v + 1))
        #expect(notAfter(farID) == nil && notAfter(edgeID) == nil,
                "o grupo baixado não venceu na validade contada da passada")
        for p in far { #expect(s.lookup(label0(p)) == .miss, "a abertura do grupo vencido ainda acha pela busca derivada") }
        #expect(notAfter(pairedID) == farAway)
    }
}
