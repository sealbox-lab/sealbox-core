import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A parte dos convites do estado de sessão (§62.5): o Meu QR emite e grava convites sem decodificar as sessões. O `expire` e o
/// `decodeInvites` têm os testes deles no `SessionStateTests` (Q9) e no `SessionStateCodecTests` (C4); aqui, o resto da parte.
@Suite("SessionInvitesPart — a parte dos convites do estado de sessão (§62.5)")
struct SessionInvitesPartTests {
    private let codec = SessionStateCodec()
    private let s = CanonicalBundleSerializer()
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func prepared() throws -> PreparedInvite {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        return try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                  bundle: fx.bundle, now: now)
    }

    @Test("addInvite — o grupo é o MESMO que o SessionState.addInvite constrói (id, validade, convite respondido, seis privadas, não pareado), liga o dirty e não toca nos bytes das sessões; um segundo convite entra depois, e o arquivo da parte o lê inteiro")
    func addInviteBuildsTheGroupOfTheState() throws {
        var part = SessionInvitesPart()
        let sessionBytes = part.sessionBytes
        #expect(!part.dirty, "a parte nova nasce com o dirty desligado")
        let first = try prepared(), second = try prepared()
        try part.addInvite(first)
        try part.addInvite(second)
        var reference = SessionState()
        try reference.addInvite(first, pairedWith: nil, now: now)
        try reference.addInvite(second, pairedWith: nil, now: now)
        #expect(part.groups.count == 2 && part.groups == reference.groups, "a parte não constrói o grupo do estado")
        #expect(part.groups.map(\.id) == [first.invite.id, second.invite.id], "os convites não ficaram na ordem em que entraram")
        #expect(part.groups.allSatisfy { $0.pairedContact == nil && $0.openings.count == 6 })
        #expect(part.dirty, "o addInvite não marcou a parte")
        #expect(part.sessionBytes == sessionBytes, "o addInvite mexeu nos bytes das sessões")
        #expect(try codec.decode(codec.encode(part)).groups == reference.groups, "o arquivo da parte não lê com os dois convites")
    }

    @Test("restartedState — o estado novo do recomeço (§62.7): os grupos da parte e nada mais (sem sessões, sem tabela)")
    func restartedStateKeepsOnlyTheInvites() throws {
        let w = try TestFixtures.makeSessionState()
        let unpaired = try #require(w.state.groups.first { $0.pairedContact == nil })
        let part = try codec.decodeInvites(codec.encode(w.state))
        let restarted = part.restartedState()
        #expect(restarted.groups == [unpaired], "o estado do recomeço não leva o convite")
        #expect(restarted.sessions.isEmpty && restarted.table == SessionLookupTable(), "o estado do recomeço leva mais que os convites")
        #expect(restarted == SessionState(groups: [unpaired], sessions: [], table: SessionLookupTable()))
    }

    @Test("scrub — zera os bytes das sessões (a parte guarda segredo: as raízes e as cadeias) e solta os grupos")
    func scrubZeroesTheSessionBytes() throws {
        let w = try TestFixtures.makeSessionState()
        var part = try codec.decodeInvites(codec.encode(w.state))
        #expect(part.sessionBytes.contains { $0 != 0 }, "o controle: antes do scrub a parte tem bytes")
        let size = part.sessionBytes.count
        part.scrub()
        #expect(part.sessionBytes.count == size && part.sessionBytes.allSatisfy { $0 == 0 }, "o scrub não zerou os bytes das sessões")
        #expect(part.groups.isEmpty)
    }

    @Test("leituras de teste (§62.5) — os ids dos grupos da parte, e a contagem de aberturas por modo de um grupo dado, pareado ou não, no estado e na parte (a mesma do grupo antes e depois de passar pela parte)")
    func testReads() throws {
        let w = try TestFixtures.makeSessionState()
        let paired = try #require(w.state.groups.first { $0.pairedContact != nil })
        let unpaired = try #require(w.state.groups.first { $0.pairedContact == nil })
        let part = try codec.decodeInvites(codec.encode(w.state))
        let all: [UInt8: Int] = [0x01: 2, 0x02: 2, 0x03: 2]
        #expect(part.ids == [unpaired.id])
        #expect(part.openings(ofGroup: unpaired.id) == all)
        #expect(part.openings(ofGroup: paired.id) == [:], "o grupo pareado não está na parte")
        #expect(w.state.openings(ofGroup: unpaired.id) == all && w.state.openings(ofGroup: paired.id) == all)
        #expect(w.state.openings(ofGroup: Data(count: 16)) == [:])
        var state = w.state
        _ = state.consumeOpening(inviteID: unpaired.id, mode: 0x03, series: 1)
        #expect(state.openings(ofGroup: unpaired.id) == [0x01: 2, 0x02: 2, 0x03: 1], "a contagem não acompanhou o consumo")
        #expect(state.openings(ofGroup: paired.id) == all, "o consumo de um grupo mexeu na contagem de outro")
    }
}
