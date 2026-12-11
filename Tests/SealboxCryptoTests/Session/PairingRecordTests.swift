import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Um segredo de 25 B num buffer do TESTE (o molde do `purgeContact`, `SessionStateTests.swift`): o `Data` do registro mora ali, e o teste relê
/// o buffer depois do caminho que solta o grupo — todo zero é a zeragem no lugar (TASK-76, spec 76.6.5, SC-6…SC-11).
private final class PlantedSecret {
    let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: PairingSecret.rLength + PairingSecret.nonceLength, alignment: 1)

    init(fill: UInt8) {
        buffer.initializeMemory(as: UInt8.self, repeating: fill)
        buffer[0] = 0x01   // R[0] & 0xC0 == 0
    }
    deinit { buffer.deallocate() }

    var isZero: Bool { buffer.allSatisfy { $0 == 0 } }
    var isIntact: Bool { buffer[0] == 0x01 && buffer.dropFirst().allSatisfy { $0 == self.buffer[1] } && buffer[1] != 0 }

    func record(bound: PairingBond? = nil, peerR: Data? = nil) throws -> PairingRecord {
        let data = Data(bytesNoCopy: buffer.baseAddress!, count: buffer.count, deallocator: .none)
        return PairingRecord(secret: try #require(PairingSecret(adopting: data)), bound: bound, peerR: peerR)
    }
}

@Suite("PairingRecord — o registro do código curto no grupo do convite (TASK-76, U3): estrutura e zeragem em todo caminho que solta o grupo")
struct PairingRecordTests {
    private let t0: UInt64 = 1_700_000_000
    private func date(_ s: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(s)) }

    private func group(id: UInt8, notAfter: UInt64, paired: UUID?, record: PairingRecord?) throws -> IssuedInviteGroup {
        try IssuedInviteGroup(id: Data(repeating: id, count: 16), notAfter: notAfter, usedInviteID: Data(count: 16), pairedContact: paired,
                              openings: [try PendingOpening.make(mode: .compact, series: 1).opening], pairing: record)
    }

    // MARK: - as regras do registro (76.6.1: I-a, I-b, I-c) no `validate()` do grupo

    @Test("validate — o registro com peerR e SEM bound é recusado (I-a); com bound do OUTRO contato também (I-b); o válido passa")
    func validateRecordRules() throws {
        let contact = UUID()
        let bond = PairingBond(peerInviteID: Data(repeating: 7, count: 16), peerCommitment: Data(repeating: 8, count: 32), contact: contact)
        let peerR = Data([0x01, 2, 3, 4, 5, 6, 7, 8, 9])
        let p = PlantedSecret(fill: 0x55)
        #expect(throws: SessionStateError.pairingRecordRule) { try group(id: 1, notAfter: t0, paired: contact, record: p.record(peerR: peerR)) }
        #expect(throws: SessionStateError.pairingRecordRule) { try group(id: 1, notAfter: t0, paired: UUID(), record: p.record(bound: bond)) }
        #expect(throws: SessionStateError.pairingRecordRule) { try group(id: 1, notAfter: t0, paired: nil, record: p.record(bound: bond)) }
        _ = try group(id: 1, notAfter: t0, paired: contact, record: p.record(bound: bond, peerR: peerR))
        _ = try group(id: 1, notAfter: t0, paired: nil, record: p.record())
    }

    @Test("validate — o comprimento do vínculo e do peerR, e os 2 bits altos do peerR (I-c)")
    func validateRecordLengths() throws {
        let contact = UUID()
        let p = PlantedSecret(fill: 0x55)
        func bond(_ inviteID: Int, _ commitment: Int) -> PairingBond {
            PairingBond(peerInviteID: Data(repeating: 7, count: inviteID), peerCommitment: Data(repeating: 8, count: commitment), contact: contact)
        }
        for (id, c) in [(15, 32), (17, 32), (16, 31), (16, 33)] {
            #expect(throws: SessionStateError.pairingRecordRule, "id \(id), compromisso \(c)") {
                try group(id: 1, notAfter: t0, paired: contact, record: p.record(bound: bond(id, c)))
            }
        }
        for bad in [Data(count: 8), Data(count: 10), Data([0x40, 0, 0, 0, 0, 0, 0, 0, 0]), Data([0x80, 0, 0, 0, 0, 0, 0, 0, 0])] {
            #expect(throws: SessionStateError.pairingRecordRule, "peerR \(bad.map { String($0, radix: 16) })") {
                try group(id: 1, notAfter: t0, paired: contact, record: p.record(bound: bond(16, 32), peerR: bad))
            }
        }
    }

    // MARK: - SC-6, SC-6b: o grupo não pareado que vence

    @Test("SC-6 — SessionState.expire: o grupo NÃO pareado vencido sai com o segredo zerado no buffer em que morava; o pareado e o vigente ficam intactos")
    func expireZeroesTheExpiredGroup() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let expired = PlantedSecret(fill: 0x11), paired = PlantedSecret(fill: 0x22)
        let live = PlantedSecret(fill: 0x33)
        let unpaired = try #require(w.state.groups.firstIndex { $0.pairedContact == nil })
        let pairedIdx = try #require(w.state.groups.firstIndex { $0.pairedContact == w.contactA })
        w.state.groups[unpaired].pairing = try expired.record()
        w.state.groups[pairedIdx].pairing = try paired.record()
        w.state.groups.append(try group(id: 9, notAfter: t0 + 40 * 86_400, paired: nil, record: live.record()))
        #expect(!expired.isZero && expired.isIntact)
        w.state.expire(now: date(t0 + 31 * 86_400))
        #expect(expired.isZero, "o segredo do grupo vencido sobreviveu no buffer em que morava")
        #expect(w.state.groups.count == 2, "o vencido não saiu, ou saiu mais que ele")
        #expect(paired.isIntact, "a zeragem é cega: o pareado (que nunca vence) foi zerado")
        #expect(live.isIntact, "a zeragem é cega: o grupo vigente foi zerado")
    }

    @Test("SC-6b — SessionInvitesPart.expire: o vencido sai zerado (sem o snapshot que o segurava); o vigente fica intacto; o dirty liga")
    func partExpireZeroesTheExpiredGroup() throws {
        let expired = PlantedSecret(fill: 0x44), live = PlantedSecret(fill: 0x66)
        var part = SessionInvitesPart(groups: [try group(id: 1, notAfter: t0 + 86_400, paired: nil, record: expired.record()),
                                               try group(id: 2, notAfter: t0 + 25 * 86_400, paired: nil, record: live.record())],
                                      sessionBytes: Data())
        #expect(!part.dirty)
        part.expire(now: date(t0 + 2 * 86_400))
        #expect(expired.isZero, "o segredo do vencido sobreviveu: o snapshot da parte dividiu o buffer e o dropGroups zerou uma cópia")
        #expect(live.isIntact, "a zeragem é cega: o vigente foi zerado")
        #expect(part.groups.count == 1 && part.dirty)
    }

    @Test("SC-6b — o grampo que só baixa o notAfter (sem tirar grupo) continua ligando o dirty, e nada é zerado")
    func partExpireClampStillMarksDirty() throws {
        let live = PlantedSecret(fill: 0x66)
        var part = SessionInvitesPart(groups: [try group(id: 2, notAfter: t0 + 90 * 86_400, paired: nil, record: live.record())], sessionBytes: Data())
        part.expire(now: date(t0))
        #expect(part.dirty, "o grampo baixou o notAfter e a parte não ficou suja")
        #expect(live.isIntact && part.groups.count == 1)
        var steady = SessionInvitesPart(groups: [try group(id: 3, notAfter: t0 + 10 * 86_400, paired: nil, record: nil)], sessionBytes: Data())
        steady.expire(now: date(t0))
        #expect(!steady.dirty, "nada mudou e a parte ficou suja")
    }

    // MARK: - SC-7: o pairGroup

    @Test("SC-7 — pairGroup: o outro grupo pareado ao MESMO contato sai com o segredo zerado; o grupo novo (e o de outro contato) ficam intactos")
    func pairGroupZeroesTheOldPairedGroup() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let old = PlantedSecret(fill: 0x11), fresh = PlantedSecret(fill: 0x22), other = PlantedSecret(fill: 0x33)
        let pairedIdx = try #require(w.state.groups.firstIndex { $0.pairedContact == w.contactA })
        let unpaired = try #require(w.state.groups.firstIndex { $0.pairedContact == nil })
        let freshID = w.state.groups[unpaired].id
        w.state.groups[pairedIdx].pairing = try old.record()
        w.state.groups[unpaired].pairing = try fresh.record()
        w.state.groups.insert(try group(id: 8, notAfter: 0, paired: w.contactB, record: other.record()), at: 0)
        let outcome = try w.state.pairGroup(inviteID: freshID, contact: w.contactA, now: date(t0))
        #expect(outcome == .paired)
        #expect(old.isZero, "o segredo do grupo velho sobreviveu ao pairGroup")
        #expect(fresh.isIntact, "a zeragem é cega: o grupo novo foi zerado")
        #expect(other.isIntact, "a zeragem é cega: o grupo de outro contato foi zerado")
        #expect(w.state.groups.contains { $0.id == freshID && $0.pairedContact == w.contactA && $0.pairing != nil })
    }

    // MARK: - SC-8: o purge (removeContact)

    @Test("SC-8 — purge: o grupo pareado ao contato apagado sai zerado; o do outro contato e o não pareado ficam intactos")
    func purgeZeroesThePairedGroup() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let gone = PlantedSecret(fill: 0x11), kept = PlantedSecret(fill: 0x22), invite = PlantedSecret(fill: 0x33)
        let pairedIdx = try #require(w.state.groups.firstIndex { $0.pairedContact == w.contactA })
        let unpaired = try #require(w.state.groups.firstIndex { $0.pairedContact == nil })
        w.state.groups[pairedIdx].pairing = try gone.record()
        w.state.groups[unpaired].pairing = try invite.record()
        w.state.groups.append(try group(id: 8, notAfter: 0, paired: w.contactB, record: kept.record()))
        w.state.purge(contact: w.contactA)
        #expect(gone.isZero, "o segredo do contato apagado sobreviveu ao purge")
        #expect(kept.isIntact && invite.isIntact, "a zeragem é cega")
        #expect(!w.state.groups.contains { $0.pairedContact == w.contactA })
        #expect(w.state.groups.count == 2)
    }

    // MARK: - SC-9, SC-10: o scrub do estado e o da parte

    @Test("SC-9 — SessionState.scrub: o segredo de todo grupo zerado no buffer em que morava, e os grupos soltos")
    func stateScrubZeroesEveryGroup() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = PlantedSecret(fill: 0x11), b = PlantedSecret(fill: 0x22)
        let pairedIdx = try #require(w.state.groups.firstIndex { $0.pairedContact == w.contactA })
        let unpaired = try #require(w.state.groups.firstIndex { $0.pairedContact == nil })
        w.state.groups[pairedIdx].pairing = try a.record()
        w.state.groups[unpaired].pairing = try b.record()
        w.state.scrub()
        #expect(a.isZero && b.isZero, "o scrub do estado deixou segredo de grupo no buffer")
        #expect(w.state.groups.isEmpty)
    }

    @Test("SC-10 — SessionInvitesPart.scrub (e o recomeço da §62.7): o segredo do grupo não pareado zerado, e os grupos soltos")
    func partScrubZeroesEveryGroup() throws {
        let a = PlantedSecret(fill: 0x11)
        var part = SessionInvitesPart(groups: [try group(id: 1, notAfter: t0, paired: nil, record: a.record())], sessionBytes: Data(repeating: 1, count: 8))
        part.scrub()
        #expect(a.isZero, "o scrub da parte deixou o segredo do grupo no buffer")
        #expect(part.groups.isEmpty && part.sessionBytes.allSatisfy { $0 == 0 })
    }

    // MARK: - SC-11: o fecho

    @Test("SC-11 — closePairing: o segredo zerado no buffer, o registro inteiro (bound, peerR) some, o grupo segue pareado; o de outro grupo fica intacto")
    func closePairingZeroesAndDropsTheRecord() throws {
        let contact = UUID()
        let bond = PairingBond(peerInviteID: Data(repeating: 7, count: 16), peerCommitment: Data(repeating: 8, count: 32), contact: contact)
        let closed = PlantedSecret(fill: 0x11), other = PlantedSecret(fill: 0x22)
        var state = SessionState(groups: [try group(id: 1, notAfter: 0, paired: contact, record: closed.record(bound: bond, peerR: Data([1, 2, 3, 4, 5, 6, 7, 8, 9]))),
                                          try group(id: 2, notAfter: 0, paired: UUID(), record: other.record())],
                                 sessions: [], table: SessionLookupTable())
        state.closePairing(groupID: Data(repeating: 1, count: 16))
        #expect(closed.isZero, "o fecho não zerou o segredo")
        #expect(state.groups[0].pairing == nil, "o registro (com o bound e o peerR) sobreviveu ao fecho")
        #expect(state.groups[0].pairedContact == contact, "o fecho desfez o pareamento")
        #expect(other.isIntact, "a zeragem é cega")
        state.closePairing(groupID: Data(repeating: 1, count: 16))   // idempotente
        state.closePairing(groupID: Data(repeating: 99, count: 16))  // grupo que não existe: nada
        #expect(other.isIntact && state.groups.count == 2)
    }

    // MARK: - SC-12: a disciplina de cópia

    @Test("SC-12 — o scrub() de um work morto não zera o registro VIVO (o copy-on-write): var work = state; work.scrub()")
    func scrubOfACopyLeavesTheLiveRecord() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let live = PlantedSecret(fill: 0x11)
        let unpaired = try #require(w.state.groups.firstIndex { $0.pairedContact == nil })
        w.state.groups[unpaired].pairing = try live.record()
        let state = w.state
        var work = state
        work.scrub()
        #expect(live.isIntact, "o scrub da cópia de trabalho zerou o buffer do estado vivo")
        #expect(state.groups[unpaired].pairing?.secret.bytes.count == 25)
        #expect(work.groups.isEmpty)
    }
}
