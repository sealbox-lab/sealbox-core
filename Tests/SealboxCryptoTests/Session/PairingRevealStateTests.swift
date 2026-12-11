import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O estado da revelação do código curto (TASK-76, spec v2.11, 76.3.6, 76.6.1, 76.7; U4): `bindAndReveal`, `acceptPeerReveal`, `pairingStanding` e o `judge`. Puro sobre o `SessionState`:
/// o convite gravado do contato entra como um `Invite` de fixture e a abertura do compromisso como um fecho injetado — a fachada os liga ao grafo (PairingCodeFacadeTests).
@Suite("Revelação do código curto no SessionState — papéis, vínculo único, ordem das recusas, idempotência e o veredito do texto")
struct PairingRevealStateTests {
    private let contact = UUID()
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private struct Probe: Error {}

    /// Um estado com UM grupo meu: pareado (ou não) com `contact`, com ou sem registro, com ou sem vínculo e `peerR`. `usedInviteID` zeros ⇒ convite meu (iniciador); senão respondi a esse id.
    private func world(paired: Bool = true, answering: Data = Invite.noUsedInviteID, record: Bool = true, bound: PairingBond? = nil,
                       peerR: Data? = nil, secret: PairingSecret? = nil) throws -> (state: SessionState, groupID: Data) {
        let id = Data((0..<16).map { _ in UInt8.random(in: 1...255) })
        let sec = try secret ?? PairingSecret.generate()
        let group = try IssuedInviteGroup(id: id, notAfter: 1_900_000_000, usedInviteID: answering, pairedContact: paired ? contact : nil,
                                          openings: [try PendingOpening.make(mode: .compact, series: 1).opening],
                                          pairing: record ? PairingRecord(secret: sec, bound: bound, peerR: peerR) : nil)
        return (SessionState(groups: [group]), id)
    }

    private func theirInvite(answering groupID: Data = Invite.noUsedInviteID, commitment: Bool = true) throws -> Invite {
        try TestFixtures.makeInvite(usedInviteID: groupID, commitment: commitment ? Data(repeating: 0x33, count: 32) : nil)
    }

    private func bond(_ invite: Invite) -> PairingBond { PairingBond(peerInviteID: invite.id, peerCommitment: invite.commitment ?? Data(repeating: 0x33, count: 32), contact: contact) }
    private func peerR(_ b: UInt8 = 0x21) -> Data { Data([0x01, b, b, b, b, b, b, b, b]) }
    private func record(_ s: SessionState) -> PairingRecord? { s.groups.first?.pairing }

    private func reveal(from: Data, to: Data, r: Data = Data([0x02, 1, 2, 3, 4, 5, 6, 7, 8])) throws -> PairingReveal {
        try #require(PairingReveal(meuInviteID: from, idDoOutro: to, r: r, nonce: Data(repeating: 0x44, count: 16)))
    }

    /// Se `pattern` aparece nos bytes brutos de `raw` (o molde de `SecureScrubTests.scrubsInlineDataInPlace` para `Data` ≤ 14 B inline).
    private func contains(_ raw: UnsafeRawBufferPointer, _ pattern: [UInt8]) -> Bool {
        guard raw.count >= pattern.count else { return false }
        return (0...(raw.count - pattern.count)).contains { i in (0..<pattern.count).allSatisfy { raw[i + $0] == pattern[$0] } }
    }

    // MARK: - PairingRevealMaterial.scrub (F-05)

    @Test("PairingRevealMaterial.scrub zera r no lugar (inline no valor) sem tocar o segredo do grupo (F-05)")
    func pairingRevealMaterialScrubZeroesR() throws {
        let rBytes: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]   // R[0] & 0xC0 == 0
        let nonceBytes: [UInt8] = (0..<PairingSecret.nonceLength).map { UInt8(0xA0 + $0) }
        let secret = try #require(PairingSecret(bytes: Data(rBytes + nonceBytes)))
        var (state, gid) = try world(secret: secret)
        let first = try theirInvite(answering: gid)
        var material = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in first })
        #expect(material.r == Data(rBytes) && material.r.contains(where: { $0 != 0 }))
        #expect(withUnsafeBytes(of: &material) { contains($0, rBytes) }, "o R de 9 B não está inline no valor — o teste não mede a zeragem física")
        material.scrub()
        #expect(material.r == Data(count: PairingSecret.rLength), "scrub() não zerou material.r")
        #expect(!withUnsafeBytes(of: &material) { contains($0, rBytes) }, "scrub() deixou os bytes crus de R no valor de PairingRevealMaterial")
        #expect(record(state)?.secret.r == Data(rBytes), "scrub() da cópia local tocou o segredo vivo do grupo")
    }

    @Test("PairingRevealMaterial.scrub zera nonce fisicamente no backing buffer (Data(bytesNoCopy:) e bindAndReveal) sem tocar o segredo do grupo (F-05)")
    func pairingRevealMaterialScrubZeroesNonce() throws {
        let rBytes: [UInt8] = [0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9A]   // R[0] & 0xC0 == 0
        let nonceBytes: [UInt8] = (0..<PairingSecret.nonceLength).map { UInt8(0xB0 + $0) }
        // (1) Prova física F-05 sobre buffer do teste (16 B > 14 B ⇒ heap sem inline)
        let nonceBuffer = UnsafeMutableRawBufferPointer.allocate(byteCount: PairingSecret.nonceLength, alignment: 1)
        defer { nonceBuffer.deallocate() }
        nonceBuffer.copyBytes(from: nonceBytes)
        var direct = PairingRevealMaterial(
            myInviteID: Data(repeating: 0x01, count: 16),
            peerInviteID: Data(repeating: 0x02, count: 16),
            r: Data(rBytes),
            nonce: Data(bytesNoCopy: nonceBuffer.baseAddress!, count: PairingSecret.nonceLength, deallocator: .none)
        )
        #expect(nonceBuffer.elementsEqual(nonceBytes), "o controle do buffer de nonce falhou")
        #expect(direct.nonce.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(nonceBuffer.baseAddress!),
                "PairingRevealMaterial não preservou o backing buffer do nonce")
        direct.scrub()
        #expect(nonceBuffer.allSatisfy { $0 == 0 }, "scrub() não zerou fisicamente o backing buffer de nonce")
        #expect(direct.nonce == Data(count: PairingSecret.nonceLength), "scrub() não zerou material.nonce")

        // (2) Caminho real via bindAndReveal: zera a memória física do heap sem tocar o segredo vivo do grupo
        let secret = try #require(PairingSecret(bytes: Data(rBytes + nonceBytes)))
        var (state, gid) = try world(secret: secret)
        let first = try theirInvite(answering: gid)
        var material = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in first })
        let nonceAddr = material.nonce.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(nonceAddr != 0)
        let beforePtr = UnsafeRawPointer(bitPattern: nonceAddr)!
        #expect((0..<PairingSecret.nonceLength).allSatisfy { beforePtr.load(fromByteOffset: $0, as: UInt8.self) == nonceBytes[$0] })
        material.scrub()
        let afterPtr = UnsafeRawPointer(bitPattern: nonceAddr)!
        #expect((0..<PairingSecret.nonceLength).allSatisfy { afterPtr.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "scrub() não zerou a memória física de nonce devolvido por bindAndReveal")
        withExtendedLifetime(material) {}
        #expect(material.nonce == Data(count: PairingSecret.nonceLength))
        #expect(record(state)?.secret.nonce == Data(nonceBytes), "scrub() da cópia local tocou o segredo vivo do grupo")
    }

    // MARK: - bindAndReveal (PR-4, PR-5, PR-7, PR-20, PR-24, PR-28, PR-15)

    @Test("o INICIADOR: a 1ª chamada grava o vínculo (a cópia do convite do outro) e devolve R e nonce do segredo; a 2ª devolve os MESMOS e não regrava o vínculo, mesmo com outro convite no bundle (PR-8, PR-20, M41)")
    func initiatorBindsOnceAndIsIdempotent() throws {
        let secret = try PairingSecret.generate()
        var (state, gid) = try world(secret: secret)
        let first = try theirInvite(answering: gid)
        let m1 = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in first })
        #expect(m1.r == secret.r && m1.nonce == secret.nonce && m1.myInviteID == gid && m1.peerInviteID == first.id)
        #expect(record(state)?.bound == bond(first))
        let other = try theirInvite(answering: gid)   // o `insert` da mesma raiz regravou o bundle com OUTRO convite
        var calls = 0
        let m2 = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in calls += 1; return other })
        #expect(m2.r == m1.r && m2.nonce == m1.nonce && m2.peerInviteID == first.id)
        #expect(record(state)?.bound == bond(first), "o vínculo foi regravado (escrita única violada)")
        #expect(calls == 0, "com vínculo o papel sai SÓ do grupo: o bundle gravado não é lido (M69)")
    }

    @Test("PR-5: a revelação num grupo NÃO pareado é notPaired ANTES de qualquer papel (o bundle nem é lido) e nada muda; pareado com OUTRO contato, alreadyBound; grupo que não existe, groupNotFound")
    func refusalsBeforeTheRole() throws {
        var (state, gid) = try world(paired: false)
        let before = state
        #expect(throws: PairingCodeError.notPaired) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in throw Probe() }) }
        #expect(state == before, "o grupo não pareado foi mexido (o pairGroup, a série consumida)")
        var (paired, pid) = try world()
        #expect(throws: PairingCodeError.alreadyBound) { _ = try paired.bindAndReveal(groupID: pid, answering: UUID(), peerInvite: { _ in throw Probe() }) }
        #expect(throws: PairingCodeError.groupNotFound) { _ = try paired.bindAndReveal(groupID: Data(count: 16), answering: contact, peerInvite: { _ in throw Probe() }) }
    }

    @Test("o iniciador sem papel (o convite do outro não responde ao meu = o cruzado pareado por outro caminho) é noRole; o legado 0x03, peerHasNoCommitment; nada é gravado (PR-4b b, PR-15)")
    func initiatorWithoutRole() throws {
        var (state, gid) = try world()
        let before = state
        let crossed = try theirInvite(answering: Invite.noUsedInviteID)
        #expect(throws: PairingCodeError.noRole) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in crossed }) }
        let legacy = try theirInvite(answering: gid, commitment: false)
        #expect(throws: PairingCodeError.peerHasNoCommitment) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in legacy }) }
        #expect(throws: PairingCodeError.peerHasNoCommitment) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in nil }) }
        #expect(state == before)
    }

    @Test("o RESPONDEDOR só revela depois de aceitar a abertura do outro: sem peerR, revealNotYet e o segredo não sai; com peerR, devolve R e nonce (PR-24, M38)")
    func responderRevealsOnlyAfterAccepting() throws {
        let theirs = try theirInvite()
        var (state, gid) = try world(answering: theirs.id, bound: bond(theirs))
        #expect(throws: PairingCodeError.revealNotYet) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in throw Probe() }) }
        var (ready, rid) = try world(answering: theirs.id, bound: bond(theirs), peerR: peerR())
        let m = try ready.bindAndReveal(groupID: rid, answering: contact, peerInvite: { _ in throw Probe() })
        #expect(m.peerInviteID == theirs.id && m.r.count == 9 && m.nonce.count == 16)
    }

    @Test("o respondedor SEM a cópia (f″, PR-28): peerHasNoCommitment se o convite era o 0x03, revealBeforeInvite se o bundle já traz o 0x04; o vínculo NUNCA nasce depois (I-e)")
    func responderWithoutTheCopy() throws {
        var (state, gid) = try world(answering: Data(repeating: 0x77, count: 16))
        let before = state
        let legacy = try theirInvite(commitment: false), modern = try theirInvite()
        #expect(throws: PairingCodeError.peerHasNoCommitment) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in legacy }) }
        #expect(throws: PairingCodeError.revealBeforeInvite) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in modern }) }
        #expect(state == before)
        #expect(throws: PairingCodeError.revealBeforeInvite) { _ = try state.acceptPeerReveal(try reveal(from: modern.id, to: gid), peerInvite: { _ in modern }, opens: { _ in true }) }
        #expect(state == before, "a revelação criou o vínculo do respondedor depois do nascimento")
    }

    @Test("grupo pareado SEM registro: o convite do outro legado é peerHasNoCommitment (PR-15); com compromisso, alreadyBound (registro fechado, B15)")
    func pairedGroupWithoutRecord() throws {
        var (state, gid) = try world(record: false)
        #expect(throws: PairingCodeError.peerHasNoCommitment) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in try theirInvite(commitment: false) }) }
        #expect(throws: PairingCodeError.alreadyBound) { _ = try state.bindAndReveal(groupID: gid, answering: contact, peerInvite: { _ in try theirInvite(answering: gid) }) }
    }

    // MARK: - acceptPeerReveal (PR-9, PR-10, PR-23, PR-24, PR-25)

    @Test("o iniciador que ainda não revelou recebe a revelação do outro: revealNotYet e nada é gravado (PR-24, M39); notPaired e groupNotFound antes (PR-9)")
    func initiatorMustHaveRevealedFirst() throws {
        let theirs = try theirInvite()
        var (state, gid) = try world()
        let before = state
        let mine = try theirInvite(answering: gid)
        #expect(throws: PairingCodeError.revealNotYet) { _ = try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid), peerInvite: { _ in mine }, opens: { _ in true }) }
        #expect(state == before)
        var (unpaired, uid) = try world(paired: false)
        #expect(throws: PairingCodeError.notPaired) { _ = try unpaired.acceptPeerReveal(try reveal(from: theirs.id, to: uid), peerInvite: { _ in throw Probe() }, opens: { _ in true }) }
        #expect(throws: PairingCodeError.groupNotFound) { _ = try state.acceptPeerReveal(try reveal(from: theirs.id, to: Data(count: 16)), peerInvite: { _ in throw Probe() }, opens: { _ in true }) }
    }

    @Test("a abertura confere SÓ contra a CÓPIA do vínculo: o id da revelação ≠ bound.peerInviteID é alreadyBound (M78, M79) sem sequer abrir o compromisso; opens que recusa é commitmentMismatch; nada é gravado")
    func acceptChecksTheCopy() throws {
        let theirs = try theirInvite()
        let secret = try PairingSecret.generate()
        var (state, gid) = try world(bound: bond(theirs), secret: secret)
        let before = state
        var opened = 0
        #expect(throws: PairingCodeError.alreadyBound) {
            _ = try state.acceptPeerReveal(try reveal(from: Data(repeating: 0x99, count: 16), to: gid), peerInvite: { _ in throw Probe() }, opens: { _ in opened += 1; return true })
        }
        #expect(opened == 0, "o compromisso foi aberto para um id que não é o da cópia")
        #expect(throws: PairingCodeError.commitmentMismatch) {
            _ = try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid), peerInvite: { _ in throw Probe() }, opens: { _ in false })
        }
        #expect(state == before)
    }

    @Test("aceitar grava só o peerR e devolve a SAS = R próprio ⊕ peerR; o mesmo R de novo é idempotente (PR-10); outro R, alreadyBound (M20); o respondedor aceita ANTES de revelar e o estado passa o validate (PR-23)")
    func acceptStoresPeerROnlyOnce() throws {
        let theirs = try theirInvite()
        let secret = try PairingSecret.generate()
        var (state, gid) = try world(answering: theirs.id, bound: bond(theirs), secret: secret)   // o respondedor: o vínculo nasceu com o grupo
        let r = Data([0x02, 1, 2, 3, 4, 5, 6, 7, 8])
        let sas = try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid, r: r), peerInvite: { _ in throw Probe() }, opens: { $0 == bond(theirs) })
        #expect(sas == (try PairingSAS.code(secret.r, r)))
        #expect(record(state)?.peerR == r && record(state)?.bound == bond(theirs))
        try state.validate()   // peerR != nil ⇒ bound != nil, ainda sem ter revelado
        let again = try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid, r: r), peerInvite: { _ in throw Probe() }, opens: { _ in Issue.record("reabriu o compromisso"); return false })
        #expect(again == sas)
        let other = Data([0x03, 9, 9, 9, 9, 9, 9, 9, 9])
        #expect(throws: PairingCodeError.alreadyBound) { _ = try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid, r: other), peerInvite: { _ in throw Probe() }, opens: { _ in true }) }
        #expect(record(state)?.peerR == r, "o R do outro foi trocado depois de aceito")
    }

    @Test("PR-4: a SAS muda quando QUALQUER dos dois R muda")
    func sasChangesWithEitherR() throws {
        let theirs = try theirInvite()
        func sas(mine: PairingSecret, theirR: Data) throws -> Data {
            var (state, gid) = try world(answering: theirs.id, bound: bond(theirs), secret: mine)
            return try state.acceptPeerReveal(try reveal(from: theirs.id, to: gid, r: theirR), peerInvite: { _ in throw Probe() }, opens: { _ in true })
        }
        let a = try PairingSecret.generate(), b = try PairingSecret.generate()
        let base = try sas(mine: a, theirR: peerR(0x21))
        #expect(try sas(mine: a, theirR: peerR(0x22)) != base)
        #expect(try sas(mine: b, theirR: peerR(0x21)) != base)
    }

    // MARK: - pairingStanding e judge (TX-6, TX-7, TX-13)

    @Test("pairingStanding: com vínculo é roleful (a SAS só com o peerR); o iniciador ainda não vinculado mas respondido é roleful sem SAS; o convite do outro que não responde ao meu é crossed; sem grupo, crossed só com usedInviteID zeros; registro fechado é closed; legado, unavailable")
    func standingMatrix() throws {
        let theirs = try theirInvite()
        let secret = try PairingSecret.generate()
        let bound = try world(answering: theirs.id, bound: bond(theirs), peerR: peerR(), secret: secret)
        let s1 = try bound.state.pairingStanding(contact: contact, peerInvite: { _ in throw Probe() })
        #expect(s1 == .roleful(myInviteID: bound.groupID, peerInviteID: theirs.id, sas: try PairingSAS.code(secret.r, peerR()), role: .responder))
        let boundInitiator = try world(bound: bond(theirs), peerR: peerR(), secret: secret)   // o papel sai do usedInviteID do grupo (zeros ⇒ iniciador), mesmo com vínculo
        #expect(try boundInitiator.state.pairingStanding(contact: contact, peerInvite: { _ in throw Probe() }) == .roleful(myInviteID: boundInitiator.groupID, peerInviteID: theirs.id, sas: try PairingSAS.code(secret.r, peerR()), role: .initiator))
        let unbound = try world()
        let answered = try theirInvite(answering: unbound.groupID)
        #expect(try unbound.state.pairingStanding(contact: contact, peerInvite: { _ in answered }) == .roleful(myInviteID: unbound.groupID, peerInviteID: answered.id, sas: nil, role: .initiator))
        #expect(try unbound.state.pairingStanding(contact: contact, peerInvite: { _ in try theirInvite() }) == .crossed)
        #expect(try unbound.state.pairingStanding(contact: contact, peerInvite: { _ in try theirInvite(commitment: false) }) == .unavailable(.peerHasNoCommitment))
        #expect(try SessionState().pairingStanding(contact: contact, peerInvite: { _ in try theirInvite() }) == .crossed)
        #expect(try SessionState().pairingStanding(contact: contact, peerInvite: { _ in try theirInvite(answering: Data(repeating: 5, count: 16)) }) == .unavailable(.groupNotFound))
        #expect(try world(record: false).state.pairingStanding(contact: contact, peerInvite: { _ in try theirInvite() }) == .closed)
        let noCopy = try world(answering: theirs.id)
        #expect(try noCopy.state.pairingStanding(contact: contact, peerInvite: { _ in try theirInvite() }) == .unavailable(.revealBeforeInvite))
    }

    @Test("judge: a SAS e os ids do registro dão match; SAS diferente, mismatch; ids de outra sessão, otherPairing (não mismatch); sem peerR, notReady; fechado, alreadyDone; o corpo constante só vale no cruzado")
    func judgeMatrix() throws {
        let mine = Data(repeating: 0xA1, count: 16), peer = Data(repeating: 0xB2, count: 16), sas = Data(repeating: 0x05, count: 9)
        let standing = PairingStanding.roleful(myInviteID: mine, peerInviteID: peer, sas: sas, role: .initiator)
        func body(_ s: Data, from: Data, to: Data) throws -> Data { try #require(PairingCodeBody.make(sas: s, myInviteID: from, peerInviteID: to)) }
        #expect(standing.judge(try body(sas, from: peer, to: mine)) == .match)   // a mensagem do OUTRO: o id dele (peer) primeiro, o meu depois
        #expect(standing.judge(try body(Data(repeating: 0x06, count: 9), from: peer, to: mine)) == .mismatch)
        #expect(standing.judge(try body(sas, from: mine, to: peer)) == .otherPairing)   // os ids trocados de lugar
        #expect(standing.judge(try body(sas, from: Data(repeating: 0xC3, count: 16), to: mine)) == .otherPairing)
        #expect(standing.judge(PairingCodeBody.crossed()) == .otherPairing)
        #expect(PairingStanding.roleful(myInviteID: mine, peerInviteID: peer, sas: nil, role: .initiator).judge(try body(sas, from: peer, to: mine)) == .notReady)
        #expect(PairingStanding.closed.judge(try body(sas, from: peer, to: mine)) == .alreadyDone)
        #expect(PairingStanding.unavailable(.peerHasNoCommitment).judge(PairingCodeBody.crossed()) == .otherPairing)
        #expect(PairingStanding.crossed.judge(PairingCodeBody.crossed()) == .match)
        #expect(PairingStanding.crossed.judge(try body(sas, from: peer, to: mine)) == .otherPairing)
    }
}
