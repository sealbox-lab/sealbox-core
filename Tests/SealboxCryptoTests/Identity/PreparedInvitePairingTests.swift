import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A raiz cuja assinatura lança — a Face ID cancelada (`InviteSigner.sign` chama `root.sign`).
private struct CancelledRoot: CompositeSigning {
    func sign(_ message: Data) throws -> Data { throw CancellationError() }
    var publicKey: Data { Data(count: 1984) }
}

/// TASK-76 (U3, 76.6.5): o `PreparedInvite` gera o segredo do código curto e o zera em todo caminho que o solta; o grupo recebe uma CÓPIA, depois do último `throw`.
@Suite("PreparedInvite — o segredo do código curto: o compromisso no convite 0x04, e a zeragem do portador 1 (SC-13)")
struct PreparedInvitePairingTests {
    private let s = CanonicalBundleSerializer()
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func prepared(buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> PreparedInvite {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        return try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                  bundle: fx.bundle, now: now, buffers: buffers)
    }

    /// Um estado com as três chaves estáticas de teste registradas (sem chave não há rótulo, nem colisão).
    private func keyedState() -> SessionState {
        var state = SessionState()
        for mode in [CryptoMode.classic, .compact, .quantum] { state.table.addKey(TestFixtures.sessionKeyID(mode), mode: mode) }
        return state
    }

    private func seen(_ owned: TestOwnedBuffers, _ secret: Data) -> Bool { owned.contents.contains { $0.range(of: secret) != nil } }

    @Test("o convite sai 0x04, com o compromisso do segredo gerado (a abertura confere com a raiz e o id), e a cadeia do convite valida; outro preparado é outro segredo")
    func commitmentIsOfTheGeneratedSecret() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let root = try s.encodeIdentity(fx.fixedRoot)
        let p = try PreparedInvite(root: fx.root, encodedRoot: root, usedInviteID: Invite.noUsedInviteID, bundle: fx.bundle, now: now)
        let c = try #require(p.invite.commitment)
        #expect(PairingCommitment.opens(c, encodedRoot: root, inviteID: p.invite.id, r: p.pairingSecret.r, nonce: p.pairingSecret.nonce))
        #expect(InviteChain().validate(try TestFixtures.withInvite(fx.bundle, p.invite), now: now) == .valid)
        let other = try PreparedInvite(root: fx.root, encodedRoot: root, usedInviteID: Invite.noUsedInviteID, bundle: fx.bundle, now: now)
        #expect(other.pairingSecret.bytes != p.pairingSecret.bytes && other.invite.commitment != c)
    }

    @Test("SC-13 (a) — a Face ID cancelada: o init lança e o buffer do segredo (do provedor) está todo zero; o controle: no init que dá certo o provedor guarda o segredo")
    func cancelledSigningZeroesTheSecret() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let owned = TestOwnedBuffers()
        #expect(throws: CancellationError.self) {
            _ = try PreparedInvite(root: CancelledRoot(), encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                   bundle: fx.bundle, now: now, buffers: owned.make)
        }
        #expect(owned.count == 1, "o segredo nasce num único buffer do provedor")
        #expect(owned.contents[0].allSatisfy { $0 == 0 }, "a assinatura lançou e o segredo ficou no buffer")
        let ok = TestOwnedBuffers()
        let p = try prepared(buffers: ok.make)
        #expect(ok.count == 1 && ok.owns(p.pairingSecret.bytes) && ok.contents[0] == p.pairingSecret.bytes && ok.contents[0].contains { $0 != 0 })
    }

    @Test("SC-13 (b) — o sucesso: addInvite e scrubSecret zeram o buffer do PreparedInvite, e o segredo do grupo segue íntegro (a cópia própria, nenhum COW zerou o dele); o mesmo na SessionInvitesPart")
    func addInviteGivesTheGroupItsOwnCopy() throws {
        for onPart in [false, true] {
            let owned = TestOwnedBuffers()
            var p = try prepared(buffers: owned.make)
            let original = Data(scrubbableCopyOf: p.pairingSecret.bytes)   // cópia PRÓPRIA: uma referência ao Data do preparado dispararia o copy-on-write do scrub
            var kept: Data?
            if onPart {
                var part = SessionInvitesPart()
                try part.addInvite(p)
                kept = part.groups[0].pairing?.secret.bytes
            } else {
                var state = keyedState()
                try state.addInvite(p, pairedWith: nil, now: now)
                kept = state.groups[0].pairing?.secret.bytes
            }
            #expect(kept == original, "o grupo não recebeu o segredo do preparado")
            p.scrubSecret()
            #expect(owned.contents[0].allSatisfy { $0 == 0 }, "o scrubSecret não zerou o buffer do preparado (parte: \(onPart)): o grupo dividia o Data com ele")
            #expect(p.pairingSecret.bytes.allSatisfy { $0 == 0 })
        }
    }

    @Test("SC-13 (d) — a colisão de rótulo: nenhum buffer do provedor DO GRUPO guarda o segredo e o estado é o de antes; o controle: sem colisão o teste ENXERGA o segredo na cópia do grupo (M82)")
    func labelCollisionLeavesNoCopy() throws {
        let owner = UUID()
        let preparedInvite = try prepared()
        // o 1º convite pareia (suas aberturas entram na tabela); o 2º, com as MESMAS aberturas, colide
        var state = keyedState()
        let control = TestOwnedBuffers()
        try state.addInviteGroup(id: preparedInvite.invite.id, notAfter: preparedInvite.invite.notAfter, usedInviteID: preparedInvite.invite.usedInviteID,
                                 openings: preparedInvite.openings, secret: preparedInvite.pairingSecret, pairedWith: owner, buffers: control.make, now: now)
        #expect(seen(control, preparedInvite.pairingSecret.bytes), "o controle: o teste não enxerga o segredo na cópia do grupo")
        let before = state
        let owned = TestOwnedBuffers()
        #expect(throws: SessionLookupTable.TableError.labelCollision) {
            try state.addInviteGroup(id: Data(repeating: 0x42, count: 16), notAfter: preparedInvite.invite.notAfter, usedInviteID: Invite.noUsedInviteID,
                                     openings: preparedInvite.openings, secret: preparedInvite.pairingSecret, pairedWith: nil, buffers: owned.make, now: now)
        }
        #expect(!seen(owned, preparedInvite.pairingSecret.bytes), "a colisão de rótulo soltou a cópia do segredo sem zerar")
        #expect(state == before)
    }

    @Test("SC-13 (e) — o init do grupo que lança na SessionInvitesPart (aberturas do mesmo modo e série): nenhum buffer do provedor guarda o segredo, a parte não muda; o controle: com aberturas distintas o teste o enxerga (M83)")
    func throwingGroupInitOnThePartLeavesNoCopy() throws {
        let p = try prepared()
        var part = SessionInvitesPart()
        let id = Data(repeating: 0x33, count: 16)
        let duplicated = [try PendingOpening.make(mode: .compact, series: 1), try PendingOpening.make(mode: .compact, series: 1)]
        let owned = TestOwnedBuffers()
        #expect(throws: SessionStateError.duplicateOpening) {
            try part.addInvite(id: id, notAfter: 1, usedInviteID: Invite.noUsedInviteID, openings: duplicated, secret: p.pairingSecret, buffers: owned.make)
        }
        #expect(!seen(owned, p.pairingSecret.bytes), "o init do grupo lançou e a cópia do segredo ficou no buffer")
        #expect(part.groups.isEmpty && !part.dirty)
        let control = TestOwnedBuffers()
        try part.addInvite(id: id, notAfter: 1, usedInviteID: Invite.noUsedInviteID, openings: p.openings, secret: p.pairingSecret, buffers: control.make)
        #expect(seen(control, p.pairingSecret.bytes), "o controle: o teste não enxerga o segredo na cópia do grupo")
    }

    @Test("o vínculo do respondedor (76.7): o peer entra em bound só quando o convite responde a esse contato; o peer de outro contato, ou sem pareamento, vira bound = nil")
    func bondOnlyForTheAnsweredContact() throws {
        let contact = UUID()
        let bond = PairingBond(peerInviteID: Data(repeating: 1, count: 16), peerCommitment: Data(repeating: 2, count: 32), contact: contact)
        let p = try prepared()
        var withBond = keyedState()
        try withBond.addInvite(p, pairedWith: contact, peer: bond, now: now)
        #expect(withBond.groups[0].pairing?.bound == bond && withBond.groups[0].pairedContact == contact && withBond.groups[0].pairing?.peerR == nil)
        try withBond.validate()
        for (paired, peer) in [(UUID(), bond), (nil, bond), (contact, nil)] as [(UUID?, PairingBond?)] {
            var state = keyedState()
            try state.addInvite(try prepared(), pairedWith: paired, peer: peer, now: now)
            #expect(state.groups[0].pairing != nil && state.groups[0].pairing?.bound == nil)
        }
    }
}
