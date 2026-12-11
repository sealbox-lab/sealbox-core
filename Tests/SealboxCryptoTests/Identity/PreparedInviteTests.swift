import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// D2.3d — o convite emitido FORA do lock (§19.11, §19.13: a raiz pede Face ID) e gravado no estado de sessão sob o lock (§19.14).
@Suite("PreparedInvite — o convite emitido fora do lock e gravado no estado de sessão (§19.13, §19.14)")
struct PreparedInviteTests {
    private let s = CanonicalBundleSerializer()
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("os campos — id de 16 B, validade = emissão + 30 dias, o convite respondido, as públicas das seis privadas na ordem fixa; a raiz do bundle verifica a assinatura; outro preparado é outro convite")
    func fields() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let used = Data(repeating: 0x5A, count: 16)
        let p = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: used,
                                   bundle: fx.bundle, now: now)
        #expect(p.invite.id.count == 16 && p.invite.id != Data(count: 16))
        #expect(PreparedInvite.validity == 2_592_000 && p.invite.notAfter == 1_800_000_000 + 2_592_000)
        #expect(p.invite.usedInviteID == used)
        #expect(p.openings.map(\.inviteOpening) == p.invite.openings)
        #expect(InviteChain().validate(try TestFixtures.withInvite(fx.bundle, p.invite), now: now) == .valid)
        let other = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                       bundle: fx.bundle, now: now)
        #expect(other.invite.usedInviteID == Invite.noUsedInviteID && other.invite.id != p.invite.id)
        #expect(other.openings.map(\.inviteOpening) != p.openings.map(\.inviteOpening))
    }

    @Test("K1-3 (G4 r25) — o convite emitido com o relógio antes de 1970: não derruba o processo (`UInt64(Double)` negativo é trap), e a validade conta de 0")
    func clockBefore1970DoesNotTrap() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let p = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                   bundle: fx.bundle, now: Date(timeIntervalSince1970: -86_400))
        #expect(p.invite.notAfter == PreparedInvite.validity)
    }

    @Test("sem entropia para o id o convite não nasce: lança o erro único, e nenhum id de 16 zeros sai assinado (G4 r23, KC1)")
    func noEntropyNoInvite() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        #expect(throws: SecureRandomError.entropyUnavailable) {
            _ = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                   bundle: fx.bundle, now: now, random: .failing)
        }
    }

    @Test("addInvite — o grupo com o id, a validade e o convite respondido do preparado e as seis privadas, e a janela 0…`openingWindow` − 1 de rótulos de início de cada abertura na tabela, sem contato (§19.17.3); pareado na emissão, o contato entra no grupo e nas 6 × `openingWindow` entradas")
    func addInvite() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let used = Data(repeating: 0x33, count: 16)
        let p = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), usedInviteID: used,
                                   bundle: fx.bundle, now: now)
        var state = SessionState()
        // §19.18.4: as chaves estáticas de teste registradas antes — sem chave não há rótulo
        for mode in [CryptoMode.classic, .compact, .quantum] { state.table.addKey(TestFixtures.sessionKeyID(mode), mode: mode) }
        try state.addInvite(p, pairedWith: nil, now: now)
        let group = try #require(state.groups.first)
        #expect(state.groups.count == 1 && group.id == p.invite.id && group.notAfter == p.invite.notAfter)
        #expect(group.usedInviteID == used && group.pairedContact == nil)
        #expect(group.openings == p.openings.map(\.opening))
        for o in p.openings {
            let mode = o.opening.key.publicKey.mode, keyID = TestFixtures.sessionKeyID(mode)
            for counter in 0..<SessionDerivation.openingWindow {
                let label = SessionDerivation.openingLabel(publicKey: o.publicKeyBytes, counter: counter, keyID: keyID)
                let expected = SessionLookupTable.Lookup.unpairedOpening(mode: mode, series: o.opening.series, counter: counter,
                                                                         keyID: keyID)
                #expect(state.lookup(label) == expected)
            }
            #expect(state.lookup(SessionDerivation.openingLabel(publicKey: o.publicKeyBytes, counter: SessionDerivation.openingWindow, keyID: keyID)) == .miss)
        }
        #expect(state.table.allPositions.isEmpty, "o convite não pareado não deixa posição na tabela (§62)")
        let contact = UUID()
        var paired = SessionState()
        for mode in [CryptoMode.classic, .compact, .quantum] { paired.table.addKey(TestFixtures.sessionKeyID(mode), mode: mode) }
        try paired.addInvite(p, pairedWith: contact, now: now)
        #expect(paired.groups.map(\.pairedContact) == [contact])
        let pairedPositions = paired.table.allPositions.filter { $0.form == .opening && $0.contact == contact }
        #expect(pairedPositions.count == 6 * Int(SessionDerivation.openingWindow))
    }
}
