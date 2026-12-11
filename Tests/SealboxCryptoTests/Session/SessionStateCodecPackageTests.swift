import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// AT79-02 / AT91-02 (TASK-35; SPEC-ENTREGA-NO-CONVITE-3011-v1.13 §6.1, §6.3, §10.2, §16.1.3):
/// formato SBXT 0x09 (pacote emitido só na 1.ª parte), ordem única de erros, compatibilidade 0x08 sem decodificar sessões,
/// F10 (`pairGroup` apaga `package` e round-trip `==`), `SessionInvitesPart` e teste (b) da premissa da época.
@Suite("SBXT 0x09 — pacote emitido no grupo aberto, ordem de erros, F10 e premissa da época")
struct SessionStateCodecPackageTests {
    private let codec = SessionStateCodec()
    private let t0: UInt64 = 1_800_000_000

    private func openings(_ count: Int = 1) throws -> [IssuedOpening] {
        (1...count).map { s in IssuedOpening(series: UInt32(s), key: .compact(Curve25519.KeyAgreement.PrivateKey())) }
    }

    private func group(id: UInt8, paired: UUID? = nil, openings n: Int = 1,
                       pairing: PairingRecord? = nil, package: SessionState.IssuedPackage? = nil) throws -> IssuedInviteGroup {
        try IssuedInviteGroup(id: Data(repeating: id, count: 16), notAfter: t0 + 30 * 86_400,
                              usedInviteID: Data(count: 16), pairedContact: paired,
                              openings: try openings(n), pairing: pairing, package: package)
    }

    private func stateOf(_ groups: [IssuedInviteGroup]) -> SessionState {
        SessionState(groups: groups, sessions: [], table: SessionLookupTable())
    }

    private func be32(_ d: Data, _ at: Int) -> Int {
        Int(UInt32(d[at]) << 24 | UInt32(d[at + 1]) << 16 | UInt32(d[at + 2]) << 8 | UInt32(d[at + 3]))
    }

    private func invitesRange(_ wire: Data) -> (at: Int, length: Int) { (9, be32(wire, 5)) }

    private func withInvites(_ wire: Data, _ body: Data) -> Data {
        let p = invitesRange(wire)
        return Data(wire.prefix(5)) + BE.u32(UInt32(body.count)) + body + Data(wire.suffix(from: p.at + p.length))
    }

    private func secret(_ tag: UInt8) -> Data { Data([tag & 0x3F]) + Data(repeating: tag, count: 24) }

    // MARK: - F1: round-trip e offsets fixos (flag 0 e 1, zeros e máximos u32/u64)

    @Test("F1 — 0x09: flag 0 (1 B) e flag 1 (13 B: época u32 BE ‖ validade u64 BE), inclusive 0 e máximos, com e sem registro")
    func layoutAndRoundTripWithPackages() throws {
        let cases: [SessionState.IssuedPackage?] = [
            nil,
            SessionState.IssuedPackage(certEpoch: 0, notAfter: 0),
            SessionState.IssuedPackage(certEpoch: 7, notAfter: 1_820_000_000),
            SessionState.IssuedPackage(certEpoch: UInt32.max, notAfter: UInt64.max),
        ]
        for (idx, pkg) in cases.enumerated() {
            let g = try group(id: UInt8(idx + 1), package: pkg)
            let state = stateOf([g])
            let wire = try codec.encode(state)
            #expect(wire.prefix(4) == Data("SBXT".utf8) && wire[4] == 0x09)
            // magic 4 + versão 1 + LP 4 + contagem 4 + (id 16 + notAfter 8 + used 16 + contact 16) = 13 + 56 = 69
            let flagAt = 13 + 56
            if let pkg {
                #expect(wire[flagAt] == 0x01)
                #expect(wire.subdata(in: flagAt + 1 ..< flagAt + 5) == BE.u32(pkg.certEpoch))
                #expect(wire.subdata(in: flagAt + 5 ..< flagAt + 13) == BE.u64(pkg.notAfter))
            } else {
                #expect(wire[flagAt] == 0x00)
            }
            let decoded = try codec.decode(wire)
            #expect(decoded == state)
            #expect(decoded.issuedPackage(inviteID: g.id) == pkg)
            #expect(try codec.encode(decoded) == wire)
        }
    }

    // MARK: - F2: recusas estritas e ordem única dos erros (§6.3)

    @Test("F2 — flag inválida (badFlag), truncamento nos 12 bytes (short), pacote com contato no encode/decode (pairedInInvites) e ordem dos erros")
    func strictPackageDecodeAndErrorOrder() throws {
        let pkg = SessionState.IssuedPackage(certEpoch: 3, notAfter: 1_820_000_000)
        let rec = PairingRecord(secret: try #require(PairingSecret(bytes: secret(0x11))), bound: nil, peerR: nil)
        let g = try group(id: 1, openings: 2, pairing: rec, package: pkg)
        let wire = try codec.encode(stateOf([g]))
        let p = invitesRange(wire)
        let body = wire.subdata(in: p.at ..< p.at + p.length)
        let flagOffset = 4 + 56   // dentro da 1.ª parte: count 4 + id 16 + notAfter 8 + used 16 + contact 16

        // flag fora de {0, 1} ⇒ badFlag
        var badFlag = body
        badFlag[flagOffset] = 0x02
        #expect(throws: SessionStateError.badFlag) { _ = try codec.decode(withInvites(wire, badFlag)) }

        // truncamento em qualquer byte da flag ou dos 12 bytes ⇒ short
        for cut in 0...12 {
            let truncated = Data(body.prefix(flagOffset + cut))
            #expect(throws: SessionStateError.short) { _ = try codec.decode(withInvites(wire, truncated)) }
        }

        // contato != 0 com pacote no grupo ⇒ pairedInInvites (antes de chegar ao fim da 1.ª parte)
        var pairedWithPkg = body
        pairedWithPkg.replaceSubrange(4 + 40 ..< 4 + 56, with: Data(repeating: 0xAA, count: 16))
        #expect(throws: SessionStateError.pairedInInvites) { _ = try codec.decode(withInvites(wire, pairedWithPkg)) }

        // duplicateOpening vence pairedInInvites (pacote + contato) no mesmo grupo
        let open0 = flagOffset + 1 + 12 + 1   // flag 1 + pkg 12 + n 1
        var dupAndPaired = pairedWithPkg
        dupAndPaired.replaceSubrange(open0 + 39 ..< open0 + 39 + 5, with: dupAndPaired.subdata(in: open0 ..< open0 + 5))
        #expect(throws: SessionStateError.duplicateOpening) { _ = try codec.decode(withInvites(wire, dupAndPaired)) }

        // máscara do R próprio (passo 3) vence pairedInInvites (passo 4)
        let recordOffset = open0 + 2 * 39
        var badMaskAndPaired = pairedWithPkg
        badMaskAndPaired[recordOffset + 1] = 0x80   // bit alto em R próprio
        #expect(throws: SessionStateError.pairingRecordRule) { _ = try codec.decode(withInvites(wire, badMaskAndPaired)) }

        // no encode / init: grupo pareado com pacote é recusado com pairedInInvites
        #expect(throws: SessionStateError.pairedInInvites) {
            _ = try group(id: 9, paired: UUID(), package: pkg)
        }
    }

    // MARK: - F5 / F6: 0x08 legado no decode e decodeInvites (2.ª parte intocada)

    @Test("F5 — decodeInvites(0x08) preserva os bytes crus da 2.ª parte sem decodificar e regrava como 0x09")
    func decodeInvites08PreservesRawSessionsPart() throws {
        let w = try TestFixtures.makeSessionState()
        let wire09 = try codec.encode(w.state)
        let p = invitesRange(wire09)
        var invites09 = wire09.subdata(in: p.at ..< p.at + p.length)
        // remove o 1 byte da flag (0x00) do único grupo aberto para montar um 0x08 sintético
        let flagOffset = 4 + 56
        try #require(invites09[flagOffset] == 0x00)
        invites09.remove(at: flagOffset)
        let sessionsTail = Data(wire09.suffix(from: p.at + p.length))
        let wire08 = Data("SBXT".utf8) + Data([0x08]) + BE.u32(UInt32(invites09.count)) + invites09 + sessionsTail

        let decoded08 = try codec.decode(wire08)
        #expect(decoded08 == w.state)
        let part08 = try codec.decodeInvites(wire08)
        #expect(part08.sessionBytes == codec.sessionsBytes(of: w.state))
        let rewritten = codec.encode(part08)
        #expect(rewritten[4] == 0x09)
        #expect(try codec.decode(rewritten) == w.state)
    }

    // MARK: - F10 e teste (b) da premissa da época (§16.1.3)

    @Test("F10 e premissa (b) — addInvite grava o pacote do bundle, pairGroup apaga o pacote e o estado relido é ==; SessionInvitesPart preserva o pacote")
    func pairGroupClearsPackageAndPremiseB() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, certEpoch: 4, notAfter: 1_825_000_000)
        let s = CanonicalBundleSerializer()
        let now = Date(timeIntervalSince1970: TimeInterval(t0))
        let prepared = try PreparedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                          usedInviteID: Invite.noUsedInviteID, bundle: fx.bundle, now: now)
        #expect(prepared.package == SessionState.IssuedPackage(certEpoch: fx.bundle.certEpoch, notAfter: fx.bundle.notAfter))

        // SessionState.addInvite sem contato: guarda o pacote
        var state = SessionState()
        for mode in [CryptoMode.classic, .compact, .quantum] { state.table.addKey(TestFixtures.sessionKeyID(mode), mode: mode) }
        try state.addInvite(prepared, pairedWith: nil, now: now)
        #expect(state.issuedPackage(inviteID: prepared.invite.id) == prepared.package)
        let wireOpen = try codec.encode(state)
        #expect(try codec.decode(wireOpen) == state)

        // pairGroup apaga o pacote no mesmo passo em que pareia
        let contact = UUID()
        let outcome = try state.pairGroup(inviteID: prepared.invite.id, contact: contact, now: now)
        #expect(outcome == .paired)
        #expect(state.issuedPackage(inviteID: prepared.invite.id) == nil)
        #expect(state.groups.first(where: { $0.id == prepared.invite.id })?.package == nil)
        let wirePaired = try codec.encode(state)
        #expect(try codec.decode(wirePaired) == state)

        // addInvite já pareado na emissão (resposta): nasce sem pacote
        var replyState = SessionState()
        for mode in [CryptoMode.classic, .compact, .quantum] { replyState.table.addKey(TestFixtures.sessionKeyID(mode), mode: mode) }
        try replyState.addInvite(prepared, pairedWith: contact, now: now)
        #expect(replyState.issuedPackage(inviteID: prepared.invite.id) == nil)
        #expect(replyState.groups.first?.package == nil)
        #expect(try codec.decode(codec.encode(replyState)) == replyState)

        // SessionInvitesPart.addInvite preserva o pacote no arquivo 0x09 e no restartedState()
        var part = SessionInvitesPart()
        try part.addInvite(prepared)
        let decodedPart = try codec.decode(codec.encode(part))
        #expect(decodedPart.issuedPackage(inviteID: prepared.invite.id) == prepared.package)
        #expect(part.restartedState().issuedPackage(inviteID: prepared.invite.id) == prepared.package)
    }
}
