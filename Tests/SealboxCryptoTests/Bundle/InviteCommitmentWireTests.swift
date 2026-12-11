import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O convite com compromisso (kind `0x04` do SBXB, TASK-76, spec v2.10, 76.5.1 e 76.11.2): o `commitment` de 32 bytes mora na seção do convite
/// logo depois do `usedInviteID`, e a raiz o assina num TBS de OUTRO domínio (`Sealbox v1 convite compromisso`, com `LP(commitment)` depois do
/// `LP(usedInviteID)`). O `0x03` segue como estava, byte a byte. Aqui: WR-1, WR-2, WR-3, WR-6 e WR-8.
@Suite("Convite 0x04 — o compromisso no wire e no TBS (TASK-76, U2, WR-1/2/3/6/8)")
struct InviteCommitmentWireTests {
    private let s = CanonicalBundleSerializer()
    private let now = Date(timeIntervalSince1970: 1_740_000_000)
    /// 32 bytes assimétricos (o primeiro é 0xA0 e o último 0xBF): um compromisso trocado de posição ou invertido não passa despercebido.
    private let commitment = Data((0..<32).map { UInt8(0xA0 &+ $0) })

    private typealias Fixture = (bundle: KeyBundle, fixedRoot: IdentityRootPublicKey, root: CompositeIdentitySigning)

    /// O bundle certificado (cert válido até 1_750_000_000: o `now` dos testes de import cai antes) e o convite assinado pela raiz dele.
    private func world(commitment: Data?, notAfter: UInt64 = 1_800_000_000) throws -> (fx: Fixture, invite: Invite, bundle: KeyBundle) {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, certEpoch: 7, notAfter: 1_750_000_000)
        let invite = try TestFixtures.makeSignedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                                       certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle),
                                                       notAfter: notAfter, commitment: commitment)
        return (fx, invite, try TestFixtures.withInvite(fx.bundle, invite))
    }

    /// O mesmo convite com outro compromisso e a MESMA assinatura (o que um atacante que troca o compromisso no caminho entrega).
    private func swapping(_ invite: Invite, commitment: Data?) throws -> Invite {
        try Invite(id: invite.id, notAfter: invite.notAfter, usedInviteID: invite.usedInviteID, commitment: commitment,
                   openings: invite.openings, signature: invite.signature)
    }

    /// `u32` big-endian escrito byte a byte, de propósito fora do `BE.u32` e do `LengthPrefix.lp` (o KAT não os reusa).
    private func katU32(_ v: UInt32) -> Data {
        Data([UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
    }
    private func katU64(_ v: UInt64) -> Data { katU32(UInt32(v >> 32)) + katU32(UInt32(v & 0xFFFF_FFFF)) }
    private func katLP(_ d: Data) -> Data { katU32(UInt32(d.count)) + d }

    /// O TBS do convite escrito à mão, com o literal de domínio e o `LP(commitment)` opcional que o chamador escolhe.
    private func handBuiltTBS(domain: String, withCommitment: Bool, fx: Fixture, invite: Invite) -> Data {
        var out = katLP(Data([0x01])) + katLP(Data(domain.utf8)) + katLP(s.encodeIdentity(fx.fixedRoot)) + katLP(invite.id)
            + katLP(katU64(invite.notAfter)) + katLP(invite.usedInviteID)
        if withCommitment { out += katLP(commitment) }
        return out + katLP(s.openingRecords(invite.openings)) + katLP(katU32(fx.bundle.certEpoch))
            + katLP(Data(SHA3_256.hash(data: s.operationKeys(fx.bundle))))
    }

    // MARK: WR-1 — o 0x04: round-trip, o commitment no lugar cravado, o TBS cobre o commitment

    @Test("WR-1: o 0x04 round-trip — kind 0x04 no byte 5, commitment igual, re-encode idêntico ao wire")
    func roundTripOf04() throws {
        let w = try world(commitment: commitment)
        let wire = s.canonicalData(w.bundle)
        #expect(wire[wire.startIndex + 5] == 0x04)
        #expect(s.wireKind(wire) == 0x04)
        let decoded = try s.decode(wire)
        #expect(decoded.invite?.commitment == commitment)
        #expect(decoded.invite == w.invite)
        #expect(s.canonicalData(decoded) == wire)
    }

    @Test("WR-1: o commitment (32 B) está entre o usedInviteID e a contagem das aberturas — os deslocamentos escritos à mão, a partir do FIM do wire")
    func commitmentSitsRightAfterUsedInviteID() throws {
        let w = try world(commitment: commitment)
        let wire = s.canonicalData(w.bundle)
        // id 16 ‖ notAfter 8 ‖ usedInviteID 16 ‖ commitment 32 ‖ contagem 1 ‖ registros ‖ tamanho da assinatura 2 ‖ assinatura 3373
        let sectionLength = 16 + 8 + 16 + 32 + 1 + s.openingRecords(w.invite.openings).count + 2 + 3373
        let start = wire.startIndex + wire.count - sectionLength
        #expect(Data(wire[start..<(start + 16)]) == w.invite.id)
        #expect(Data(wire[(start + 16)..<(start + 24)]) == katU64(w.invite.notAfter))
        #expect(Data(wire[(start + 24)..<(start + 40)]) == w.invite.usedInviteID)
        #expect(Data(wire[(start + 40)..<(start + 72)]) == commitment)
        #expect(wire[start + 72] == 6)
        #expect(Data(wire.suffix(3373)) == w.invite.signature)
    }

    @Test("WR-1 (M4): o TBS do 0x04, escrito à mão, é igual ao InvitePayload.build — literal «convite compromisso» na 2ª posição e LP(commitment) logo depois do LP(usedInviteID)")
    func tbsLayoutKAT04() throws {
        let w = try world(commitment: commitment)
        let fx = w.fx
        let built = InvitePayload.build(compositeGen: CanonicalBundleSerializer.compositeGen, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                        id: w.invite.id, notAfter: w.invite.notAfter, usedInviteID: w.invite.usedInviteID,
                                        commitment: commitment, openingRecords: s.openingRecords(w.invite.openings),
                                        certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle))
        let expected = handBuiltTBS(domain: "Sealbox v1 convite compromisso", withCommitment: true, fx: fx, invite: w.invite)
        #expect(built == expected)
        // o do 0x03 com as mesmas partes: +12 B de literal («Sealbox v1 convite» tem 18 B, «Sealbox v1 convite compromisso» tem 30) e +36 B do LP(commitment)
        let legacy = InvitePayload.build(compositeGen: CanonicalBundleSerializer.compositeGen, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                         id: w.invite.id, notAfter: w.invite.notAfter, usedInviteID: w.invite.usedInviteID,
                                         commitment: nil, openingRecords: s.openingRecords(w.invite.openings),
                                         certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle))
        #expect(built.count == legacy.count + 12 + 36)
    }

    @Test("WR-1 (M4): o commitment entra na assinatura — o 0x04 assinado confere; trocar o commitment (a assinatura igual) → .uncertified")
    func commitmentIsBoundByTheSignature() throws {
        let w = try world(commitment: commitment)
        #expect(InviteChain().validate(w.bundle, now: now) == .valid, "controle")
        var other = commitment
        other[other.startIndex] ^= 0x01
        let swapped = try TestFixtures.withInvite(w.bundle, try swapping(w.invite, commitment: other))
        #expect(InviteChain().validate(swapped, now: now) == .uncertified)
        var last = commitment
        last[last.startIndex + 31] ^= 0x80
        #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, try swapping(w.invite, commitment: last)), now: now) == .uncertified)
    }

    // MARK: WR-2 — o domínio: a assinatura de um 0x03 não vale num 0x04, e vice-versa

    @Test("WR-2 (M5): a assinatura de um 0x03 não vale num 0x04 com as mesmas partes, e a de um 0x04 não vale num 0x03")
    func signatureDoesNotCrossBetweenKinds() throws {
        let legacy = try world(commitment: nil)
        let asCommitted = try TestFixtures.withInvite(legacy.bundle, try swapping(legacy.invite, commitment: commitment))
        #expect(InviteChain().validate(legacy.bundle, now: now) == .valid, "controle 0x03")
        #expect(InviteChain().validate(asCommitted, now: now) == .uncertified)

        let committed = try world(commitment: commitment)
        let asLegacy = try TestFixtures.withInvite(committed.bundle, try swapping(committed.invite, commitment: nil))
        #expect(InviteChain().validate(committed.bundle, now: now) == .valid, "controle 0x04")
        #expect(InviteChain().validate(asLegacy, now: now) == .uncertified)
    }

    @Test("WR-2 (M5): só o literal de domínio separa — a raiz assina o TBS com o literal VELHO e o LP(commitment) ⇒ o 0x04 não confere; o literal NOVO sem o LP(commitment) ⇒ o 0x03 não confere")
    func theDomainLiteralAloneSeparates() throws {
        let w = try world(commitment: commitment)
        // (a) literal velho + LP(commitment): se o 0x04 usasse o literal do 0x03, esta assinatura seria a dele
        let oldDomain = handBuiltTBS(domain: "Sealbox v1 convite", withCommitment: true, fx: w.fx, invite: w.invite)
        let forged04 = try Invite(id: w.invite.id, notAfter: w.invite.notAfter, usedInviteID: w.invite.usedInviteID, commitment: commitment,
                                  openings: w.invite.openings, signature: try w.fx.root.sign(oldDomain))
        #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, forged04), now: now) == .uncertified)
        // (b) literal novo sem o LP(commitment): o 0x03 nunca usa o literal do 0x04
        let newDomainNoCommitment = handBuiltTBS(domain: "Sealbox v1 convite compromisso", withCommitment: false, fx: w.fx, invite: w.invite)
        let forged03 = try Invite(id: w.invite.id, notAfter: w.invite.notAfter, usedInviteID: w.invite.usedInviteID, commitment: nil,
                                  openings: w.invite.openings, signature: try w.fx.root.sign(newDomainNoCommitment))
        #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, forged03), now: now) == .uncertified)
        // controle: o TBS certo, escrito à mão e assinado aqui, confere (o teste não passa por a fixture estar quebrada)
        let right = handBuiltTBS(domain: "Sealbox v1 convite compromisso", withCommitment: true, fx: w.fx, invite: w.invite)
        let signed04 = try Invite(id: w.invite.id, notAfter: w.invite.notAfter, usedInviteID: w.invite.usedInviteID, commitment: commitment,
                                  openings: w.invite.openings, signature: try w.fx.root.sign(right))
        #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, signed04), now: now) == .valid)
    }

    // MARK: WR-3 — o 0x03 segue byte a byte

    @Test("WR-3 (M6): o 0x03 segue como estava — kind 0x03, seção SEM o campo do commitment, decode com commitment nil, re-encode idêntico")
    func legacy03StaysByteForByte() throws {
        let w = try world(commitment: nil)
        let wire = s.canonicalData(w.bundle)
        #expect(wire[wire.startIndex + 5] == 0x03)
        let sectionLength = 16 + 8 + 16 + 1 + s.openingRecords(w.invite.openings).count + 2 + 3373   // sem os 32 B
        let start = wire.startIndex + wire.count - sectionLength
        #expect(Data(wire[(start + 24)..<(start + 40)]) == w.invite.usedInviteID)
        #expect(wire[start + 40] == 6, "a contagem das aberturas vem logo depois do usedInviteID")
        let decoded = try s.decode(wire)
        #expect(decoded.invite?.commitment == nil)
        #expect(decoded.invite == w.invite)
        #expect(s.canonicalData(decoded) == wire)
    }

    @Test("o Invite só guarda um commitment de 32 bytes: 0, 31 e 33 bytes → badCommitmentLength; nil e 32 bytes constroem")
    func inviteRefusesWrongCommitmentLength() throws {
        let openings = try TestFixtures.makeOpenings()
        func make(_ c: Data?) throws -> Invite {
            try Invite(id: Data(repeating: 1, count: 16), notAfter: 1, usedInviteID: Invite.noUsedInviteID, commitment: c,
                       openings: openings, signature: Data(count: Invite.signatureLength))
        }
        for bad in [0, 31, 33] {
            #expect(throws: InviteError.badCommitmentLength, "\(bad) bytes") { _ = try make(Data(count: bad)) }
        }
        #expect(try make(nil).commitment == nil)
        #expect(try make(commitment).commitment == commitment)
    }

    // MARK: WR-8 — o id zero

    @Test("WR-8 (M70): o decode do 0x04 recusa o convite com id de 16 zeros (erro tipado, nada devolvido); 15 zeros e um byte, em qualquer ponta, decodifica; o 0x03 com id zero segue como está")
    func zeroInviteIDIsRefusedOnlyIn04() throws {
        let base = try world(commitment: nil)
        func wire(id: Data, commitment: Data?) throws -> Data {
            let invite = try Invite(id: id, notAfter: base.invite.notAfter, usedInviteID: base.invite.usedInviteID, commitment: commitment,
                                    openings: base.invite.openings, signature: base.invite.signature)
            return s.canonicalData(try TestFixtures.withInvite(base.bundle, invite))
        }
        #expect(throws: BundleDecodeError.zeroInviteID) { _ = try s.decode(try wire(id: Invite.noUsedInviteID, commitment: commitment)) }
        var low = Data(count: 16); low[15] = 0x01
        var high = Data(count: 16); high[0] = 0x01
        for id in [low, high] {
            let ok = try s.decode(try wire(id: id, commitment: commitment))
            #expect(ok.invite?.id == id && ok.invite?.commitment == commitment)
        }
        let legacyZero = try s.decode(try wire(id: Invite.noUsedInviteID, commitment: nil))
        #expect(legacyZero.invite?.id == Invite.noUsedInviteID && legacyZero.invite?.commitment == nil)
    }

    // MARK: WR-6 — o prazo e a assinatura do 0x04, pelo caminho do import

    @Test("WR-6: o 0x04 válido importa e carrega o commitment")
    func valid04Imports() throws {
        let w = try world(commitment: commitment)
        let imported = try RemotePairing().importBundle(fromText: RemotePairing().exportText(w.bundle), now: now)
        #expect(imported.invite == w.invite)
        #expect(imported.invite?.commitment == commitment)
    }

    @Test("WR-6 (M9): o 0x04 vencido → .expiredInvite (o cert segue válido)")
    func expired04() throws {
        let w = try world(commitment: commitment, notAfter: 1_600_000_000)
        #expect(throws: RemotePairing.ImportError.expiredInvite) {
            try RemotePairing().importBundle(fromText: RemotePairing().exportText(w.bundle), now: now)
        }
    }

    @Test("WR-6: o 0x04 com o commitment trocado depois de assinado, ou com a assinatura adulterada → .invalidInvite")
    func tampered04() throws {
        let w = try world(commitment: commitment)
        var other = commitment
        other[other.startIndex] ^= 0x01
        let swapped = try TestFixtures.withInvite(w.bundle, try swapping(w.invite, commitment: other))
        #expect(throws: RemotePairing.ImportError.invalidInvite) {
            try RemotePairing().importBundle(fromText: RemotePairing().exportText(swapped), now: now)
        }
        var wire = s.canonicalData(w.bundle)
        wire[wire.count - 1] ^= 0x01   // último byte = fim da assinatura do convite
        #expect(throws: RemotePairing.ImportError.invalidInvite) {
            try RemotePairing().importBundle(fromText: wire.base64URLEncodedString(), now: now)
        }
    }
}
