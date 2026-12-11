import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("Convite — InvitePayload / InviteSigner / InviteChain (§19.13)")
struct InviteSignatureTests {
    private let s = CanonicalBundleSerializer()

    private func world() throws -> (bundle: KeyBundle, invite: Invite) {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let invite = try TestFixtures.makeSignedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                                       certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle))
        return (try TestFixtures.withInvite(fx.bundle, invite), invite)
    }

    /// O bundle com SÓ a chave de operação `index` (a ordem fixa do tag: 0…4 no Software, 5 = a 6ª do Hardware) trocada por uma
    /// nova; a época, o cert, o convite e o resto iguais (o cert não confere aqui: só o convite é verificado).
    private func swapping(_ index: Int, in b: KeyBundle) throws -> KeyBundle {
        try KeyBundle(
            kemClassic: index == 0 ? P256.KeyAgreement.PrivateKey().publicKey : b.kemClassic,
            kemCompact: index == 1 ? Curve25519.KeyAgreement.PrivateKey().publicKey : b.kemCompact,
            kemQuantum: index == 2 ? try XWingMLKEM768X25519.PrivateKey().publicKey : b.kemQuantum,
            signClassic: index == 3 ? Curve25519.Signing.PrivateKey().publicKey : b.signClassic,
            signQuantum: index == 4 ? try MLDSA65.PrivateKey().publicKey : b.signQuantum,
            kemQuantumHW: index == 5 ? try MLKEM768.PrivateKey().publicKey : b.kemQuantumHW,
            identityRoot: b.identityRoot, certificate: b.certificate, name: b.name, hardwareMode: b.hardwareMode,
            certEpoch: b.certEpoch, notAfter: b.notAfter, invite: b.invite)
    }

    @Test("convite assinado pela raiz do bundle → .valid; sem convite → .missing")
    func signedInviteValidates() throws {
        let w = try world()
        #expect(InviteChain().validate(w.bundle, now: Date(timeIntervalSince1970: 1_700_000_000)) == .valid)
        #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, nil), now: Date()) == .missing)
    }

    @Test("cada campo entra na assinatura: 1 byte mudado em id / notAfter / usedInviteID / abertura → .uncertified (a série não é testável isolada: mudá-la sem o modo já é badSeries no Invite.init)")
    func everyFieldIsBound() throws {
        let w = try world()
        let i = w.invite
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var id = i.id; id[0] ^= 0x01
        var used = i.usedInviteID; used[15] ^= 0x01
        var openings = i.openings
        openings[2] = InviteOpening(key: .compact(Curve25519.KeyAgreement.PrivateKey().publicKey), series: 1)
        let variants: [(String, Invite)] = [
            ("id", try Invite(id: id, notAfter: i.notAfter, usedInviteID: i.usedInviteID, openings: i.openings, signature: i.signature)),
            ("notAfter", try Invite(id: i.id, notAfter: i.notAfter + 1, usedInviteID: i.usedInviteID, openings: i.openings, signature: i.signature)),
            ("usedInviteID", try Invite(id: i.id, notAfter: i.notAfter, usedInviteID: used, openings: i.openings, signature: i.signature)),
            ("abertura", try Invite(id: i.id, notAfter: i.notAfter, usedInviteID: i.usedInviteID, openings: openings, signature: i.signature)),
        ]
        for (name, v) in variants {
            #expect(InviteChain().validate(try TestFixtures.withInvite(w.bundle, v), now: now) == .uncertified, "campo \(name)")
        }
    }

    @Test("§40.2 (g): o bundle montado não verifica — o cert da época 1 com o convite assinado sobre a época 2 da MESMA raiz (as chaves do bundle de época 2) → .uncertified; o bundle de época 2 com o seu próprio convite → .valid")
    func assembledBundleIsNotValid() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let epoch1 = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, certEpoch: 1)
        let placeholder = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, certEpoch: 2,
                                                      identityRoot: epoch1.fixedRoot)
        let cert2 = try OperationCertifier().certify(root: epoch1.root, operationKeys: s.operationKeys(placeholder),
                                                     certEpoch: 2, notAfter: placeholder.notAfter)
        let epoch2 = try TestFixtures.reCertify(placeholder, certificate: cert2)
        #expect(epoch2.certEpoch == 2 && epoch1.bundle.certEpoch == 1 && s.encodeIdentity(epoch2.identityRoot) == s.encodeIdentity(epoch1.bundle.identityRoot))
        let invite2 = try TestFixtures.makeSignedInvite(root: epoch1.root, encodedRoot: s.encodeIdentity(epoch1.fixedRoot),
                                                        certEpoch: 2, operationKeys: s.operationKeys(epoch2))
        #expect(InviteChain().validate(try TestFixtures.withInvite(epoch2, invite2), now: now) == .valid)
        #expect(InviteChain().validate(try TestFixtures.withInvite(epoch1.bundle, invite2), now: now) == .uncertified)
    }

    @Test("§40.2 (h): cada campo novo amarrado, isolado — trocar SÓ a época (as chaves iguais) → .uncertified; trocar SÓ UMA chave por vez na mesma época, por cada tag (as 5 do Software e a 6ª do Hardware) → .uncertified")
    func epochAndEachOperationKeyAreBound() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        for (mode, includeHW) in [(HardwareMode.software, false), (.hardware, true)] {
            let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: mode, includeHW: includeHW)
            let encodedRoot = s.encodeIdentity(fx.fixedRoot)
            func attached(certEpoch: UInt32, operationKeys: Data) throws -> InviteStatus {
                let invite = try TestFixtures.makeSignedInvite(root: fx.root, encodedRoot: encodedRoot, certEpoch: certEpoch,
                                                               operationKeys: operationKeys)
                return InviteChain().validate(try TestFixtures.withInvite(fx.bundle, invite), now: now)
            }
            #expect(try attached(certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle)) == .valid, "controle \(mode)")
            #expect(try attached(certEpoch: fx.bundle.certEpoch + 1, operationKeys: s.operationKeys(fx.bundle)) == .uncertified,
                    "só a época \(mode)")
            for index in 0..<(includeHW ? 6 : 5) {
                let swapped = try swapping(index, in: fx.bundle)
                #expect(s.operationKeys(swapped) != s.operationKeys(fx.bundle))
                #expect(try attached(certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(swapped)) == .uncertified,
                        "só a chave \(index) \(mode)")
            }
        }
    }

    /// `u32` big-endian escrito byte a byte, de propósito fora do `BE.u32` e do `LengthPrefix.lp` (o KAT não os reusa).
    private func katU32(_ v: UInt32) -> Data {
        Data([UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
    }
    private func katU64(_ v: UInt64) -> Data { katU32(UInt32(v >> 32)) + katU32(UInt32(v & 0xFFFF_FFFF)) }
    private func katLP(_ d: Data) -> Data { katU32(UInt32(d.count)) + d }

    @Test("§40.2 (h) KAT do layout: o TBS inteiro escrito à mão (cada LP com o u32 big-endian byte a byte, o digest SHA3-256 calculado aqui sobre os bytes das chaves de operação) é igual ao InvitePayload.build, tem 4732 B com a raiz e as seis aberturas reais, e termina em 00 00 00 04 ‖ época BE ‖ 00 00 00 20 ‖ digest")
    func tbsLayoutKAT() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .hardware, includeHW: true)
        let encodedRoot = s.encodeIdentity(fx.fixedRoot)
        let id = Data((0..<16).map { UInt8($0) })
        let used = Data((0..<16).map { UInt8(0xF0 &- UInt8($0)) })
        let notAfter: UInt64 = 0x0102_0304_0506_0708
        let epoch: UInt32 = 0x0102_0304   // assimétrico: o little-endian sairia 04 03 02 01
        let openingRecords = s.openingRecords(try TestFixtures.makeOpenings())
        let operationKeys = s.operationKeys(fx.bundle)
        let digest = Data(SHA3_256.hash(data: operationKeys))
        #expect(digest.count == 32)

        let expected = katLP(Data([0x01])) + katLP(Data("Sealbox v1 convite".utf8)) + katLP(encodedRoot) + katLP(id)
            + katLP(katU64(notAfter)) + katLP(used) + katLP(openingRecords)
            + katLP(katU32(epoch)) + katLP(digest)
        let built = InvitePayload.build(compositeGen: CanonicalBundleSerializer.compositeGen, encodedRoot: encodedRoot, id: id,
                                        notAfter: notAfter, usedInviteID: used, commitment: nil, openingRecords: openingRecords,
                                        certEpoch: epoch, operationKeys: operationKeys)
        #expect(built == expected)
        #expect(built.count == 4732)
        #expect(Data(built.suffix(44)) == Data([0, 0, 0, 4, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0x20]) + digest)
    }

    @Test("validade: now == notAfter é válido; notAfter + 1 → .expired (o cert continua válido)")
    func expiry() throws {
        let w = try world()
        #expect(InviteChain().validate(w.bundle, now: Date(timeIntervalSince1970: TimeInterval(w.invite.notAfter))) == .valid)
        #expect(InviteChain().validate(w.bundle, now: Date(timeIntervalSince1970: TimeInterval(w.invite.notAfter + 1))) == .expired)
    }

    @Test("convite assinado por OUTRA identidade não verifica sob esta raiz → .uncertified (o LP(encodedRoot) do payload não é testável isolado: a assinatura sob a chave errada já falha antes)")
    func boundToRoot() throws {
        let w = try world()
        let other = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        #expect(InviteChain().validate(try TestFixtures.withInvite(other.bundle, w.invite),
                                       now: Date(timeIntervalSince1970: 1_700_000_000)) == .uncertified)
    }
}
