import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.1 — pareamento REMOTO (§9/briefing): o bundle como texto colável (base64url do SBXB,
/// ~19,8 mil chars (Software) — consistente com o SBX1, tudo que cola é base64url). O import valida decode
/// estrito (§8) + a CADEIA interna (CompositeVerify do cert contra a raiz DO PRÓPRIO bundle —
/// pareamento é TOFU: a raiz que chega é a que se fixa; `.verified` vem depois, OOB §10/F4.3).
@Suite("RemotePairing — texto colável + validação da cadeia (§9)")
struct RemotePairingTests {
    let pairing = RemotePairing()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("export → import round-trip (SW e HW), com o convite (§19.13); o texto é colável (~19,8k chars)")
    func roundTrip() throws {
        for mode in [HardwareMode.software, .hardware] {
            let store = InMemoryKeyStore()
            let plain = try store.generateIdentity(name: "Ana", hardwareMode: mode)
            let invite = try PreparedInvite(root: try store.identityCertifier(context: .absent), encodedRoot: CanonicalBundleSerializer().encodeIdentity(plain.identityRoot),
                                            usedInviteID: Invite.noUsedInviteID, bundle: plain, now: now).invite
            let kb = try TestFixtures.withInvite(plain, invite)
            let text = pairing.exportText(kb)
            #expect(text.count > 18_000 && text.count < 23_000)
            #expect(!text.contains("+") && !text.contains("/"))   // base64url: cola em qualquer app
            let imported = try pairing.importBundle(fromText: text, now: now)
            #expect(CanonicalBundleSerializer().canonicalData(imported) == CanonicalBundleSerializer().canonicalData(kb))
        }
    }

    @Test("import falha FECHADO — texto corrompido/encurtado → .malformedText|.invalidBundle")
    func malformed() throws {
        let store = InMemoryKeyStore()
        let kb = try store.generateIdentity(name: "Ana", hardwareMode: .software)
        let text = pairing.exportText(kb)

        #expect(throws: RemotePairing.ImportError.malformedText) {
            _ = try pairing.importBundle(fromText: "isto não é base64url!!!", now: now)
        }
        #expect(throws: RemotePairing.ImportError.invalidBundle) {
            _ = try pairing.importBundle(fromText: String(text.prefix(200)), now: now)   // SBXB truncado
        }
    }

    @Test("S3 — o convite colado é aparado nas bordas (a tolerância de fronteira da colagem, igual à do Abrir), estrito no miolo (CM:483), e o teto mede o texto CRU")
    func pastedTextTrimmedAtTheEdges() throws {
        let store = InMemoryKeyStore()
        let plain = try store.generateIdentity(name: "Ana", hardwareMode: .software)
        let invite = try PreparedInvite(root: try store.identityCertifier(context: .absent), encodedRoot: CanonicalBundleSerializer().encodeIdentity(plain.identityRoot),
                                        usedInviteID: Invite.noUsedInviteID, bundle: plain, now: now).invite
        let kb = try TestFixtures.withInvite(plain, invite)
        let text = pairing.exportText(kb)

        // (s1) espaço e quebra de linha EM VOLTA (o que um colar traz) não atrapalham; o bundle é o mesmo
        let imported = try pairing.importBundle(fromText: "  \r\n" + text + "\n", now: now)
        #expect(CanonicalBundleSerializer().canonicalData(imported) == CanonicalBundleSerializer().canonicalData(kb))

        // (s2) estrito no miolo: espaço no meio e `=` no fim seguem .malformedText
        let middle = text.index(text.startIndex, offsetBy: text.count / 2)
        #expect(throws: RemotePairing.ImportError.malformedText) {
            _ = try pairing.importBundle(fromText: String(text[..<middle]) + " " + String(text[middle...]), now: now)
        }
        #expect(throws: RemotePairing.ImportError.malformedText) {
            _ = try pairing.importBundle(fromText: text + "=", now: now)
        }

        // (s3) o teto mede o texto CRU: 8 espaços + (teto − 4) 'A' passa do teto cru (aparado, caberia) ⇒ .malformedText
        #expect(throws: RemotePairing.ImportError.malformedText) {
            _ = try pairing.importBundle(fromText: String(repeating: " ", count: 8) + String(repeating: "A", count: PastedWireLimit.maxUTF8Bytes - 4), now: now)
        }

        // (s4) só em branco: aparado vira "" (o decoder aceita, Data vazio) e o decode do bundle recusa — antes era .malformedText
        // (o app mostra a mesma frase nos dois)
        #expect(throws: RemotePairing.ImportError.invalidBundle) {
            _ = try pairing.importBundle(fromText: "  \n", now: now)
        }
    }

    @Test("cert de OUTRA identidade no bundle → .invalidCertificate (a cadeia interna fecha o forge)")
    func wrongCertificate() throws {
        let a = InMemoryKeyStore(), b = InMemoryKeyStore()
        let kbA = try a.generateIdentity(name: "Ana", hardwareMode: .software)
        let kbB = try b.generateIdentity(name: "Bia", hardwareMode: .software)
        // bundle de Ana com o cert da Bia: estrutura válida (decode passa), cadeia NÃO fecha.
        let forged = try KeyBundle(
            kemClassic: kbA.kemClassic, kemCompact: kbA.kemCompact, kemQuantum: kbA.kemQuantum,
            signClassic: kbA.signClassic, signQuantum: kbA.signQuantum, kemQuantumHW: nil,
            identityRoot: kbA.identityRoot, certificate: kbB.certificate, name: kbA.name,
            hardwareMode: .software, certEpoch: kbA.certEpoch, notAfter: kbA.notAfter, invite: nil)
        let text = pairing.exportText(forged)
        #expect(throws: RemotePairing.ImportError.invalidCertificate) {
            _ = try pairing.importBundle(fromText: text, now: now)
        }
    }

    @Test("cert vencido → .expiredCertificate (distinto: a UI pede bundle fresco, não acusa forge)")
    func expired() throws {
        let store = InMemoryKeyStore(certEpoch: 1, notAfter: 1_700_000_000)   // notAfter no passado
        let kb = try store.generateIdentity(name: "Ana", hardwareMode: .software)
        let text = pairing.exportText(kb)
        #expect(throws: RemotePairing.ImportError.expiredCertificate) {
            _ = try pairing.importBundle(fromText: text, now: now)            // now > notAfter
        }
    }

    @Test("N23 — validade > 12 meses → .overlongCertificate (recusa-duro anti-freeze, distinto dos demais)")
    func overlongValidity() throws {
        let store = InMemoryKeyStore(certEpoch: 1, notAfter: UInt64(1_800_000_000 + 373 * 24 * 3600))
        let kb = try store.generateIdentity(name: "Ana", hardwareMode: .software)
        #expect(throws: RemotePairing.ImportError.overlongCertificate) {
            _ = try pairing.importBundle(fromText: pairing.exportText(kb), now: now)
        }
    }
}
