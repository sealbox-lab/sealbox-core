import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("RemotePairing — o convite no import (§19.13)")
struct RemotePairingInviteTests {
    private let s = CanonicalBundleSerializer()
    private let now = Date(timeIntervalSince1970: 1_740_000_000)

    private func invited(notAfter: UInt64 = 1_800_000_000) throws -> KeyBundle {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false,
                                                      certEpoch: 7, notAfter: 1_750_000_000)
        let invite = try TestFixtures.makeSignedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot),
                                                       certEpoch: fx.bundle.certEpoch, operationKeys: s.operationKeys(fx.bundle), notAfter: notAfter)
        return try TestFixtures.withInvite(fx.bundle, invite)
    }

    @Test("convite válido → o bundle importado carrega o convite")
    func validInviteImports() throws {
        let b = try invited()
        let imported = try RemotePairing().importBundle(fromText: RemotePairing().exportText(b), now: now)
        #expect(imported.invite == b.invite)
    }

    @Test("assinatura do convite adulterada → .invalidInvite (o cert continua válido)")
    func tamperedInvite() throws {
        let b = try invited()
        var wire = s.canonicalData(b)
        wire[wire.count - 1] ^= 0x01   // último byte = fim da assinatura do convite
        #expect(throws: RemotePairing.ImportError.invalidInvite) {
            try RemotePairing().importBundle(fromText: wire.base64URLEncodedString(), now: now)
        }
    }

    @Test("bundle sem convite (kind 0x01) → .missingInvite: sem abertura não há sessão, e o pareamento pede convite (§19.13)")
    func missingInvite() throws {
        let b = try TestFixtures.withInvite(try invited(), nil)
        #expect(throws: RemotePairing.ImportError.missingInvite) {
            try RemotePairing().importBundle(fromText: RemotePairing().exportText(b), now: now)
        }
    }

    @Test("convite vencido → .expiredInvite")
    func expiredInvite() throws {
        let b = try invited(notAfter: 1_600_000_000)
        #expect(throws: RemotePairing.ImportError.expiredInvite) {
            try RemotePairing().importBundle(fromText: RemotePairing().exportText(b), now: now)
        }
    }

    // MARK: - AT6-02: o nome do convite é texto do outro lado, e o import aplica a regra do nome que viaja (`SharedKeyLabel`)

    /// O mesmo convite com OUTRO nome: o nome não entra em assinatura nenhuma (`CertPayload`, `InvitePayload`), então quem tem o texto o troca.
    private func renamed(_ b: KeyBundle, _ name: String) throws -> KeyBundle {
        try KeyBundle(
            kemClassic: b.kemClassic, kemCompact: b.kemCompact, kemQuantum: b.kemQuantum,
            signClassic: b.signClassic, signQuantum: b.signQuantum, kemQuantumHW: b.kemQuantumHW,
            identityRoot: b.identityRoot, certificate: b.certificate, name: name,
            hardwareMode: b.hardwareMode, certEpoch: b.certEpoch, notAfter: b.notAfter, invite: b.invite
        )
    }

    @Test("AT6-02: o nome do convite com controle (\\n, \\t, DEL, C1), separador de linha e parágrafo, override/isolamento bidi ou tag invisível → .invalidBundle, com cadeia e convite válidos")
    func importRefusesANameThatDoesNotTravel() throws {
        let b = try invited()
        for (what, name) in [("\\n", "Ana\n✓ Verificado"), ("\\t", "a\tb"), ("DEL", "a\u{7F}b"), ("C1 U+0085", "a\u{85}b"),
                             ("U+2028", "a\u{2028}b"), ("U+2029", "a\u{2029}b"),
                             ("override U+202E", "a\u{202E}b"), ("embedding U+202A", "a\u{202A}b"), ("isolamento U+2066", "a\u{2066}b"),
                             ("isolamento U+2069", "a\u{2069}b"), ("tag U+E0041", "a\u{E0041}b")] {
            let text = RemotePairing().exportText(try renamed(b, name))
            #expect(throws: RemotePairing.ImportError.invalidBundle, "\(what)") {
                try RemotePairing().importBundle(fromText: text, now: now)
            }
        }
    }

    @Test("AT6-02: o nome comum, o emoji de família (ZWJ) e a escrita persa (ZWNJ) passam no import do convite, com o nome como veio")
    func importAcceptsJoinersInTheName() throws {
        let b = try invited()
        for name in ["Ana", "👨‍👩‍👧", "می‌خواهم"] {
            let imported = try RemotePairing().importBundle(fromText: RemotePairing().exportText(try renamed(b, name)), now: now)
            #expect(imported.name == name)
        }
    }
}
