import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A revelação do código curto (kind `0x05` do SBXB, TASK-76, spec v2.10, 76.5.2 e WR-4): `"SBXB" ‖ 0x03 ‖ 0x05 ‖ meuInviteID (16) ‖ idDoOutro (16)
/// ‖ R (9, os 2 bits altos do 1º byte em zero) ‖ nonce (16)` = 63 bytes, base64url de 84 caracteres. Decode estrito e posicional: tamanho exato,
/// um erro tipado por regra (`PairingRevealError`), sem campo opcional e sem sobra.
@Suite("Revelação 0x05 — 63 bytes, decode estrito e posicional (TASK-76, U2, WR-4)")
struct PairingRevealWireTests {
    private let s = CanonicalBundleSerializer()
    private let meu = Data((0x10..<0x20).map { UInt8($0) })
    private let outro = Data((0x20..<0x30).map { UInt8($0) })
    private let r = Data((0x01...0x09).map { UInt8($0) })          // 9 bytes, 1º byte 0x01: os 2 bits altos em zero
    private let nonce = Data((0x30..<0x40).map { UInt8($0) })

    private func reveal() throws -> PairingReveal {
        try #require(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: r, nonce: nonce))
    }

    /// O wire válido escrito à mão, byte a byte, fora do `encodeReveal`.
    private func handWritten(version: UInt8 = 0x03, kind: UInt8 = 0x05, r: Data? = nil) -> Data {
        Data("SBXB".utf8) + Data([version, kind]) + meu + outro + (r ?? self.r) + nonce
    }

    @Test("WR-4: o encode escreve os 63 bytes na ordem cravada (SBXB ‖ 03 ‖ 05 ‖ meu ‖ idDoOutro ‖ R ‖ nonce) e o base64url tem 84 caracteres")
    func encodeLayout() throws {
        let wire = s.encodeReveal(try reveal())
        #expect(wire.count == 63)
        #expect(wire == handWritten())
        #expect(wire.base64URLEncodedString().count == 84)
        #expect(s.wireKind(wire) == 0x05)
    }

    @Test("WR-4: round-trip — o decode devolve os quatro campos e o re-encode é o wire")
    func roundTrip() throws {
        let decoded = try s.decodeReveal(handWritten())
        #expect(decoded.meuInviteID == meu && decoded.idDoOutro == outro && decoded.r == r && decoded.nonce == nonce)
        #expect(s.encodeReveal(decoded) == handWritten())
    }

    @Test("WR-4: o decode é posicional sobre uma FATIA de um buffer maior (startIndex ≠ 0)")
    func decodesASlice() throws {
        let slice = (Data(repeating: 0xEE, count: 5) + handWritten() + Data(repeating: 0xEE, count: 5)).dropFirst(5).dropLast(5)
        #expect(slice.startIndex == 5)
        let decoded = try s.decodeReveal(slice)
        #expect(decoded.meuInviteID == meu && decoded.nonce == nonce)
    }

    @Test("WR-4 (M7): tamanho EXATO — 62 bytes e qualquer corte → truncated; 64 bytes (uma sobra) e mais → trailingData")
    func exactSize() throws {
        let valid = handWritten()
        for cut in [0, 1, 3, 4, 5, 6, 21, 37, 46, 47, 62] {
            #expect(throws: PairingRevealError.truncated, "cortado em \(cut)") { _ = try s.decodeReveal(valid.prefix(cut)) }
        }
        #expect(throws: PairingRevealError.trailingData) { _ = try s.decodeReveal(valid + Data([0x00])) }
        #expect(throws: PairingRevealError.trailingData) { _ = try s.decodeReveal(valid + Data(repeating: 0xFF, count: 16)) }
    }

    @Test("WR-4: o magic errado → badMagic; a versão ≠ 0x03 → unsupportedVersion (todos os 255 outros valores)")
    func magicAndVersion() throws {
        var badMagic = handWritten(); badMagic[badMagic.startIndex + 3] = UInt8(ascii: "X")
        #expect(throws: PairingRevealError.badMagic) { _ = try s.decodeReveal(badMagic) }
        for version in UInt8.min...UInt8.max where version != 0x03 {
            #expect(throws: PairingRevealError.unsupportedVersion, "versão \(version)") { _ = try s.decodeReveal(handWritten(version: version)) }
        }
    }

    @Test("WR-4: o kind ≠ 0x05 → unexpectedKind (todos os 255 outros valores, o 0x01 e o 0x04 do bundle inclusive)")
    func kind() throws {
        for kind in UInt8.min...UInt8.max where kind != 0x05 {
            #expect(throws: PairingRevealError.unexpectedKind, "kind \(kind)") { _ = try s.decodeReveal(handWritten(kind: kind)) }
        }
    }

    @Test("WR-4 (M7b): R com um dos 2 bits altos do 1º byte ligado → badRBits (0x40, 0x80, 0xC0, 0xFF); 0x3F ainda é aceito")
    func rBits() throws {
        for high: UInt8 in [0x40, 0x80, 0xC0, 0xFF] {
            var bad = r; bad[bad.startIndex] = high
            #expect(throws: PairingRevealError.badRBits, "R[0] = \(high)") { _ = try s.decodeReveal(handWritten(r: bad)) }
        }
        var edge = r; edge[edge.startIndex] = 0x3F
        #expect(try s.decodeReveal(handWritten(r: edge)).r == edge)
    }

    @Test("WR-4 (precedência): R ruim com 47 B ou mais → badRBits, antes de truncated (47 a 62 B) e de trailingData (64 B ou mais); com 46 B o R não foi lido por inteiro → truncated; cabeçalho ruim vem antes do R ruim")
    func rBitsComeBeforeTruncatedAndTrailing() throws {
        var bad = r; bad[bad.startIndex] = 0x40
        let wire = handWritten(r: bad)
        for length in 47...62 {
            #expect(throws: PairingRevealError.badRBits, "\(length) B") { _ = try s.decodeReveal(wire.prefix(length)) }
        }
        #expect(throws: PairingRevealError.badRBits) { _ = try s.decodeReveal(wire) }
        #expect(throws: PairingRevealError.badRBits) { _ = try s.decodeReveal(wire + Data([0x00])) }
        #expect(throws: PairingRevealError.badRBits) { _ = try s.decodeReveal(wire + Data(repeating: 0xFF, count: 16)) }
        #expect(throws: PairingRevealError.truncated) { _ = try s.decodeReveal(wire.prefix(46)) }
        #expect(throws: PairingRevealError.unexpectedKind) { _ = try s.decodeReveal(handWritten(kind: 0x04, r: bad)) }
        #expect(throws: PairingRevealError.unsupportedVersion) { _ = try s.decodeReveal(handWritten(version: 0x02, r: bad)) }
    }

    @Test("o tipo só guarda o que cabe: ids de 16 B, R de 9 B com os 2 bits altos em zero, nonce de 16 B — qualquer outro tamanho ou bit → nil")
    func initRefusesWhatTheTypeCannotHold() {
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: r, nonce: nonce) != nil)
        #expect(PairingReveal(meuInviteID: meu.dropLast(), idDoOutro: outro, r: r, nonce: nonce) == nil)
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro + Data([0]), r: r, nonce: nonce) == nil)
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: r.dropLast(), nonce: nonce) == nil)
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: r + Data([0]), nonce: nonce) == nil)
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: r, nonce: nonce.dropLast()) == nil)
        var high = r; high[high.startIndex] = 0x40
        #expect(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: high, nonce: nonce) == nil)
    }

    @Test("B6: um convite 0x04 no passo da confirmação → unexpectedKind; uma confirmação 0x05 no import de convite → invalidBundle (e o decode do bundle diz unexpectedKind)")
    func inviteAndRevealDoNotCross() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let invite = try TestFixtures.makeSignedInvite(root: fx.root, encodedRoot: s.encodeIdentity(fx.fixedRoot), certEpoch: fx.bundle.certEpoch,
                                                       operationKeys: s.operationKeys(fx.bundle), commitment: Data(repeating: 0xC0, count: 32))
        let inviteWire = s.canonicalData(try TestFixtures.withInvite(fx.bundle, invite))
        #expect(s.wireKind(inviteWire) == 0x04)
        #expect(throws: PairingRevealError.unexpectedKind) { _ = try s.decodeReveal(inviteWire) }

        let revealWire = handWritten()
        #expect(throws: BundleDecodeError.unexpectedKind) { _ = try s.decode(revealWire) }
        #expect(throws: BundleDecodeError.unexpectedKind) { _ = try s.decodeCertObject(revealWire) }
        #expect(throws: RemotePairing.ImportError.invalidBundle) {
            try RemotePairing().importBundle(fromText: revealWire.base64URLEncodedString(), now: Date(timeIntervalSince1970: 1_740_000_000))
        }
    }

    // A7-NF2 (TASK-35): a revelação montada na fachada guarda o `R` e o `nonce` do segredo do grupo (o `Data` divide o buffer com o `material`,
    // ou o duplica inline): quem a monta a zera. Revertido o corpo do `scrub()`, o R e o nonce ficam, e o teste fica vermelho.
    @Test("A7-NF2: o scrub da revelação zera o R e o nonce no lugar (os ids não são segredo e ficam)")
    func scrubZeroesRAndNonce() throws {
        var revealed = try #require(PairingReveal(meuInviteID: meu, idDoOutro: outro, r: Data(scrubbableCopyOf: r), nonce: Data(scrubbableCopyOf: nonce)))
        revealed.scrub()
        #expect(revealed.r == Data(count: PairingSecret.rLength))
        #expect(revealed.nonce == Data(count: PairingSecret.nonceLength))
        #expect(revealed.meuInviteID == meu && revealed.idDoOutro == outro)
    }
}
