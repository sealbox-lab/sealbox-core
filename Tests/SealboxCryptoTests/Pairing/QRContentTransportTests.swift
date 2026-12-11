import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// QR de conteúdo (spec `qr-de-conteudo-e-vault-mode`, D1–D6) — bloco A: roteamento por magic
/// interno (`QRPayloadRouter`), teto D4 (128 KiB desde 18/09, fail-closed: nunca decodificar antes do teto)
/// e a fonte de frames de conteúdo (`QRContentFrames`) que REUSA o encoder fountain do bundle
/// (chunk 2.196 B desde 18/09 — o teto do QR (v40/L), o mesmo do convite). O frame `SBXQ` transporta bytes opacos (D1): o round-trip é wire →
/// frames → decoder → wire idêntico, e só então o roteador decide pelo magic do payload.
@Suite("QRContentTransport — roteamento por magic + teto D4 + frames de conteúdo (D1/D4/D6)")
struct QRContentTransportTests {

    /// Wire SBX1 real de EXATAMENTE `total` bytes: o ct absorve a diferença (bytes opacos, D1). A assinatura e o anexo (cert-object)
    /// vão DENTRO do cifrado (TASK-130): `inside` são os primeiros bytes do ct, opacos ao transporte como o resto.
    private func sbx1Wire(version: UInt8, total: Int, inside: Data = Data()) throws -> Data {
        let s = SBX1Codec.sizes(version: version)!   // os testes só usam 0x01–0x04
        let overhead = 10 + s.enc + (s.encSEP ?? 0) + 4
        let p = try Payload(
            version: version, flags: 0, recipientEpoch: 2,
            encapsulated: Data((0..<s.enc).map { UInt8(($0 &* 31) % 256) }),
            ciphertext: inside + Data((0..<(total - overhead - inside.count)).map { UInt8(($0 &* 31) % 256) }),
            hardwareEnvelope: s.encSEP.map { _ in Data((0..<1088).map { UInt8(($0 &* 31) % 256) }) }
        )
        return SBX1Codec().encode(p)
    }

    @Test("round-trip — wire SBX1 (4 versions) → frames → decoder (em ordem + embaralhado, seed fixa) → wire idêntico; classify ⇒ .message; contagem/ciclo D6")
    func roundTrip() throws {
        let cert = CanonicalBundleSerializer().certObject(
            try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false))
        // O total por caso cobre o overhead fixo do version (0x04: 2222 B) + a assinatura e o cert-object
        // real (~6,6 KB), dentro do ct — o ct absorve a diferença.
        let cases: [(inside: Data, total: Int)] = [(Data(), 8192), (cert, 12288)]
        for version: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            for c in cases {
                let wire = try sbx1Wire(version: version, total: c.total, inside: c.inside)
                let src = try QRContentFrames(wire: wire)
                // D6: 2N frames (sistemáticos + misturas, §9) e ciclo = frameCount / 15 fps (o compasso
                // da exibição cravado no device 10/07 — não os 5 fps da tabela "ponto de partida").
                // 18/09 (leitor no limite): conteúdo e convite no mesmo chunk, o teto do QR (2.196 B, v40/L), medido nos dois
                // aparelhos em ~1 s com QR de 340 pt, Vision e 4K30 — 15× menos frames que o 144 B da tabela "ponto de partida".
                #expect(QRContentFrames.chunkSize == 2196)   // 18/09: o teto do QR (v40/L), medido em aparelho
                #expect(src.frameCount == 2 * Int((Double(wire.count) / Double(QRContentFrames.chunkSize)).rounded(.up)))
                #expect(try QRContentFrames(wire: wire, chunkSize: 144).frameCount == 2 * Int((Double(wire.count) / 144.0).rounded(.up)))
                #expect(src.cycleSeconds == Double(src.frameCount) / QRContentFrames.displayFramesPerSecond)
                #expect(QRContentFrames.displayFramesPerSecond == 15)

                let inOrder = QRAnimatedDecoder()
                for f in src.frames { inOrder.accept(f) }
                #expect(inOrder.state == .complete && inOrder.bundle == wire)

                var rng = SplitMix64(state: 0xC0DE_0001 &+ UInt64(version))
                let shuffled = QRAnimatedDecoder()
                for f in src.frames.shuffled(using: &rng) { shuffled.accept(f) }
                #expect(shuffled.state == .complete && shuffled.bundle == wire)
                #expect(try QRPayloadRouter.classify(try #require(shuffled.bundle)) == .message)
            }
        }
    }

    @Test("teto D4 — 128 KiB desde 18/09 (era 32 KiB no chunk de 144 B; a 2.196 B são 60 chunks = 120 frames ≈ 8 s por ciclo, lidos em ~5–6 s); exatamente o teto ok (init + round-trip + classify); teto + 1 ⇒ .tooLarge; menor (Compact 0x02, ct vazio) ok")
    func ceiling() throws {
        // Wire real de EXATAMENTE 128 KiB (o ct absorve a diferença): init ok, round-trip ok, e o
        // classify passa no gate de tamanho (exatamente 128 KiB não é acima).
        #expect(QRPayloadRouter.maxBytes == 128 * 1024)
        let exact = try sbx1Wire(version: 0x02, total: QRPayloadRouter.maxBytes)
        let src = try QRContentFrames(wire: exact)
        let dec = QRAnimatedDecoder()
        for f in src.frames { dec.accept(f) }
        #expect(dec.state == .complete && dec.bundle == exact)
        #expect(try QRPayloadRouter.classify(exact) == .message)

        // 128 KiB + 1 ⇒ .tooLarge (fail-closed, antes de qualquer decode) — no gerador e no roteador.
        #expect(throws: QRPayloadError.tooLarge(bytes: QRPayloadRouter.maxBytes + 1)) {
            _ = try QRContentFrames(wire: exact + Data([0x00]))
        }
        #expect(throws: QRPayloadError.tooLarge(bytes: QRPayloadRouter.maxBytes + 1)) {
            _ = try QRPayloadRouter.classify(exact + Data([0x00]))
        }

        // O menor: Compact 0x02, ct vazio — round-trip ok.
        let s = SBX1Codec.sizes(version: 0x02)!
        let minWire = SBX1Codec().encode(
            try Payload(version: 0x02, flags: 0, recipientEpoch: 2,
                    encapsulated: Data(count: s.enc), ciphertext: Data(),
                    hardwareEnvelope: nil))
        let minSrc = try QRContentFrames(wire: minWire)
        let minDec = QRAnimatedDecoder()
        for f in minSrc.frames { minDec.accept(f) }
        #expect(minDec.state == .complete && minDec.bundle == minWire)
        #expect(try QRPayloadRouter.classify(minWire) == .message)
    }

    @Test("roteamento (D1) — SBXB ⇒ .bundle; SBX1/SBXG ⇒ .message; SBXV (encrypt-to-self) / outro magic / < 4 bytes ⇒ .unknownMagic; tamanho ANTES do magic")
    func routing() throws {
        // Bundle real (wire SBXB, §8) ⇒ .bundle — o contato, comportamento atual.
        let bundle = CanonicalBundleSerializer().canonicalData(
            try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false))
        #expect(try QRPayloadRouter.classify(bundle) == .bundle)

        let wire = try sbx1Wire(version: 0x02, total: 512)
        #expect(try QRPayloadRouter.classify(wire) == .message)

        // A chave COMPARTILHADA (SBXG, §12.6) também é mensagem para alguém — sai e entra por QR
        // (o Abrir já roteia o texto pelo magic). A chave PESSOAL (SBXV) não: encrypt-to-self não
        // tem para quem ir — magic desconhecido para o QR.
        #expect(try QRPayloadRouter.classify(Data("SBXG".utf8) + Data(count: 64)) == .message)
        #expect(throws: QRPayloadError.unknownMagic) {
            _ = try QRPayloadRouter.classify(Data("SBXV".utf8) + Data(count: 64))
        }
        #expect(throws: QRPayloadError.unknownMagic) {
            _ = try QRPayloadRouter.classify(Data("SBXK".utf8))
        }
        #expect(throws: QRPayloadError.unknownMagic) {
            _ = try QRPayloadRouter.classify(Data("SBX".utf8))   // 3 bytes: menos que 4
        }

        // Tamanho ANTES do magic (D4): "SBX1" + (teto + 8 KiB) ⇒ .tooLarge — não .message.
        #expect(throws: QRPayloadError.tooLarge(bytes: 4 + QRPayloadRouter.maxBytes + 8 * 1024)) {
            _ = try QRPayloadRouter.classify(Data("SBX1".utf8) + Data(count: QRPayloadRouter.maxBytes + 8 * 1024))
        }
    }

    @Test("TASK-76 (WR-5, M8): a revelação do código curto (SBXB 0x05) não viaja por QR — o classify recusa tipado, cru e no envelope SBXR, e o convite 0x04 segue .bundle / .relayedBundle")
    func revealIsNotCarriedByQR() throws {
        let s = CanonicalBundleSerializer()
        let reveal = try #require(PairingReveal(meuInviteID: Data(repeating: 1, count: 16), idDoOutro: Data(repeating: 2, count: 16),
                                                 r: Data(repeating: 3, count: 9), nonce: Data(repeating: 4, count: 16)))
        let revealWire = s.encodeReveal(reveal)
        #expect(throws: QRPayloadError.revealNotCarried) { _ = try QRPayloadRouter.classify(revealWire) }
        #expect(throws: QRPayloadError.revealNotCarried) { _ = try QRPayloadRouter.classify(QRPayloadRouter.relayEnvelope(revealWire)) }
        // fatia de um buffer maior (startIndex ≠ 0): o kind é contado a partir do startIndex
        let sliced = (Data([0xAA]) + revealWire).dropFirst()
        #expect(sliced.startIndex == 1)
        #expect(throws: QRPayloadError.revealNotCarried) { _ = try QRPayloadRouter.classify(sliced) }

        let bundle = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        let invite04 = s.canonicalData(try TestFixtures.withInvite(bundle, try TestFixtures.makeInvite(commitment: Data(repeating: 7, count: 32))))
        #expect(s.wireKind(invite04) == 0x04)
        #expect(try QRPayloadRouter.classify(invite04) == .bundle)
        #expect(try QRPayloadRouter.classify(QRPayloadRouter.relayEnvelope(invite04)) == .relayedBundle)
    }

    @Test("SBXR (a procedência do convite lido por QR, CM §42) — SBXR‖SBXB… ⇒ .relayedBundle e relayedInner devolve o interno (Data nova, startIndex 0); SBXR vazio / +3 bytes / ‖SBX1 / ‖SBXR‖SBXB ⇒ unknownMagic; o teto vale COM o envelope; round-trip pelos quadros")
    func relayedEnvelope() throws {
        let bundle = CanonicalBundleSerializer().canonicalData(
            try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false))
        let magic = Data("SBXR".utf8)

        // O envelope são os 4 bytes `SBXR` + o wire do convite, sem mudança.
        let envelope = QRPayloadRouter.relayEnvelope(bundle)
        #expect(envelope == magic + bundle)
        #expect(try QRPayloadRouter.classify(envelope) == .relayedBundle)
        let inner = QRPayloadRouter.relayedInner(envelope)
        #expect(inner == bundle)
        #expect(inner.startIndex == 0)   // Data NOVA: uma fatia com startIndex 4 quebraria a leitura por índice
        // Mesmo de um envelope que já é fatia de um buffer maior.
        let sliced = (Data([0xAA, 0xBB]) + envelope).dropFirst(2)
        #expect(sliced.startIndex == 2)
        #expect(try QRPayloadRouter.classify(sliced) == .relayedBundle)
        #expect(QRPayloadRouter.relayedInner(sliced).startIndex == 0)
        #expect(QRPayloadRouter.relayedInner(sliced) == bundle)
        // O cru continua `.bundle` (o "Meu QR" do dono na sala).
        #expect(try QRPayloadRouter.classify(bundle) == .bundle)

        // Cercas: a rigidez mora no classify — o interno tem de começar por SBXB.
        for bad in [magic,                                   // SBXR vazio
                    magic + Data("SBX".utf8),                // SBXR + menos de 4 bytes
                    magic + SBX1Codec.magic + Data(count: 64),   // SBXR‖SBX1
                    magic + Data("SBXG".utf8) + Data(count: 64), // SBXR‖SBXG
                    magic + magic + bundle] {                // SBXR‖SBXR‖SBXB
            #expect(throws: QRPayloadError.unknownMagic) { _ = try QRPayloadRouter.classify(bad) }
        }

        // O teto (D4) vale para o payload COM o envelope: o interno de `maxBytes − 3` estoura; o de `maxBytes − 4` cabe.
        let innerOver = Data("SBXB".utf8) + Data(count: QRPayloadRouter.maxBytes - 3 - 4)
        #expect(throws: QRPayloadError.tooLarge(bytes: QRPayloadRouter.maxBytes + 1)) {
            _ = try QRPayloadRouter.classify(QRPayloadRouter.relayEnvelope(innerOver))
        }
        let innerFits = Data("SBXB".utf8) + Data(count: QRPayloadRouter.maxBytes - 4 - 4)
        #expect(try QRPayloadRouter.classify(QRPayloadRouter.relayEnvelope(innerFits)) == .relayedBundle)

        // O quadro transporta o envelope como bytes opacos: wire → quadros → decoder → o mesmo envelope.
        let dec = QRAnimatedDecoder()
        for f in try QRContentFrames(wire: envelope).frames { dec.accept(f) }
        #expect(dec.state == .complete && dec.bundle == envelope)
        #expect(try QRPayloadRouter.classify(try #require(dec.bundle)) == .relayedBundle)
    }

    @Test("o kind do SBXB (§32.3, R6) — wireKind lê o byte de índice 5 CONTADO do startIndex (fatia inclusive); nil com menos de 6 bytes, magic ≠ SBXB ou versão ≠ 0x03; o classify dá .keyUpdate só para o kind 0x02 (o SBXR‖ dele segue .relayedBundle; versão ou kind desconhecidos seguem .bundle)")
    func sbxbKindRouting() throws {
        let serializer = CanonicalBundleSerializer()
        func header(_ version: UInt8, _ kind: UInt8) -> Data {
            Data("SBXB".utf8) + Data([version, kind]) + Data(count: 16)
        }
        // O kind no índice 5: 0x01, 0x02 e 0x03; o limite de 6 bytes é o próprio cabeçalho.
        #expect(serializer.wireKind(header(0x03, 0x01)) == 0x01)
        #expect(serializer.wireKind(header(0x03, 0x02)) == 0x02)
        #expect(serializer.wireKind(header(0x03, 0x03)) == 0x03)
        #expect(serializer.wireKind(Data("SBXB".utf8) + Data([0x03, 0x02])) == 0x02)
        #expect(serializer.wireKind(Data("SBXB".utf8) + Data([0x03])) == nil)   // 5 bytes
        #expect(serializer.wireKind(Data()) == nil)
        // Versão ≠ 0x03 e magic ≠ SBXB: nil.
        #expect(serializer.wireKind(header(0x02, 0x02)) == nil)
        #expect(serializer.wireKind(Data("SBXK".utf8) + Data([0x03, 0x02]) + Data(count: 16)) == nil)
        // Fatia com startIndex ≠ 0: o kind é o do conteúdo, não o do buffer de trás.
        let sliced = (Data([0xAA, 0xBB]) + header(0x03, 0x02)).dropFirst(2)
        #expect(sliced.startIndex == 2)
        #expect(serializer.wireKind(sliced) == 0x02)
        // O roteador: só o 0x02 vira .keyUpdate; o resto do SBXB segue .bundle (o decoder recusa).
        #expect(try QRPayloadRouter.classify(header(0x03, 0x02)) == .keyUpdate)
        #expect(try QRPayloadRouter.classify(sliced) == .keyUpdate)
        #expect(try QRPayloadRouter.classify(header(0x03, 0x01)) == .bundle)
        #expect(try QRPayloadRouter.classify(header(0x03, 0x03)) == .bundle)
        #expect(try QRPayloadRouter.classify(header(0x02, 0x02)) == .bundle)
        #expect(try QRPayloadRouter.classify(header(0x03, 0x07)) == .bundle)
        #expect(try QRPayloadRouter.classify(Data("SBXB".utf8)) == .bundle)
        // O SBXR‖SBXB com kind 0x02 segue .relayedBundle: o envelope só envolve o convite.
        #expect(try QRPayloadRouter.classify(QRPayloadRouter.relayEnvelope(header(0x03, 0x02))) == .relayedBundle)
    }

    @Test("D5 — o texto colável e o QR carregam os MESMOS bytes: sealedText(fromWire:) ⇄ wire(fromSealedText:) (base64url estrito); texto inválido ⇒ .notSealedText; vazio ⇒ .notSealedText; teto D4 no texto")
    func sealedTextIsTheSameBytes() throws {
        let wire = try sbx1Wire(version: 0x02, total: 700)
        let text = QRContentText.sealedText(fromWire: wire)
        #expect(text == wire.base64URLEncodedString())        // a MESMA codificação da porta de texto (§7)
        #expect(try QRContentText.wire(fromSealedText: text) == wire)
        #expect(try QRPayloadRouter.classify(try QRContentText.wire(fromSealedText: text)) == .message)
        // Espaços/quebras em volta (colagem) não contam; o miolo é estrito.
        #expect(try QRContentText.wire(fromSealedText: "  \n" + text + "\n") == wire)

        #expect(throws: QRPayloadError.notSealedText) { _ = try QRContentText.wire(fromSealedText: "") }
        #expect(throws: QRPayloadError.notSealedText) { _ = try QRContentText.wire(fromSealedText: "não é base64url!") }
        #expect(throws: QRPayloadError.notSealedText) { _ = try QRContentText.wire(fromSealedText: text + "=") }   // padding proibido (E-B64)

        // Teto D4 também pela porta de texto: 128 KiB + 1 de wire ⇒ .tooLarge, antes de qualquer decode.
        let big = try sbx1Wire(version: 0x02, total: QRPayloadRouter.maxBytes + 1)
        #expect(throws: QRPayloadError.tooLarge(bytes: QRPayloadRouter.maxBytes + 1)) {
            _ = try QRContentText.wire(fromSealedText: QRContentText.sealedText(fromWire: big))
        }
    }

    @Test("o teto D4 da porta de TEXTO nos dois lados: o selado do wire do teto exato volta o mesmo wire; o de um byte a mais ⇒ .tooLarge (bugs plantados no `wire(fromSealedText:)`: `<` no lugar de `<=`; `maxBytes + 1`)")
    func textCeilingIsExact() throws {
        let exact: Data = try sbx1Wire(version: 0x02, total: QRPayloadRouter.maxBytes)
        #expect(try QRContentText.wire(fromSealedText: QRContentText.sealedText(fromWire: exact)) == exact)
        #expect(throws: QRPayloadError.tooLarge(bytes: QRPayloadRouter.maxBytes + 1)) {
            _ = try QRContentText.wire(fromSealedText: QRContentText.sealedText(fromWire: exact + Data([0x00])))
        }
    }

    @Test("AT6-06 — o teto D4 do texto conta BYTES UTF-8, não caracteres: 4 caracteres com 200.000 acentos combinantes (400.004 B) ⇒ .tooLarge, antes do decode")
    func textCeilingCountsUTF8Bytes() {
        // «AAAA» seguido de 200.000 U+0301: são 4 Characters (o acento se funde ao último A) e 400.004 bytes de UTF-8.
        let hostile: String = "AAAA" + String(repeating: "\u{0301}", count: 200_000)
        #expect(hostile.count == 4 && hostile.utf8.count == 400_004, "a premissa: poucos caracteres, muitos bytes")
        var caught: QRPayloadError?
        do { _ = try QRContentText.wire(fromSealedText: hostile) } catch { caught = error }
        guard case .tooLarge(let bytes)? = caught else {
            Issue.record("esperava .tooLarge, veio \(String(describing: caught))")
            return
        }
        #expect(bytes > QRPayloadRouter.maxBytes)
    }

    @Test("hostil (estilo `fountainDecoderHostile`) — frames de wire SBX1 corrompidos/embaralhados/duplicados: nunca crasha; se completar ⇒ bundle == wire")
    func hostile() throws {
        // Wires SBX1 de N pequeno (o regime do fuzz fountain de referência: N ≤ 11, 200 rodadas).
        for (total, seed): (Int, UInt64) in [(500, 0xC0DE_5001), (1000, 0xC0DE_5002), (1500, 0xC0DE_5003)] {
            let wire = try sbx1Wire(version: 0x02, total: total)
            let frames = try QRContentFrames(wire: wire).frames

            // CONTROLE POSITIVO: frames limpos, em ordem, completam EXATO.
            let clean = QRAnimatedDecoder()
            for f in frames where clean.state != .complete { _ = clean.accept(f) }
            #expect(clean.state == .complete && clean.bundle == wire)

            // HOSTIL: embaralhado (ciclo reciclado do emissor) + frames DUPLICADOS + ~metade
            // corrompida, rodadas seeded.
            var rng = SplitMix64(state: seed)
            var completions = 0
            for _ in 0..<200 {
                let dec = QRAnimatedDecoder()
                let dupes = Int.random(in: frames.count / 4..<frames.count / 2, using: &rng)
                let feed = frames + frames.shuffled(using: &rng).prefix(dupes)
                for f in feed.shuffled(using: &rng) {
                    var b = [UInt8](f)
                    if Bool.random(using: &rng) {
                        for _ in 0..<Int.random(in: 1...6, using: &rng) {
                            b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
                        }
                    }
                    _ = dec.accept(Data(b))   // nunca crasha
                    if dec.state == .complete {
                        #expect(dec.bundle == wire)   // fail-fechado: só completa após o recheck de CRC
                        completions += 1
                        break
                    }
                }
            }
            // ANTI-VÁCUO: o ramo fail-fechado precisa REALMENTE ter sido exercitado.
            #expect(completions > 0, "wire \(total) B: nenhuma rodada hostil completou — o fail-fechado ficou vácuo")
        }
    }
}
