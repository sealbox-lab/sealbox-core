import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto
import SealboxCryptoTestSupport

/// O áudio selado ligado ao fio (spec-audio-compor §16.3.1, §16.3.2, §16.4.1, TASK-129 K9b): o `AudioClip.check` (a regra 11 é ESTRUTURA e
/// vem antes do `parse`; o áudio que o `parse` recusa sai sozinho, com o sinal), o `SecureAudio(validating:)` e o `PacketCursor`, e os kinds
/// novos `0x0C`/`0x0D` (época) e `0x0E`/`0x0F` (sessão), com os de antes (`0x08`–`0x0B`) recusados.
@Suite("O áudio selado no fio — AudioClip.check, SecureAudio(validating:), os kinds 0x0C–0x0F (spec-audio-compor §16.3, K9b)")
struct SealedAudioWireTests {
    private static func lp(_ d: Data) -> Data { BE.u32(UInt32(d.count)) + d }

    /// Um áudio válido com um byte do cookie trocado: a estrutura de quem o carrega vale, o `parse` recusa (regra 7).
    private static func badCookie(_ byteCount: Int = 300) -> Data {
        var a = SealedAudioFixture.clip(byteCount: byteCount)
        a[a.startIndex + 13] ^= 0xFF
        return a
    }

    @Test("§16.3.2 o check: a 11 (a soma, o vazio) é ESTRUTURA e decide antes do parse; o parse recusado é a classe áudio, com a regra; o aceito traz o cabeçalho")
    func checkSeparaAsDuasClasses() throws {
        let good = SealedAudioFixture.clip(byteCount: 500)
        guard case .accepted(let h) = AudioClip.check(textCount: 10, audio: good) else { Issue.record("o válido não foi aceito"); return }
        #expect(h == (try SealedAudioCodec.parse(good)))
        #expect(AudioClip.check(textCount: 10, audio: Self.badCookie()) == .audioRejected(.unknownCookie))
        #expect(AudioClip.check(textCount: 0, audio: Data()) == .tooLarge, "o áudio vazio é a 11")
        let limit = PastedWireLimit.maxPlaintextUTF8Bytes
        #expect(AudioClip.check(textCount: limit - 499, audio: good) == .tooLarge, "a soma passa do teto")
        #expect(AudioClip.check(textCount: limit - 300, audio: Self.badCookie()) == .audioRejected(.unknownCookie), "na borda, cabe: a 11 passa")
        #expect(AudioClip.check(textCount: limit - 299, audio: Self.badCookie()) == .tooLarge, "a 11 antes do parse")
    }

    @Test("§16.3.2 o rascunho e o backup (draftCheck): estrutura ⇒ malformed; o parse recusado ou acima de T − R ⇒ discarded; o válido ⇒ kept")
    func draftCheckRodaOParse() {
        let good = SealedAudioFixture.clip(byteCount: 400)
        #expect(AudioClip.draftCheck(text: Data("oi".utf8), audio: good) == .kept)
        #expect(AudioClip.draftStorable(text: Data("oi".utf8), audio: good))
        #expect(AudioClip.draftCheck(text: Data("oi".utf8), audio: Self.badCookie()) == .discarded)
        #expect(!AudioClip.draftStorable(text: Data("oi".utf8), audio: Self.badCookie()))
        #expect(AudioClip.draftCheck(text: Data(), audio: Data(repeating: 0x01, count: 40)) == .discarded, "bytes que não são áudio selado")
        let over = SealedAudioFixture.clip(byteCount: SealedAudioCodec.budget + 1)
        #expect(AudioClip.draftCheck(text: Data(), audio: over) == .discarded, "R-5a: acima de T − R")
        #expect(AudioClip.draftCheck(text: Data("oi".utf8), audio: Data()) == .malformed, "o áudio vazio")
    }

    @Test("§16.3.2 SecureAudio só nasce válido: guarda a taxa e as amostras do cabeçalho; o que o parse recusa não vira SecureAudio")
    func secureAudioSoNasceValido() throws {
        let good = SealedAudioFixture.clip(byteCount: 900)
        let h = try SealedAudioCodec.parse(good)
        let audio = try SecureAudio(validating: good)
        #expect(audio.sampleRate == 24_000 && audio.validSampleCount == h.validSampleCount && audio.byteCount == good.count)
        #expect(audio.copyBytes() == good)
        #expect(throws: SealedAudioError.unknownCookie) { _ = try SecureAudio(validating: Self.badCookie()) }
        #expect(throws: SealedAudioError.tooShort) { _ = try SecureAudio(validating: Data([0x01])) }
    }

    @Test("§16.3.2 o PacketCursor copia pacote a pacote, no tamanho de cada um, e para no fim; buffer menor que o pacote ⇒ erro, nada copiado além")
    func cursorLePacoteAPacote() throws {
        let w = SealedAudioWriter(capacity: SealedAudioCodec.budget)
        let sizes = [100, 768, 1, 300]
        for (i, n) in sizes.enumerated() { try Data(repeating: UInt8(0x10 + i), count: n).withUnsafeBytes { try w.append($0) } }
        try w.finish(validSampleCount: sizes.count * 1024 - 2112)
        let audio = try SecureAudio(validating: w.withBytes { Data($0) })
        var cursor = audio.packets()
        var buffer = Data(count: 768)
        for (i, n) in sizes.enumerated() {
            buffer.resetBytes(in: 0..<buffer.count)
            let got = try buffer.withUnsafeMutableBytes { try cursor.next(into: $0) }
            #expect(got == n)
            #expect(buffer.prefix(n) == Data(repeating: UInt8(0x10 + i), count: n))
            #expect(buffer.dropFirst(n).allSatisfy { $0 == 0 }, "nada além do pacote \(i)")
        }
        #expect(try buffer.withUnsafeMutableBytes { try cursor.next(into: $0) } == nil)
        var short = audio.packets()
        var small = Data(repeating: 0xEE, count: 99)
        #expect(throws: SecureAudio.RangeError.outOfBounds) { _ = try small.withUnsafeMutableBytes { try short.next(into: $0) } }
        #expect(small == Data(repeating: 0xEE, count: 99))
    }

    @Test("§16.3.1 época: o corpo com áudio vai nos kinds 0x0C (cópia bloqueada) e 0x0D (permitida) e volta igual; o 0x08 e o 0x09 de antes ⇒ unknownKind")
    func epocaUsaOsKindsNovos() throws {
        let audio = SealedAudioFixture.clip(byteCount: 200)
        for (copy, byte) in [(CopyPolicy.blocked, UInt8(0x0C)), (.allowed, 0x0D)] {
            let body = try MessageBody(kind: .text, copy: copy, body: Data("oi".utf8), audio: audio)
            let wire = MessageBodyCodec.encode(body)
            #expect(wire == Data([byte]) + Self.lp(Data("oi".utf8)) + Self.lp(audio))
            #expect(try MessageBodyCodec.decode(wire) == body)
        }
        for old: UInt8 in [0x08, 0x09] {
            #expect(throws: MessageBodyError.unknownKind(old)) { try MessageBodyCodec.decode(Data([old]) + Self.lp(Data("oi".utf8)) + Self.lp(audio)) }
        }
    }

    @Test("§16.3.1 sessão: o 4º LP vai nos kinds 0x0E e 0x0F e volta igual; o 0x0A e o 0x0B de antes ⇒ unknownKind")
    func sessaoUsaOsKindsNovos() throws {
        let audio = SealedAudioFixture.clip(byteCount: 200)
        for (copy, byte) in [(CopyPolicy.blocked, UInt8(0x0E)), (.allowed, 0x0F)] {
            let body = try SessionBody(kind: .attachment, copy: copy, text: Data("oi".utf8), repostedOpening: nil, certObject: nil, audio: audio)
            let wire = SessionBodyCodec.encode(body)
            #expect(wire == Data([byte]) + Self.lp(Data("oi".utf8)) + Self.lp(Data()) + Self.lp(Data()) + Self.lp(audio))
            #expect(try SessionBodyCodec.decode(wire) == body)
        }
        for old: UInt8 in [0x0A, 0x0B] {
            let wire = Data([old]) + Self.lp(Data("oi".utf8)) + Self.lp(Data()) + Self.lp(Data()) + Self.lp(audio)
            #expect(throws: SessionBodyError.unknownKind(old)) { try SessionBodyCodec.decode(wire) }
        }
    }

    @Test("§16.4.1 mensagemComAudioRecusadoAbreComOTexto: a estrutura válida e o áudio recusado ⇒ o texto, sem o áudio, com a regra; o LP além do fim e a soma fora ⇒ malformedAudio")
    func mensagemComAudioRecusadoAbreComOTexto() throws {
        let text = Data("o texto fica".utf8)
        // época
        let epoch = try MessageBodyCodec.decode(Data([0x0C]) + Self.lp(text) + Self.lp(Self.badCookie()))
        #expect(epoch.body == text && epoch.audio == nil && epoch.audioDiscarded == .unknownCookie && epoch.copy == .blocked)
        #expect(throws: MessageBodyError.malformedAudio) { try MessageBodyCodec.decode(Data([0x0D]) + Self.lp(text) + BE.u32(301) + Self.badCookie()) }
        let big = Data(count: PastedWireLimit.maxPlaintextUTF8Bytes - 299)
        #expect(throws: MessageBodyError.malformedAudio) { try MessageBodyCodec.decode(Data([0x0C]) + Self.lp(big) + Self.lp(Self.badCookie())) }
        // sessão
        let session = try SessionBodyCodec.decode(Data([0x0F]) + Self.lp(text) + Self.lp(Data()) + Self.lp(Data()) + Self.lp(Self.badCookie()))
        #expect(session.text == text && session.audio == nil && session.audioDiscarded == .unknownCookie && session.copy == .allowed)
        #expect(throws: SessionBodyError.malformedAudio) {
            try SessionBodyCodec.decode(Data([0x0E]) + Self.lp(big) + Self.lp(Data()) + Self.lp(Data()) + Self.lp(Self.badCookie()))
        }
        // o válido segue com o áudio e sem o sinal
        let good = SealedAudioFixture.clip(byteCount: 300)
        let kept = try MessageBodyCodec.decode(Data([0x0C]) + Self.lp(text) + Self.lp(good))
        #expect(kept.audio == good && kept.audioDiscarded == nil)
    }

    @Test("§16.4.1 o sinal sobe à mensagem: o corpo decodificado vira o MessageAudio de três casos (o mesmo DraftAudio da K8b) — recusado ⇒ .audioDiscarded, válido ⇒ .kept com o cabeçalho, sem áudio ⇒ .absent")
    func oSinalSobeAMensagem() throws {
        let text = Data("o texto fica".utf8), good = SealedAudioFixture.clip(byteCount: 300)
        func audio(_ wire: Data) throws -> MessageAudio {
            let epoch = try MessageBodyCodec.decode(wire)
            return try MessageAudio(opening: epoch.audio, discarded: epoch.audioDiscarded != nil)
        }
        guard case .audioDiscarded = try audio(Data([0x0C]) + Self.lp(text) + Self.lp(Self.badCookie())) else {
            Issue.record("época: o áudio recusado não virou .audioDiscarded"); return
        }
        guard case .kept(let clip) = try audio(Data([0x0C]) + Self.lp(text) + Self.lp(good)) else { Issue.record("época: o válido não virou .kept"); return }
        let header = try SealedAudioCodec.parse(good)
        #expect(clip.copyBytes() == good && clip.validSampleCount == header.validSampleCount)
        guard case .absent = try audio(Data([0x01]) + text) else { Issue.record("época: o texto puro não virou .absent"); return }
        let session = try SessionBodyCodec.decode(Data([0x0F]) + Self.lp(text) + Self.lp(Data()) + Self.lp(Data()) + Self.lp(Self.badCookie()))
        guard case .audioDiscarded = try MessageAudio(opening: session.audio, discarded: session.audioDiscarded != nil) else {
            Issue.record("sessão: o áudio recusado não virou .audioDiscarded"); return
        }
        // nunca .kept com bytes que o parse recusa (o SecureAudio só nasce válido), mesmo que alguém passe os bytes
        #expect(throws: SealedAudioError.unknownCookie) { _ = try MessageAudio(opening: Self.badCookie(), discarded: false) }
    }
}
