import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto
import SealboxCryptoTestSupport

/// O áudio no corpo (spec-audio-compor §3, K2; os kinds e o áudio selado da §16.3, K9b): os kinds 0x0C/0x0D (época, `LP(texto) ‖ LP(áudio)`)
/// e 0x0E/0x0F (sessão, o 4º `LP`), a função única do teto (`AudioClip.fits`), os inits que lançam e a zeragem do áudio no buffer em que
/// ele mora (§10). O áudio dos casos é o selado válido do `SealedAudioFixture`, no tamanho exato que cada caso fixa.
@Suite("O áudio no corpo da mensagem — kinds 0x0C–0x0F, AudioClip.fits e os inits que lançam (spec-audio-compor §3, §16.3)")
struct AudioWireTests {
    private let limit = PastedWireLimit.maxPlaintextUTF8Bytes
    private func lp(_ d: Data) -> Data { BE.u32(UInt32(d.count)) + d }
    /// O áudio selado válido de `n` bytes (o fixture: o escritor real).
    private func clip(_ n: Int, fill: UInt8 = 0x5A) -> Data { SealedAudioFixture.clip(byteCount: n, fill: fill) }
    /// O menor áudio selado (61 B): o lugar do «1 B de áudio» de antes, que não é áudio selado.
    private var smallest: Data { clip(SealedAudioFixture.minimumByteCount) }

    // ===== a função única do teto =====

    @Test("AudioClip.fits (§16.4, D2): o áudio ≥ 1 B e ≤ T − max(R, texto) — o áudio nunca toma os 64 000 B do texto; o texto toma os do áudio")
    func fits() {
        let reserve = AudioClip.reservedTextBytes, maxAudio = limit - reserve
        #expect(reserve == 64_000, "D2: 64 KB lido como 64 000 B, decimal como o teto")
        #expect(AudioClip.fits(textCount: 0, audioCount: 1))
        #expect(AudioClip.fits(textCount: 0, audioCount: maxAudio), "só áudio, no máximo T − R")
        #expect(!AudioClip.fits(textCount: 0, audioCount: maxAudio + 1), "só áudio, 1 B dentro dos 64 000 do texto")
        #expect(AudioClip.fits(textCount: 1, audioCount: maxAudio), "o texto ≤ R sempre tem os seus 64 000 B")
        #expect(AudioClip.fits(textCount: reserve, audioCount: maxAudio), "texto = R com o áudio máximo: a soma encosta no teto")
        #expect(!AudioClip.fits(textCount: reserve + 1, audioCount: maxAudio), "texto > R: o texto maior encolhe o áudio")
        #expect(AudioClip.fits(textCount: reserve + 1, audioCount: maxAudio - 1))
        #expect(AudioClip.fits(textCount: limit - 1, audioCount: 1))
        #expect(AudioClip.fits(textCount: 700_000, audioCount: 700_000))
        #expect(!AudioClip.fits(textCount: 0, audioCount: 0), "o áudio vazio")
        #expect(!AudioClip.fits(textCount: 5, audioCount: 0), "o áudio vazio com texto")
        #expect(!AudioClip.fits(textCount: 1, audioCount: limit), "a soma passa do teto, cada parcela não")
        #expect(!AudioClip.fits(textCount: limit, audioCount: 1))
        #expect(!AudioClip.fits(textCount: 700_001, audioCount: 700_000))
    }

    @Test("AudioClip.storable e draftStorable (§16.4.1): guardar = o áudio válido POR SI (1 B a T − R), sem a soma; o texto de qualquer tamanho")
    func storable() {
        let maxAudio = limit - AudioClip.reservedTextBytes
        #expect(AudioClip.storable(audioCount: 1) && AudioClip.storable(audioCount: maxAudio))
        #expect(!AudioClip.storable(audioCount: 0), "o áudio vazio")
        #expect(!AudioClip.storable(audioCount: maxAudio + 1), "R-5: acima de T − R, nenhum caminho do compor o produz")
        #expect(AudioClip.draftStorable(text: Data(count: limit + 1), audio: clip(maxAudio)), "R-4: guarda o texto de qualquer tamanho com o áudio válido")
        #expect(!AudioClip.fits(textCount: limit + 1, audioCount: maxAudio), "o mesmo par não sela")
        #expect(!AudioClip.draftStorable(text: Data(), audio: clip(maxAudio + 1)), "R-5")
        #expect(!AudioClip.draftStorable(text: Data(), audio: Data()))
    }

    // ===== o regime de época: 0x0C/0x0D =====

    @Test("época — a tabela: (.text, .blocked, áudio) = 0x0C, (.text, .allowed, áudio) = 0x0D; sem áudio, a de antes")
    func durableTable() {
        #expect(MessageBodyCodec.wireKind(.text, .blocked, hasAudio: true) == 0x0C)
        #expect(MessageBodyCodec.wireKind(.text, .allowed, hasAudio: true) == 0x0D)
        #expect(MessageBodyCodec.wireKind(.text, .blocked) == 0x01 && MessageBodyCodec.wireKind(.text, .allowed) == 0x05)
    }

    @Test("época — roundtrip por política, texto+áudio e só áudio: o wire é kind ‖ LP(texto) ‖ LP(áudio) e volta igual")
    func durableRoundtrip() throws {
        for (copy, byte) in [(CopyPolicy.blocked, UInt8(0x0C)), (.allowed, 0x0D)] {
            for text in [Data(), Data("olá".utf8)] {
                for audio in [smallest, clip(300, fill: 0xA5)] {
                    let body = try MessageBody(kind: .text, copy: copy, body: text, audio: audio)
                    let wire = MessageBodyCodec.encode(body)
                    #expect(wire == Data([byte]) + lp(text) + lp(audio))
                    let back = try MessageBodyCodec.decode(wire)
                    #expect(back == body && back.kind == .text && back.copy == copy && back.body == text && back.audio == audio
                            && back.audioDiscarded == nil)
                }
            }
        }
        // sem áudio, o encode é o de antes (kind ‖ corpo)
        let plain = MessageBody(kind: .text, copy: .allowed, body: Data("oi".utf8))
        #expect(MessageBodyCodec.encode(plain) == Data([0x05]) + Data("oi".utf8))
        #expect(try MessageBodyCodec.decode(MessageBodyCodec.encode(plain)).audio == nil)
    }

    @Test("época — recusas, todas malformedAudio: áudio vazio, soma acima do teto (quem recebe), byte depois do último LP, LP incompleto")
    func durableRefusals() throws {
        let refused: [(String, Data)] = [
            ("áudio vazio", Data([0x0C]) + lp(Data("texto".utf8)) + lp(Data())),
            ("só-texto vazio e áudio vazio", Data([0x0D]) + lp(Data()) + lp(Data())),
            ("soma acima do teto", Data([0x0C]) + lp(Data([0x41])) + lp(clip(limit))),
            ("byte depois do último LP", Data([0x0C]) + lp(Data()) + lp(smallest) + Data([0])),
            ("LP do áudio incompleto", Data([0x0C]) + lp(Data()) + BE.u32(5) + Data([1, 2])),
            ("sem o LP do áudio", Data([0x0D]) + lp(Data("t".utf8))),
            ("só o kind", Data([0x0C])),
        ]
        for (label, wire) in refused {
            #expect(throws: MessageBodyError.malformedAudio, "\(label)") { _ = try MessageBodyCodec.decode(wire) }
        }
        // a borda (D2): o texto = R e o áudio = T − R, a soma no teto: abre com o áudio
        let reserve = AudioClip.reservedTextBytes, atMax = clip(limit - reserve)
        #expect(try MessageBodyCodec.decode(Data([0x0C]) + lp(Data(repeating: 0x41, count: reserve)) + lp(atMax)).audio == atMax)
        #expect(throws: MessageBodyError.malformedAudio, "o áudio nos 64 000 do texto") {
            _ = try MessageBodyCodec.decode(Data([0x0C]) + lp(Data()) + lp(clip(limit - reserve + 1)))
        }
    }

    @Test("época — o kind da sessão com áudio (0x0E, 0x0F; e o 0x0A, 0x0B de antes) é unknownKind: cada codec recusa o kind do outro regime")
    func durableRefusesSessionKinds() {
        for k: UInt8 in [0x0A, 0x0B, 0x0E, 0x0F] {
            #expect(throws: MessageBodyError.unknownKind(k)) { _ = try MessageBodyCodec.decode(Data([k]) + lp(Data()) + lp(smallest)) }
        }
    }

    @Test("época — o init que lança: áudio só com .text; .keyShare e .pairingCode com áudio recusam")
    func durableInit() throws {
        for kind in [MessagePayloadKind.keyShare, .pairingCode] {
            #expect(throws: MessageBodyError.malformedAudio, "\(kind)") {
                _ = try MessageBody(kind: kind, copy: .blocked, body: Data(count: 41), audio: smallest)
            }
            #expect(try MessageBody(kind: kind, copy: .blocked, body: Data(count: 41), audio: nil).audio == nil)
        }
        #expect(try MessageBody(kind: .text, copy: .blocked, body: Data(), audio: smallest).audio == smallest)
    }

    @Test("época — MessageBody.scrub zera também o áudio no buffer em que ele mora")
    func durableScrubZeroesAudio() throws {
        let source = smallest
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: source.count, alignment: 1)
        defer { buffer.deallocate() }
        buffer.copyBytes(from: source)
        var body = try MessageBody(kind: .text, copy: .blocked, body: Data("t".utf8),
                                   audio: Data(bytesNoCopy: buffer.baseAddress!, count: source.count, deallocator: .none))
        #expect(buffer.contains { $0 != 0 })
        body.scrub()
        #expect(buffer.allSatisfy { $0 == 0 })
        var decoded = try MessageBodyCodec.decode(Data([0x0C]) + lp(Data("t".utf8)) + lp(source))
        #expect(decoded.audio == source, "a premissa: o áudio decodificado")
        decoded.scrub()
        #expect(decoded.body == Data(count: 1) && decoded.audio == Data(count: source.count))
    }

    // ===== a sessão: 0x0E/0x0F =====

    @Test("sessão — a tabela: (.attachment, .blocked, áudio) = 0x0E, (.attachment, .allowed, áudio) = 0x0F; sem áudio, a de antes")
    func sessionTable() {
        #expect(SessionBodyCodec.wireKind(.attachment, .blocked, hasAudio: true) == 0x0E)
        #expect(SessionBodyCodec.wireKind(.attachment, .allowed, hasAudio: true) == 0x0F)
        #expect(SessionBodyCodec.wireKind(.attachment, .blocked) == 0x03 && SessionBodyCodec.wireKind(.attachment, .allowed) == 0x06)
    }

    @Test("sessão — roundtrip por política, com e sem os anexos, texto+áudio e só áudio: o 4º LP é o áudio")
    func sessionRoundtrip() throws {
        for (copy, byte) in [(CopyPolicy.blocked, UInt8(0x0E)), (.allowed, 0x0F)] {
            for text in [Data(), Data("olá".utf8)] {
                for (reposted, cert) in [(nil, nil), (Data(repeating: 0xAA, count: 8), Data(repeating: 0xBB, count: 5))] as [(Data?, Data?)] {
                    let audio = clip(77, fill: 0x3C)
                    let body = try SessionBody(kind: .attachment, copy: copy, text: text, repostedOpening: reposted, certObject: cert, audio: audio)
                    let wire = SessionBodyCodec.encode(body)
                    #expect(wire == Data([byte]) + lp(text) + lp(reposted ?? Data()) + lp(cert ?? Data()) + lp(audio))
                    let back = try SessionBodyCodec.decode(wire)
                    #expect(back == body && back.copy == copy && back.audio == audio && back.audioDiscarded == nil)
                }
            }
        }
        let plain = SessionBody(kind: .attachment, copy: .blocked, text: Data("oi".utf8), repostedOpening: nil, certObject: nil)
        #expect(try SessionBodyCodec.decode(SessionBodyCodec.encode(plain)).audio == nil)
    }

    @Test("sessão — recusas: áudio vazio e soma acima do teto = malformedAudio; byte depois do 4º LP = trailingBytes; LP incompleto = shortLP")
    func sessionRefusals() throws {
        let three = lp(Data()) + lp(Data()) + lp(Data())
        #expect(throws: SessionBodyError.malformedAudio) { _ = try SessionBodyCodec.decode(Data([0x0E]) + lp(Data("t".utf8)) + lp(Data()) + lp(Data()) + lp(Data())) }
        #expect(throws: SessionBodyError.malformedAudio) {
            _ = try SessionBodyCodec.decode(Data([0x0F]) + lp(Data([0x41])) + lp(Data()) + lp(Data()) + lp(clip(limit)))
        }
        #expect(throws: SessionBodyError.trailingBytes) { _ = try SessionBodyCodec.decode(Data([0x0E]) + three + lp(smallest) + Data([0])) }
        #expect(throws: SessionBodyError.shortLP) { _ = try SessionBodyCodec.decode(Data([0x0E]) + three) }
        #expect(throws: SessionBodyError.shortLP) { _ = try SessionBodyCodec.decode(Data([0x0F]) + three + BE.u32(9) + Data([1])) }
        // a borda (D2): o texto = R e o áudio = T − R, a soma no teto: abre com o áudio
        let reserve = AudioClip.reservedTextBytes, atMax = clip(limit - reserve)
        #expect(try SessionBodyCodec.decode(Data([0x0E]) + lp(Data(repeating: 0x41, count: reserve)) + lp(Data()) + lp(Data())
                                            + lp(atMax)).audio == atMax)
        #expect(throws: SessionBodyError.malformedAudio, "o áudio nos 64 000 do texto") {
            _ = try SessionBodyCodec.decode(Data([0x0E]) + three + lp(clip(limit - reserve + 1)))
        }
    }

    @Test("sessão — o kind de época com áudio (0x0C, 0x0D; e o 0x08, 0x09 de antes) é unknownKind")
    func sessionRefusesDurableKinds() {
        for k: UInt8 in [0x08, 0x09, 0x0C, 0x0D] {
            #expect(throws: SessionBodyError.unknownKind(k)) { _ = try SessionBodyCodec.decode(Data([k]) + lp(Data()) + lp(smallest)) }
        }
    }

    @Test("sessão — o init que lança: áudio só com .attachment; .keyShare com áudio recusa")
    func sessionInit() throws {
        #expect(throws: SessionBodyError.malformedAudio) {
            _ = try SessionBody(kind: .keyShare, copy: .blocked, text: Data(count: 40), repostedOpening: nil, certObject: nil, audio: smallest)
        }
        #expect(try SessionBody(kind: .keyShare, copy: .blocked, text: Data(count: 40), repostedOpening: nil, certObject: nil, audio: nil).audio == nil)
    }

    @Test("sessão — SessionBody.scrub zera também o áudio no buffer em que ele mora")
    func sessionScrubZeroesAudio() throws {
        let source = smallest
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: source.count, alignment: 1)
        defer { buffer.deallocate() }
        buffer.copyBytes(from: source)
        var body = try SessionBody(kind: .attachment, copy: .blocked, text: Data("t".utf8), repostedOpening: nil, certObject: nil,
                                   audio: Data(bytesNoCopy: buffer.baseAddress!, count: source.count, deallocator: .none))
        #expect(buffer.contains { $0 != 0 })
        body.scrub()
        #expect(buffer.allSatisfy { $0 == 0 })
    }

    // ===== as guardas de envio =====

    @Test("guarda de envio — a sessão soma o áudio: 1 B de texto + o teto de áudio recusa; sem áudio, o teto do texto de sempre")
    func sendGuards() throws {
        let over = try SessionBody(kind: .attachment, copy: .blocked, text: Data([0x41]), repostedOpening: nil, certObject: nil,
                                   audio: clip(limit))
        #expect(!SessionCipher.withinLimit(over), "a sessão contou só o texto")
        let reserve = AudioClip.reservedTextBytes   // D2: o texto = R e o áudio = T − R, a soma no teto
        let atLimit = try SessionBody(kind: .attachment, copy: .blocked, text: Data(count: reserve), repostedOpening: nil, certObject: nil,
                                      audio: clip(limit - reserve))
        #expect(SessionCipher.withinLimit(atLimit))
        let empty = try SessionBody(kind: .attachment, copy: .blocked, text: Data([0x41]), repostedOpening: nil, certObject: nil, audio: Data())
        #expect(!SessionCipher.withinLimit(empty), "o áudio vazio passou na guarda")
        #expect(SessionCipher.withinLimit(SessionBody(kind: .attachment, copy: .blocked, text: Data(count: limit), repostedOpening: nil, certObject: nil)))
        #expect(!SessionCipher.withinLimit(SessionBody(kind: .attachment, copy: .blocked, text: Data(count: limit + 1), repostedOpening: nil, certObject: nil)))
        #expect(!AudioClip.sendable(textCount: 1, audioCount: limit) && AudioClip.sendable(textCount: limit, audioCount: nil))
    }

    // ===== o SecureAudio =====

    @Test("SecureAudio — guarda os bytes, conta-os e devolve uma cópia com buffer próprio")
    func secureAudio() throws {
        let original = clip(123, fill: 0x5E)
        var source = original
        let audio = try SecureAudio(validating: source)
        source.secureScrub()
        #expect(audio.byteCount == 123)
        var copy = audio.copyBytes()
        #expect(copy == original)
        copy.secureScrub()
        #expect(audio.copyBytes() == original, "zerar a cópia mexeu no guardado")
    }

    /// Um áudio selado de 200 B cujos pacotes trazem bytes crescentes (o deslocamento no áudio, mod 256): fora o cabeçalho, nenhuma faixa
    /// deslocada repete a original (o fixture enche os pacotes com um byte só).
    private func distinctClip() throws -> Data {
        let head = 13 + SealedAudioCodec.current.cookie.count, w = SealedAudioWriter(capacity: 200)
        var at = head
        for size in [48, 47, 47] {   // 200 − cabeçalho − 3 × 2: os 3 pacotes da menor contagem
            let packet = Data((0..<size).map { UInt8(truncatingIfNeeded: at + 2 + $0) })
            try packet.withUnsafeBytes { try w.append($0) }
            at += 2 + size
        }
        try w.finish(validSampleCount: 3 * SealedAudioCodec.current.framesPerPacket - SealedAudioCodec.current.primingFrames)
        let bytes = w.withBytes { Data($0) }
        #expect(bytes.count == 200, "a premissa: 200 B")
        return bytes
    }

    @Test("SecureAudio.withBytes(in:) — a faixa lida no lugar: a inteira é o copyBytes, o meio e as bordas são os bytes da faixa; fora ou vazia lança")
    func secureAudioRange() throws {
        let source = try distinctClip()   // os pacotes com bytes diferentes: a faixa deslocada não passa por igual
        let audio = try SecureAudio(validating: source)
        let n = audio.byteCount
        #expect(try audio.withBytes(in: 0..<n) { Data($0) } == audio.copyBytes())
        #expect(try audio.withBytes(in: 37..<91) { Data($0) } == source[37..<91])
        #expect(try audio.withBytes(in: 0..<1) { Data($0) } == source[0..<1])
        #expect(try audio.withBytes(in: (n - 1)..<n) { Data($0) } == source[(n - 1)..<n])
        for bad in [0..<(n + 1), (n - 1)..<(n + 1), n..<(n + 1), -1..<3, 7..<7, 0..<0, n..<n] {
            #expect(throws: SecureAudio.RangeError.outOfBounds, "\(bad)") { try audio.withBytes(in: bad) { _ in () } }
        }
        // o áudio vazio (a faixa 0..<0 dele lançava) não chega a existir como SecureAudio (§16.3.2, regra 1): a garantia passou ao tipo
        #expect(throws: SealedAudioError.tooShort) { _ = try SecureAudio(validating: Data()) }
    }
}
