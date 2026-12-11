import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — codec do corpo de mensagem de sessão 1:1 (criptografia.md §19.3). O plaintext é
/// `kind(1) ‖ body`, com dois kinds novos além de `text` (0x01) e `keyShare` (0x02):
/// **0x03 = anexo de sessão** e **0x04 = keyShare em sessão**. O `body` é
/// `LP(texto) ‖ LP(abertura_reposta) ‖ LP(cert_object)` — cada `LP` (4 B BE) com comprimento zero
/// quando ausente. Decode estrito: os três `LP` são obrigatórios e posicionais; `abertura_reposta`,
/// quando presente, é `série(4 BE) ‖ chave pública do modo`. Kinds 0x03/0x04 (e o 0x06, o do anexo com a cópia permitida, §61) **só** em envelope de
/// sessão; o regime de época emite 0x01/0x02 (e o 0x05, o do texto com a cópia permitida) — um kind de sessão numa mensagem de época é `unknownKind`, e o do regime de época na sessão também
/// (fail-closed).
@Suite("SessionBodyCodec (D1, §19.3)")
struct SessionBodyCodecTests {
    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    // ===== round-trip: 2 kinds × com/sem cada anexo =====

    @Test("round-trip — 0x03 (anexo) com/sem cada anexo")
    func roundTripAttachment() throws {
        var rng = SplitMix64(state: 0xB0D1)
        // sem nenhum anexo
        let b1 = SessionBody(kind: .attachment, copy: .blocked, text: rand(10, using: &rng),
                             repostedOpening: nil, certObject: nil)
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b1)) == b1)
        // só texto
        let b2 = SessionBody(kind: .attachment, copy: .blocked, text: rand(20, using: &rng),
                             repostedOpening: nil, certObject: nil)
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b2)) == b2)
        // texto + abertura_reposta
        let abertura = Data(repeating: 0xAA, count: 8) // série(4) ‖ pública(4) — placeholder
        let b3 = SessionBody(kind: .attachment, copy: .blocked, text: rand(5, using: &rng),
                             repostedOpening: abertura, certObject: nil)
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b3)) == b3)
        // todos os três
        let b4 = SessionBody(kind: .attachment, copy: .blocked, text: rand(3, using: &rng),
                             repostedOpening: abertura, certObject: rand(15, using: &rng))
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b4)) == b4)
    }

    @Test("round-trip — 0x04 (keyShare em sessão) com/sem cada anexo")
    func roundTripKeyShare() throws {
        var rng = SplitMix64(state: 0xB0D2)
        let b1 = SessionBody(kind: .keyShare, copy: .blocked, text: rand(12, using: &rng),
                             repostedOpening: nil, certObject: nil)
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b1)) == b1)
        let abertura = Data(repeating: 0xBB, count: 8)
        let b2 = SessionBody(kind: .keyShare, copy: .blocked, text: rand(7, using: &rng),
                             repostedOpening: abertura, certObject: rand(25, using: &rng))
        #expect(try SessionBodyCodec.decode(try SessionBodyCodec.encode(b2)) == b2)
    }

    // ===== §61 K2 — a política de cópia vai no kind do anexo de sessão (0x03 bloqueada, 0x06 permitida) =====

    @Test("K2 — (kind, política) ↔ byte: (.attachment, .blocked) ↔ 0x03, (.attachment, .allowed) ↔ 0x06, (.keyShare, .blocked) ↔ 0x04; a ida e a volta devolvem o par e os três campos")
    func copyPolicyTable() throws {
        var rng = SplitMix64(state: 0xB0D6)
        let cases: [(SessionBodyKind, CopyPolicy, UInt8)] = [(.attachment, .blocked, 0x03), (.attachment, .allowed, 0x06), (.keyShare, .blocked, 0x04)]
        for (kind, copy, byte) in cases {
            #expect(SessionBodyCodec.wireKind(kind, copy) == byte)
            let body = SessionBody(kind: kind, copy: copy, text: rand(9, using: &rng), repostedOpening: Data(repeating: 0xAA, count: 8),
                                   certObject: rand(14, using: &rng))
            let wire = SessionBodyCodec.encode(body)
            #expect(wire.first == byte)
            #expect(try SessionBodyCodec.decode(wire) == body)
        }
    }

    @Test("K2 — o key-share não tem política: o encode com .allowed é IGUAL ao com .blocked (o byte é sempre 0x04), e o decode devolve .blocked")
    func keyShareHasNoPolicy() throws {
        let text = Data("share".utf8)
        let allowed = SessionBodyCodec.encode(SessionBody(kind: .keyShare, copy: .allowed, text: text, repostedOpening: nil, certObject: nil))
        let blocked = SessionBodyCodec.encode(SessionBody(kind: .keyShare, copy: .blocked, text: text, repostedOpening: nil, certObject: nil))
        #expect(allowed == blocked && allowed.first == 0x04)
        #expect(try SessionBodyCodec.decode(allowed).copy == .blocked)
    }

    @Test("K2 — TODO byte fora de {0x03, 0x04, 0x06, 0x0E, 0x0F}, os 251 valores, é unknownKind — e o 0x05, o kind do texto permitido do regime de época, está entre eles, como o 0x0C/0x0D do áudio de época e os do ADPCM de antes, 0x08 a 0x0B (spec-audio-compor §16.3.1)")
    func everyOtherByteIsUnknown() {
        let known: Set<UInt8> = [0x03, 0x04, 0x06, 0x0E, 0x0F]
        let empties = Data(count: 12)   // os três LP vazios
        var tried = 0
        for b in UInt8.min...UInt8.max where !known.contains(b) {
            tried += 1
            #expect(throws: SessionBodyError.unknownKind(b)) { _ = try SessionBodyCodec.decode(Data([b]) + empties) }
        }
        #expect(tried == 251)
        #expect(!known.contains(0x05))
    }

    @Test("K2 — a política não vaza para o body: um texto que começa por 0x03, 0x06 ou 0x04 (ou por um byte do regime de época) volta intacto nas duas políticas, e o key-share com 0x04 ou 0x06 segue .blocked")
    func policyDoesNotLeakIntoBody() throws {
        for lead in [UInt8(0x03), 0x06, 0x04, 0x01, 0x05, 0x02] {
            let tricky = Data([lead, 0x06, 0x03]) + Data("x".utf8)
            for copy in [CopyPolicy.blocked, .allowed] {
                let body = SessionBody(kind: .attachment, copy: copy, text: tricky, repostedOpening: nil, certObject: nil)
                let back = try SessionBodyCodec.decode(SessionBodyCodec.encode(body))
                #expect(back.kind == .attachment && back.copy == copy && back.text == tricky && back == body)
            }
            let share = SessionBody(kind: .keyShare, copy: .blocked, text: tricky, repostedOpening: nil, certObject: nil)
            let sharedBack = try SessionBodyCodec.decode(SessionBodyCodec.encode(share))
            #expect(sharedBack.kind == .keyShare && sharedBack.copy == .blocked && sharedBack.text == tricky)
        }
    }

    // ===== decode estrito =====

    @Test("decode — LP faltando (só 1 ou 2 LPs) → erro")
    func missingLP() throws {
        var rng = SplitMix64(state: 0xB0D3)
        let text = rand(10, using: &rng)
        // só o texto (sem os 3 LPs)
        let wire1 = Data([0x03]) + LengthPrefix.lp(text)
        do {
            _ = try SessionBodyCodec.decode(wire1)
            #expect(Bool(false), "deveria ter lançado")
        }
        catch is SessionBodyError {
            // esperado
        } catch let outro {
            #expect(Bool(false), "erro inesperado: \(type(of: outro))")
        }
        // só 2 LPs
        let wire2 = Data([0x03]) + LengthPrefix.lp(text) + LengthPrefix.lp(Data())
        do {
            _ = try SessionBodyCodec.decode(wire2)
            #expect(Bool(false), "deveria ter lançado")
        }
        catch is SessionBodyError {
            // esperado
        } catch let outro {
            #expect(Bool(false), "erro inesperado: \(type(of: outro))")
        }
    }

    @Test("decode — byte depois do 3º LP → erro")
    func trailingByte() throws {
        var rng = SplitMix64(state: 0xB0D4)
        let b = SessionBody(kind: .attachment, copy: .blocked, text: rand(5, using: &rng),
                            repostedOpening: nil, certObject: nil)
        var wire = try SessionBodyCodec.encode(b)
        wire.append(0x00)
        do {
            _ = try SessionBodyCodec.decode(wire)
            #expect(Bool(false), "deveria ter lançado")
        }
        catch is SessionBodyError {
            // esperado
        } catch let outro {
            #expect(Bool(false), "erro inesperado: \(type(of: outro))")
        }
    }

    // ===== as partes com buffer PRÓPRIO (auditoria A5 de 27/09; o molde do `SessionStartPlaintextTests.partsAreOwnedCopies`) =====

    @Test("as três partes devolvidas têm buffer PRÓPRIO: nenhuma aponta para dentro do plaintext, zerar o plaintext (o que o cifrador faz) zera o buffer de verdade e não toca as partes — a zeragem não depende da ordem das duas")
    func partsAreOwnedCopies() throws {
        let body = SessionBody(kind: .attachment, copy: .blocked, text: Data(repeating: 0x5A, count: 40),
                               repostedOpening: Data(repeating: 0xAA, count: 8), certObject: Data(repeating: 0xC3, count: 24))
        let encoded = SessionBodyCodec.encode(body)
        let raw = UnsafeMutableRawPointer.allocate(byteCount: encoded.count, alignment: 1)
        defer { raw.deallocate() }
        encoded.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: encoded.count) }
        var plaintext = Data(bytesNoCopy: raw, count: encoded.count, deallocator: .none)   // buffer MEU, referência única
        var parsed = try SessionBodyCodec.decode(plaintext)
        let inside = { (d: Data) -> Bool in d.withUnsafeBytes { p in
            guard let b = p.baseAddress else { return false }
            return b >= UnsafeRawPointer(raw) && b < UnsafeRawPointer(raw + encoded.count) } }
        #expect(!inside(parsed.text), "o texto aponta para dentro do plaintext")
        #expect(!inside(parsed.repostedOpening ?? Data()), "a abertura reposta aponta para dentro do plaintext")
        #expect(!inside(parsed.certObject ?? Data()), "o cert-object aponta para dentro do plaintext")
        plaintext.secureScrub()
        #expect((0..<encoded.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "o scrub do plaintext não zerou o buffer: uma das partes ainda o compartilha")
        #expect(parsed.text.allSatisfy { $0 == 0x5A } && parsed.certObject == Data(repeating: 0xC3, count: 24),
                "zerar o plaintext mudou uma parte: ela aliasava o buffer")
        parsed.scrub()
    }

    @Test("valida antes de copiar: um corpo que falha (sobra, ou LP curto no 2º ou no 3º campo, depois de o texto já estar no fio) não copia NADA; o que decodifica copia só os três campos (G4, área 1, rodada 5)")
    func validatesBeforeCopying() throws {
        let body = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data(repeating: 0x5A, count: 40),
                                                       repostedOpening: Data(repeating: 0xAA, count: 36), certObject: Data(repeating: 0xC3, count: 24)))
        let failing: [Data] = [body + Data([0x00]), Data(body.dropLast()), Data(body.prefix(1 + 4 + 40 + 2)), Data(body.prefix(1 + 4 + 40 + 4 + 36 + 1))]
        for wire in failing {
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionBodyError.self) { _ = try SessionBodyCodec.decode(wire, buffers: buffers.make) }
            #expect(buffers.count == 0, "o decode copiou antes de o corpo inteiro valer")
        }
        let buffers = TestOwnedBuffers()
        var ok = try SessionBodyCodec.decode(body, buffers: buffers.make)
        #expect(buffers.count == 3 && buffers.owns(ok.text) && ok.text == Data(repeating: 0x5A, count: 40))
        ok.scrub()
    }
}
