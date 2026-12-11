import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §7 kind (10/07) — o plaintext do SBX1 é `kind(1) ‖ body`: o TIPO do corpo é estrutural
/// (dentro do AEAD), nunca inferido do claro. Decode estrito, fail-closed (gêmeo do SBXK 0x02).
@Suite("MessageBodyCodec — o kind do corpo da mensagem 1:1")
struct MessageBodyCodecTests {

    @Test("roundtrip .text e .keyShare — kind e body voltam intactos")
    func roundtrip() throws {
        for kind in [MessagePayloadKind.text, .keyShare] {
            let body = Data("olá, mundo — çãé 🚀".utf8)
            let wire = MessageBodyCodec.encode(kind: kind, copy: .blocked, body: body)
            #expect(wire.count == body.count + 1)
            let back = try MessageBodyCodec.decode(wire)
            #expect(back.kind == kind)
            #expect(back.body == body)
        }
    }

    @Test("body VAZIO é válido (texto \"\") — 1 byte de wire")
    func emptyBody() throws {
        let wire = MessageBodyCodec.encode(kind: .text, copy: .blocked, body: Data())
        #expect(wire == Data([0x01]))
        let back = try MessageBodyCodec.decode(wire)
        #expect(back.kind == .text)
        #expect(back.body.isEmpty)
    }

    @Test("plaintext VAZIO (nem o kind) → .empty — nunca gerado por nós; fail-closed")
    func emptyPlaintext() {
        #expect(throws: MessageBodyError.empty) { _ = try MessageBodyCodec.decode(Data()) }
    }

    @Test("kind DESCONHECIDO → .unknownKind tipado (futuro/forjado; e o layout PRÉ-kind cai aqui: 1º byte UTF-8 de texto antigo não é 0x01/0x02/0x05; e os kinds da sessão, 0x03, 0x04 e 0x06, no regime de época)")
    func unknownKind() {
        // 0x00, um kind futuro, e o 1º byte de um texto antigo ("o" = 0x6F): todos fail-closed.
        for byte in [UInt8(0x00), 0x03, 0x04, 0x6F, 0xFF] {
            #expect(throws: MessageBodyError.unknownKind(byte)) {
                _ = try MessageBodyCodec.decode(Data([byte]) + Data("resto".utf8))
            }
        }
    }

    @Test("injetividade de fronteira: o kind NÃO vaza pro body nem o body encolhe (N19 em miniatura)")
    func boundary() throws {
        // body que COMEÇA com bytes de kind válidos — a fronteira é posicional, não por valor:
        let tricky = Data([0x02, 0x01]) + Data("x".utf8)
        let wire = MessageBodyCodec.encode(kind: .text, copy: .blocked, body: tricky)
        let back = try MessageBodyCodec.decode(wire)
        #expect(back.kind == .text)
        #expect(back.body == tricky)
    }

    // ===== §61 K1 — a política de cópia vai no kind do texto, dentro do AEAD (0x01 bloqueada, 0x05 permitida) =====

    @Test("K1 — (kind, política) ↔ byte: (.text, .blocked) ↔ 0x01, (.text, .allowed) ↔ 0x05, (.keyShare, .blocked) ↔ 0x02; a ida e a volta devolvem o par e o corpo")
    func copyPolicyTable() throws {
        let body = Data("olá — çãé 🚀".utf8)
        let cases: [(MessagePayloadKind, CopyPolicy, UInt8)] = [(.text, .blocked, 0x01), (.text, .allowed, 0x05), (.keyShare, .blocked, 0x02)]
        for (kind, copy, byte) in cases {
            #expect(MessageBodyCodec.wireKind(kind, copy) == byte)
            let wire = MessageBodyCodec.encode(kind: kind, copy: copy, body: body)
            #expect(wire == Data([byte]) + body, "o byte de wire ou o tamanho (nenhum byte novo) de \(kind)/\(copy)")
            let back = try MessageBodyCodec.decode(wire)
            #expect(back.kind == kind && back.copy == copy && back.body == body)
        }
    }

    @Test("K1 — o key-share não tem política: o encode com .allowed é IGUAL ao com .blocked (o byte é sempre 0x02), e o decode devolve .blocked")
    func keyShareHasNoPolicy() throws {
        let body = Data("share".utf8)
        #expect(MessageBodyCodec.encode(kind: .keyShare, copy: .allowed, body: body) == MessageBodyCodec.encode(kind: .keyShare, copy: .blocked, body: body))
        #expect(MessageBodyCodec.wireKind(.keyShare, .allowed) == 0x02 && MessageBodyCodec.wireKind(.keyShare, .blocked) == 0x02)
        #expect(try MessageBodyCodec.decode(Data([0x02]) + body).copy == .blocked)
    }

    @Test("K1 — TODO byte fora de {0x01, 0x02, 0x05, 0x07, 0x0C, 0x0D}, os 250 valores, é unknownKind (inclusive os kinds de sessão 0x03, 0x04, 0x06, 0x0E e 0x0F, e os do ADPCM de antes, 0x08 a 0x0B, que não se reutilizam); o 0x07 é o do código curto (TASK-76), o 0x0C/0x0D o do áudio selado (spec-audio-compor §16.3.1)")
    func everyOtherByteIsUnknown() {
        let known: Set<UInt8> = [0x01, 0x02, 0x05, 0x07, 0x0C, 0x0D]
        var tried = 0
        for b in UInt8.min...UInt8.max where !known.contains(b) {
            tried += 1
            #expect(throws: MessageBodyError.unknownKind(b)) { _ = try MessageBodyCodec.decode(Data([b]) + Data("resto".utf8)) }
        }
        #expect(tried == 250)
    }

    @Test("K1 — a política não vaza para o body (a injetividade de hoje, com o par novo): um corpo que começa por 0x05 ou 0x01 volta intacto nas duas políticas")
    func policyDoesNotLeakIntoBody() throws {
        for copy in [CopyPolicy.blocked, .allowed] {
            for lead in [UInt8(0x01), 0x02, 0x05] {
                let tricky = Data([lead, 0x05]) + Data("x".utf8)
                let back = try MessageBodyCodec.decode(MessageBodyCodec.encode(kind: .text, copy: copy, body: tricky))
                #expect(back.kind == .text && back.copy == copy && back.body == tricky)
            }
        }
    }

    // ===== o corpo decifrado é segredo: um dono só, zerado no buffer em que mora (§8.1; G4, área 1, rodada 2) =====

    @Test("decode — o corpo devolvido tem buffer PRÓPRIO: não aponta para dentro do plaintext; zerar o plaintext zera o buffer de verdade e não toca o corpo")
    func bodyIsOwnedCopy() throws {
        let wire = MessageBodyCodec.encode(kind: .text, copy: .blocked, body: Data(repeating: 0x5A, count: 40))
        let raw = UnsafeMutableRawPointer.allocate(byteCount: wire.count, alignment: 1)
        defer { raw.deallocate() }
        wire.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: wire.count) }
        var plaintext = Data(bytesNoCopy: raw, count: wire.count, deallocator: .none)   // buffer MEU, referência única
        var decoded = try MessageBodyCodec.decode(plaintext)
        let inside = decoded.body.withUnsafeBytes { p in
            p.baseAddress.map { $0 >= UnsafeRawPointer(raw) && $0 < UnsafeRawPointer(raw + wire.count) } ?? false
        }
        #expect(!inside, "o corpo aponta para dentro do plaintext")
        plaintext.secureScrub()
        #expect((0..<wire.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "zerar o plaintext não zerou o buffer: o corpo ainda o compartilha")
        #expect(decoded.body == Data(repeating: 0x5A, count: 40), "zerar o plaintext mudou o corpo")
        decoded.scrub()
    }

    @Test("MessageBody.scrub — zera o corpo no buffer em que ele mora (o dono zera, não uma cópia); o kind fica")
    func scrubZeroesInPlace() {
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 40, alignment: 1)
        defer { buffer.deallocate() }
        buffer.copyBytes(from: Array("segredo-de-quarenta-bytes-para-o-teste-x".utf8))
        var decoded = MessageBody(kind: .keyShare, copy: .blocked, body: Data(bytesNoCopy: buffer.baseAddress!, count: 40, deallocator: .none))
        #expect(buffer.contains { $0 != 0 })
        decoded.scrub()
        #expect(buffer.allSatisfy { $0 == 0 })
        #expect(decoded.kind == .keyShare)
    }
}
