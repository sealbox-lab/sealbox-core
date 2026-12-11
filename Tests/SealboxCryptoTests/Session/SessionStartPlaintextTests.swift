import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O plaintext do INÍCIO (criptografia.md §19.17.1): `LP(assinatura) ‖ LP(h_corpo_assinado) ‖ corpo`. Parse estrito e posicional, à
/// mão sobre o `Data`, e — o que se mede aqui — as três partes devolvidas têm buffer PRÓPRIO: quem abriu o plaintext o zera depois
/// (`secureScrub`), e uma fatia que aliasasse o buffer faria essa zeragem cair na cópia-na-escrita e deixar o texto vivo.
@Suite("SessionStartPlaintext (§19.17.1) — parse estrito e cópias próprias")
struct SessionStartPlaintextTests {
    private let sig64 = Data((0..<64).map { UInt8($0) })
    private let hash = Data(repeating: 0xAB, count: 32)

    @Test("round-trip nos três modos, com e sem o hash do corpo: a assinatura tem o tamanho do modo, o hash é 32 B ou ausente (LP zero), e o corpo é tudo o que sobra")
    func roundTrip() throws {
        for (mode, sig) in [(CryptoMode.classic, 64), (.compact, 64), (.quantum, 3309)] {
            let signature = Data((0..<sig).map { UInt8(truncatingIfNeeded: $0) })
            for h in [hash, nil] {
                let body = Data([0x01, 0x6F, 0x69])
                let plaintext = SessionStartPlaintext.encode(signature: signature, signedBodyHash: h, body: body)
                #expect(plaintext.count == 4 + sig + 4 + (h?.count ?? 0) + 3, "\(mode)")
                #expect(plaintext.prefix(4) == BE.u32(UInt32(sig)))
                #expect(plaintext[plaintext.startIndex + 4 + sig ..< plaintext.startIndex + 8 + sig] == BE.u32(UInt32(h?.count ?? 0)))
                let parsed = try SessionStartPlaintext.decode(plaintext, mode: mode)
                #expect(parsed.signature == signature && parsed.signedBodyHash == h && parsed.body == body, "\(mode)")
            }
        }
    }

    @Test("estrito: LP incompleto (shortLP), assinatura fora do tamanho do modo (badSignature), hash que não é 0 nem 32 B (badHash); corpo vazio é permitido aqui (quem o recusa é o codec do corpo)")
    func strict() throws {
        let good = SessionStartPlaintext.encode(signature: sig64, signedBodyHash: hash, body: Data([0x01]))
        #expect(throws: SessionStartPlaintextError.shortLP) { _ = try SessionStartPlaintext.decode(Data([0, 0]), mode: .compact) }
        #expect(throws: SessionStartPlaintextError.shortLP) { _ = try SessionStartPlaintext.decode(good.prefix(60), mode: .compact) }
        #expect(throws: SessionStartPlaintextError.shortLP) { _ = try SessionStartPlaintext.decode(good.prefix(4 + 64 + 4 + 10), mode: .compact) }
        var huge = good; huge.replaceSubrange(0..<4, with: BE.u32(.max))
        #expect(throws: SessionStartPlaintextError.shortLP) { _ = try SessionStartPlaintext.decode(huge, mode: .compact) }
        #expect(throws: SessionStartPlaintextError.badSignature) { _ = try SessionStartPlaintext.decode(good, mode: .quantum) }
        let sig63 = SessionStartPlaintext.encode(signature: sig64.dropLast(), signedBodyHash: nil, body: Data([0x01]))
        #expect(throws: SessionStartPlaintextError.badSignature) { _ = try SessionStartPlaintext.decode(sig63, mode: .compact) }
        let hash31 = SessionStartPlaintext.encode(signature: sig64, signedBodyHash: hash.dropLast(), body: Data([0x01]))
        #expect(throws: SessionStartPlaintextError.badHash) { _ = try SessionStartPlaintext.decode(hash31, mode: .compact) }
        let empty = try SessionStartPlaintext.decode(SessionStartPlaintext.encode(signature: sig64, signedBodyHash: nil, body: Data()), mode: .compact)
        #expect(empty.body.isEmpty && empty.signedBodyHash == nil)
    }

    @Test("sobre uma FATIA (startIndex ≠ 0) o parse respeita os índices da fatia")
    func slices() throws {
        let plaintext = Data([9, 9, 9]) + SessionStartPlaintext.encode(signature: sig64, signedBodyHash: hash, body: Data([0x01, 0x02]))
        let parsed = try SessionStartPlaintext.decode(plaintext[3...], mode: .compact)
        #expect(parsed.signature == sig64 && parsed.signedBodyHash == hash && parsed.body == Data([0x01, 0x02]))
    }

    @Test("as três partes devolvidas têm buffer PRÓPRIO: nenhuma aponta para dentro do plaintext, zerar o plaintext (o que o cifrador faz) zera o buffer de verdade e não toca as partes, e zerar o corpo não toca o plaintext")
    func partsAreOwnedCopies() throws {
        let encoded = SessionStartPlaintext.encode(signature: sig64, signedBodyHash: hash, body: Data(repeating: 0x5A, count: 40))
        let raw = UnsafeMutableRawPointer.allocate(byteCount: encoded.count, alignment: 1)
        defer { raw.deallocate() }
        encoded.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: encoded.count) }
        var plaintext = Data(bytesNoCopy: raw, count: encoded.count, deallocator: .none)   // buffer MEU, referência única
        var parsed = try SessionStartPlaintext.decode(plaintext, mode: .compact)
        let inside = { (d: Data) -> Bool in d.withUnsafeBytes { p in
            guard let b = p.baseAddress else { return false }
            return b >= UnsafeRawPointer(raw) && b < UnsafeRawPointer(raw + encoded.count) } }
        #expect(!inside(parsed.signature), "a assinatura aponta para dentro do plaintext")
        #expect(!inside(parsed.signedBodyHash ?? Data()), "o hash aponta para dentro do plaintext")
        #expect(!inside(parsed.body), "o corpo aponta para dentro do plaintext")
        plaintext.secureScrub()
        #expect((0..<encoded.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "o scrub do plaintext não zerou o buffer: uma das partes ainda o compartilha")
        #expect(parsed.body.allSatisfy { $0 == 0x5A } && parsed.signature == sig64, "zerar o plaintext mudou uma parte: ela aliasava o buffer")
        parsed.body.secureScrub()
        parsed.signature.secureScrub()
    }

    @Test("valida antes de copiar: um plaintext do início que falha (a assinatura ou o h fora do tamanho, o LP do h curto) não copia NADA; o que decodifica copia a assinatura, o h e o corpo (G4, área 1, rodada 5)")
    func validatesBeforeCopying() throws {
        let sig = Data(repeating: 0xAB, count: 64), hash = Data(repeating: 0xCD, count: 32), body = Data([0x03]) + Data(repeating: 0x11, count: 20)
        let good = SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: body)
        let failing: [Data] = [
            SessionStartPlaintext.encode(signature: sig.dropLast(), signedBodyHash: nil, body: body),
            SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash.dropLast(), body: body),
            Data(good.prefix(4 + 64 + 2)),
        ]
        for wire in failing {
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionStartPlaintextError.self) { _ = try SessionStartPlaintext.decode(wire, mode: .compact, buffers: buffers.make) }
            #expect(buffers.count == 0, "o decode copiou antes de o plaintext inteiro valer")
        }
        let buffers = TestOwnedBuffers()
        var ok = try SessionStartPlaintext.decode(good, mode: .compact, buffers: buffers.make)
        #expect(buffers.count == 3 && buffers.owns(ok.signature) && ok.signature == sig && ok.signedBodyHash == hash && ok.body == body)
        ok.signature.secureScrub()
    }

    @Test("o início inteiro (decodeWithBody) valida o corpo ANTES de copiar a assinatura: com os dois LP certos e o corpo malformado (kind fora, LP curto, sobra), nada é copiado; o que decodifica devolve o corpo decodificado e o SHA3-256 dele como veio (G4, área 1, rodada 6)")
    func decodeWithBodyValidatesTheBodyFirst() throws {
        let sig = Data(repeating: 0xAB, count: 64), hash = Data(repeating: 0xCD, count: 32)
        let body = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data(repeating: 0x5A, count: 40), repostedOpening: nil,
                                                       certObject: nil))
        for bad in [Data([0x07]) + body.dropFirst(), Data(body.dropLast()), body + Data([0x00])] {
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionBodyError.self) {
                _ = try SessionStartPlaintext.decodeWithBody(SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: bad),
                                                             mode: .compact, buffers: buffers.make, admit: { _, _, _ in })
            }
            #expect(buffers.count == 0, "a assinatura (ou o h) foi copiada antes de o corpo valer")
        }
        let buffers = TestOwnedBuffers()
        var ok = try SessionStartPlaintext.decodeWithBody(SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: body),
                                                          mode: .compact, buffers: buffers.make, admit: { _, _, _ in })
        #expect(ok.signature == sig && ok.signedBodyHash == hash && buffers.owns(ok.signature))
        #expect(ok.body.kind == .attachment && ok.body.text == Data(repeating: 0x5A, count: 40))
        #expect(ok.bodyHash == Data(SHA3_256.hash(data: body)))
        ok.signature.secureScrub()
        ok.body.scrub()
    }

    @Test("a porta `admit` é chamada e a recusa dela é a do decode: com uma porta que lança sempre, o decodeWithBody lança o erro dela e não copia nada (row23 L48: tirar a chamada da porta sobrevivia; origem: remutação de 16/10)")
    func decodeWithBodyInvokesAdmitGate() {
        struct GateRefuses: Error { let kind: UInt8?; let bodyHash: Data }
        let sig = Data(repeating: 0xAB, count: 64), hash = Data(repeating: 0xCD, count: 32)
        let body = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data(repeating: 0x5A, count: 40), repostedOpening: nil,
                                                       certObject: nil))
        let buffers = TestOwnedBuffers()
        var refusedKind: UInt8??   // `nil` externo = a porta nunca recusou
        var refusedBodyHash: Data?
        do {
            _ = try SessionStartPlaintext.decodeWithBody(SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: body),
                                                         mode: .compact, buffers: buffers.make,
                                                         admit: { kind, _, bodyHash in throw GateRefuses(kind: kind, bodyHash: bodyHash) })
            Issue.record("a porta lançou e o decodeWithBody não propagou o erro dela")
        } catch let refusal as GateRefuses {
            refusedKind = .some(refusal.kind)
            refusedBodyHash = refusal.bodyHash
        } catch {
            Issue.record("o erro não é o da porta: \(error)")
        }
        // o kind é o 1º byte do corpo: (.attachment, .blocked) = 0x03 (`SessionBodyCodec.wireKind`)
        #expect(refusedKind == .some(.some(0x03)), "a porta devia receber o kind 0x03 do corpo")
        // o 3º argumento é o SHA3-256 do corpo como veio (`SessionStartPlaintext.swift:47-48`)
        #expect(refusedBodyHash == Data(SHA3_256.hash(data: body)), "a porta devia receber o SHA3-256 do corpo")
        #expect(buffers.count == 0, "a porta recusou e, ainda assim, algo foi copiado")
    }

    @Test("a porta `admit` recebe o h assinado como veio: o hash de 32 B quando há, e nil (não um Data vazio) quando o LP é zero (row23 L66: a escolha `hashLength == 0 ? nil : hash` sobrevivia, só o retorno do decode a conferia; origem: remutação de 16/10)")
    func decodeWithBodyAdmitSeesTheSignedBodyHash() throws {
        let sig = Data(repeating: 0xAB, count: 64), hash = Data(repeating: 0xCD, count: 32)
        let body = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data(repeating: 0x5A, count: 40), repostedOpening: nil,
                                                       certObject: nil))
        var withHash: Data??, withoutHash: Data??   // `nil` externo = a porta nunca foi chamada
        var kindWith: UInt8??, kindWithout: UInt8??
        var bodyHashWith: Data?, bodyHashWithout: Data?
        var a = try SessionStartPlaintext.decodeWithBody(SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: body),
                                                         mode: .compact, buffers: TestOwnedBuffers().make,
                                                         admit: { kind, signed, bodyHash in
                                                             kindWith = .some(kind); withHash = .some(signed); bodyHashWith = bodyHash
                                                         })
        var b = try SessionStartPlaintext.decodeWithBody(SessionStartPlaintext.encode(signature: sig, signedBodyHash: nil, body: body),
                                                         mode: .compact, buffers: TestOwnedBuffers().make,
                                                         admit: { kind, signed, bodyHash in
                                                             kindWithout = .some(kind); withoutHash = .some(signed); bodyHashWithout = bodyHash
                                                         })
        #expect(withHash == .some(.some(hash)), "com o h no plaintext, a porta devia receber os 32 B")
        #expect(withoutHash == .some(.none), "sem o h (LP zero), a porta devia receber nil")
        // o kind é o 1º byte do corpo: (.attachment, .blocked) = 0x03 (`SessionBodyCodec.wireKind`)
        #expect(kindWith == .some(.some(0x03)), "com o h, a porta devia receber o kind 0x03 do corpo")
        #expect(kindWithout == .some(.some(0x03)), "sem o h, a porta devia receber o kind 0x03 do corpo")
        // o 3º argumento é o SHA3-256 do corpo como veio, com e sem o h assinado (`SessionStartPlaintext.swift:47-48`)
        #expect(bodyHashWith == Data(SHA3_256.hash(data: body)), "com o h, a porta devia receber o SHA3-256 do corpo")
        #expect(bodyHashWithout == Data(SHA3_256.hash(data: body)), "sem o h, a porta devia receber o SHA3-256 do corpo")
        a.signature.secureScrub(); a.body.scrub()
        b.signature.secureScrub(); b.body.scrub()
    }
}
