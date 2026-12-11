import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — o corpo interno da mensagem de sessão 1:1 (criptografia.md §19.3, §19.18.1): a mensagem sem os 14 B do cabeçalho
/// (`magic ‖ rótulo ‖ enchimento`, que é da camada de fora — `SessionOuterLayerTests`). Três formas (a tabela diz qual), tamanhos
/// fixos por modo: `Nek` 1216/65/32, `Nenc` 1120/65/32, `Nsig` 3309/64/64 (a assinatura do início viaja DENTRO do cifrado,
/// §19.17.1: o INÍCIO tem a forma da RODADA). `ciphertext+tag` é o ÚNICO campo variável; nada vem depois do último campo. **A
/// forma e o modo vêm de fora** — o codec nunca os infere. `ctLength` estourado, byte a mais, forma errada: erro tipado, fechado.
@Suite("SessionEnvelopeCodec — o corpo interno (D1, §19.3, §19.18.1)")
struct SessionEnvelopeCodecTests {
    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    /// Um envelope por (forma, modo) com campos de tamanho exato — o molde dos round-trips.
    private func sample(mode: CryptoMode, form: SessionForm, using rng: inout SplitMix64) throws -> SessionEnvelope {
        let s = SessionEnvelopeCodec.sizes(mode: mode)
        let label = rand(8, using: &rng)
        let filler = rand(2, using: &rng)
        let ct = rand(300, using: &rng)
        switch form {
        case .chain:
            return try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil,
                                   enc: nil, ekInitial: nil, ciphertext: ct)
        case .round:
            return try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: rand(s.ek, using: &rng),
                                   enc: rand(s.enc, using: &rng), ekInitial: nil, ciphertext: ct)
        case .opening:
            return try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil,
                                   enc: rand(s.enc, using: &rng), ekInitial: rand(s.ek, using: &rng),
                                   ciphertext: ct)
        }
    }

    private func decode(_ body: Data, like e: SessionEnvelope, as form: SessionForm, mode: CryptoMode) throws -> SessionEnvelope {
        try SessionEnvelopeCodec().decodeBody(body, label: e.label, filler: e.filler, as: form, mode: mode)
    }

    // ===== round-trip: 3 formas × 3 modos =====

    @Test("round-trip do corpo — 3 formas × 3 modos (decodeBody(encodeBody(e)) == e, com o rótulo e o enchimento do cabeçalho)")
    func roundTrip() throws {
        let codec = SessionEnvelopeCodec()
        for mode in [CryptoMode.quantum, .classic, .compact] {
            for form in [SessionForm.chain, .round, .opening] {
                var rng = SplitMix64(state: 0x0001)
                let e = try sample(mode: mode, form: form, using: &rng)
                let body = try codec.encodeBody(e, mode: mode)
                #expect(try decode(body, like: e, as: form, mode: mode) == e)
            }
        }
    }

    // ===== tamanhos por modo (§19.3) =====

    @Test("sizes — Nek/Nenc/Nsig por modo batem o §19.3 (1216/65/32 · 3309/64/64)")
    func sizes() {
        #expect(SessionEnvelopeCodec.sizes(mode: .quantum) == (1216, 1120, 3309))
        #expect(SessionEnvelopeCodec.sizes(mode: .classic) == (65, 65, 64))
        #expect(SessionEnvelopeCodec.sizes(mode: .compact) == (32, 32, 64))
    }

    // ===== AAD da camada de dentro: 14 B literais; na rodada, + enc ‖ ek_nova (§19.16.3); no início, + enc ‖ ek_inicial =====

    @Test("aad — cadeia = os 14 B do cabeçalho; rodada soma enc ‖ ek_nova (§19.16.3) e início soma enc ‖ ek_inicial (§19.17.1), nos 3 modos: é o cabeçalho seguido do prefixo literal do corpo")
    func aad() throws {
        var rng = SplitMix64(state: 0xAAD0)
        let codec = SessionEnvelopeCodec()
        for mode in [CryptoMode.quantum, .classic, .compact] {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            for form in [SessionForm.chain, .round, .opening] {
                let e = try sample(mode: mode, form: form, using: &rng)
                let body = try codec.encodeBody(e, mode: mode)
                let aad = SessionEnvelopeCodec.aad(e)
                let header = SessionOuterLayer.header(label: e.label, filler: e.filler)
                try #require(aad.count == (form == .chain ? 14 : 14 + s.enc + s.ek), "\(mode) \(form)")
                #expect(aad == header + body.prefix(aad.count - 14), "\(mode) \(form)")
            }
            // o `enc` e a `ek` entram na AAD: trocar um deles muda a AAD (um INÍCIO repetido com esses campos trocados não abre)
            let e = try sample(mode: mode, form: .opening, using: &rng)
            let otherEnc = try SessionEnvelope(form: .opening, label: e.label, filler: e.filler, ekNew: nil, enc: rand(s.enc, using: &rng),
                                           ekInitial: e.ekInitial, ciphertext: e.ciphertext)
            let otherEk = try SessionEnvelope(form: .opening, label: e.label, filler: e.filler, ekNew: nil, enc: e.enc,
                                          ekInitial: rand(s.ek, using: &rng), ciphertext: e.ciphertext)
            #expect(SessionEnvelopeCodec.aad(otherEnc) != SessionEnvelopeCodec.aad(e), "\(mode): enc fora da AAD do início")
            #expect(SessionEnvelopeCodec.aad(otherEk) != SessionEnvelopeCodec.aad(e), "\(mode): ek_inicial fora da AAD do início")
        }
    }

    // ===== o INÍCIO tem a forma da RODADA, sem assinatura depois do cifrado (§19.17.1) =====

    @Test("início — no corpo, o enc vem primeiro, a ek_inicial depois dele, e o cifrado é o último campo: nenhuma assinatura fora do cifrado, nos 3 modos (§19.17.1)")
    func openingFieldOrder() throws {
        var rng = SplitMix64(state: 0x0E0E)
        let codec = SessionEnvelopeCodec()
        for mode in [CryptoMode.quantum, .classic, .compact] {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            let e = try sample(mode: mode, form: .opening, using: &rng)
            let body = try codec.encodeBody(e, mode: mode)
            try #require(body.count == s.enc + s.ek + 4 + e.ciphertext.count, "modo \(mode): tamanho do corpo")
            #expect(body.subdata(in: 0..<s.enc) == e.enc, "modo \(mode): enc fora do lugar")
            #expect(body.subdata(in: s.enc..<(s.enc + s.ek)) == e.ekInitial, "modo \(mode): ek_inicial fora do lugar")
            #expect(body.suffix(e.ciphertext.count) == e.ciphertext, "modo \(mode): o cifrado não é o último campo")
            // a mesma forma da RODADA: os mesmos bytes, lidos como RODADA, dão a ek no lugar da ek_nova
            let asRound = try decode(body, like: e, as: .round, mode: mode)
            #expect(asRound.enc == e.enc && asRound.ekNew == e.ekInitial && asRound.ciphertext == e.ciphertext, "modo \(mode)")
        }
    }

    @Test("encodeBody — INÍCIO com o enc ou a ek_inicial de tamanho errado para o modo → formMismatch(.opening); a presença (sem enc, sem ek_inicial, com ek_nova) já é do init (§19.17.1)")
    func openingRequiresEncAndEk() throws {
        var rng = SplitMix64(state: 0x0E0F)
        let codec = SessionEnvelopeCodec()
        let good = try sample(mode: .classic, form: .opening, using: &rng)
        func with(enc: Data?, ekInitial: Data?) throws -> SessionEnvelope {
            try SessionEnvelope(form: .opening, label: good.label, filler: good.filler, ekNew: nil, enc: enc, ekInitial: ekInitial,
                                ciphertext: good.ciphertext)
        }
        let bad = [try with(enc: good.enc?.dropLast(), ekInitial: good.ekInitial), try with(enc: good.enc, ekInitial: good.ekInitial?.dropLast())]
        for e in bad {
            #expect(throws: SessionEnvelopeError.formMismatch(.opening)) { try codec.encodeBody(e, mode: .classic) }
        }
        #expect(try decode(try codec.encodeBody(good, mode: .classic), like: good, as: .opening, mode: .classic) == good)
    }

    // ===== ordem dos campos da RODADA (§19.16.3) =====

    @Test("rodada — no corpo, o enc vem primeiro e a ek_nova depois dele, nos 3 modos (§19.16.3)")
    func roundFieldOrder() throws {
        var rng = SplitMix64(state: 0x0E0C)
        let codec = SessionEnvelopeCodec()
        for mode in [CryptoMode.quantum, .classic, .compact] {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            let e = try sample(mode: mode, form: .round, using: &rng)
            let body = try codec.encodeBody(e, mode: mode)
            try #require(body.count == s.enc + s.ek + 4 + e.ciphertext.count, "modo \(mode): tamanho do corpo")
            #expect(body.subdata(in: 0..<s.enc) == e.enc, "modo \(mode): enc fora do lugar")
            #expect(body.subdata(in: s.enc..<(s.enc + s.ek)) == e.ekNew, "modo \(mode): ek_nova fora do lugar")
        }
    }

    @Test("encodeBody — RODADA com o enc de tamanho errado para o modo → formMismatch(.round); a RODADA sem enc já é recusada no init (§19.16.3)")
    func roundRequiresEnc() throws {
        var rng = SplitMix64(state: 0x0E0D)
        let codec = SessionEnvelopeCodec()
        let good = try sample(mode: .classic, form: .round, using: &rng)
        let shortEnc = try SessionEnvelope(form: .round, label: good.label, filler: good.filler, ekNew: good.ekNew,
                                       enc: good.enc?.dropLast(), ekInitial: nil, ciphertext: good.ciphertext)
        #expect(throws: SessionEnvelopeError.formMismatch(.round)) { try codec.encodeBody(shortEnc, mode: .classic) }
    }

    // ===== decode estrito =====

    @Test("decodeBody — byte a mais no fim → trailingBytes")
    func trailingBytes() throws {
        var rng = SplitMix64(state: 0x7771)
        let e = try sample(mode: .classic, form: .chain, using: &rng)
        var body = try SessionEnvelopeCodec().encodeBody(e, mode: .classic)
        body.append(0x00)
        #expect(throws: SessionEnvelopeError.trailingBytes) { try decode(body, like: e, as: .chain, mode: .classic) }
    }

    @Test("decodeBody — ctLength maior que o resto → short (o over-read do cifrado; o de campo FIXO é formMismatch)")
    func short() throws {
        var rng = SplitMix64(state: 0x7772)
        let e = try sample(mode: .classic, form: .chain, using: &rng)
        var body = try SessionEnvelopeCodec().encodeBody(e, mode: .classic)
        body.replaceSubrange(0..<4, with: BE.u32(1000))   // o ctLength da CADEIA abre o corpo
        #expect(throws: SessionEnvelopeError.short) { try decode(body, like: e, as: .chain, mode: .classic) }
    }

    @Test("decodeBody — ctLength 27 (abaixo do piso nonce 12 + tag 16 do AEAD) é aceito sem lançar: o piso é do AEAD de dentro, não do decode (V13 iii)")
    func ctLengthBelowAEADFloorDecodes() throws {
        var rng = SplitMix64(state: 0x7776)
        let e = try SessionEnvelope(form: .chain, label: rand(8, using: &rng), filler: rand(2, using: &rng), ekNew: nil,
                                    enc: nil, ekInitial: nil, ciphertext: rand(27, using: &rng))
        let body = try SessionEnvelopeCodec().encodeBody(e, mode: .classic)
        #expect(body.prefix(4) == BE.u32(27))   // o ctLength abre o corpo da CADEIA
        let decoded = try decode(body, like: e, as: .chain, mode: .classic)
        #expect(decoded.ciphertext == e.ciphertext && decoded.ciphertext.count == 27)
    }

    @Test("decodeBody — forma errada (cadeia no corpo de rodada) → falha fechada (curto ou sobra)")
    func formMismatch() throws {
        var rng = SplitMix64(state: 0x7773)
        let e = try sample(mode: .classic, form: .round, using: &rng)
        let body = try SessionEnvelopeCodec().encodeBody(e, mode: .classic)   // corpo de RODADA; pedir .chain falha FECHADO
        let e2 = try #require(throws: SessionEnvelopeError.self) { try decode(body, like: e, as: .chain, mode: .classic) }
        // o corpo de rodada tem 65 B de enc e 65 B de ek_nova antes do ctLength; lido como cadeia, o ctLength sai dos 4 B do
        // enc — ou estoura (curto) ou sobra (trailing)
        #expect(e2 == .short || e2 == .trailingBytes)
    }

    @Test("G0138 — corpo curto demais para os campos fixos da forma (a cadeia de cifrado pequeno lida como rodada ou início) → formMismatch da forma pedida; o corpo de RODADA lido como cadeia não é formMismatch: falha fechada por short ou trailingBytes")
    func shortBodyIsFormMismatchBodyCoveringTheFixedFieldsIsNot() throws {
        var rng = SplitMix64(state: 0x7777)
        let small = try SessionEnvelope(form: .chain, label: rand(8, using: &rng), filler: rand(2, using: &rng), ekNew: nil,
                                        enc: nil, ekInitial: nil, ciphertext: rand(20, using: &rng))
        let smallBody = try SessionEnvelopeCodec().encodeBody(small, mode: .classic)
        #expect(throws: SessionEnvelopeError.formMismatch(.round)) { try decode(smallBody, like: small, as: .round, mode: .classic) }
        #expect(throws: SessionEnvelopeError.formMismatch(.opening)) { try decode(smallBody, like: small, as: .opening, mode: .classic) }
        let round = try sample(mode: .classic, form: .round, using: &rng)
        let roundBody = try SessionEnvelopeCodec().encodeBody(round, mode: .classic)
        let wider = try #require(throws: SessionEnvelopeError.self) { try decode(roundBody, like: round, as: .chain, mode: .classic) }
        #expect(wider != .formMismatch(.chain))
    }

    @Test("decodeBody — corpo vazio → formMismatch (over-read de campo fixo: o ctLength)")
    func emptyBody() throws {
        var rng = SplitMix64(state: 0x7775)
        let e = try sample(mode: .classic, form: .chain, using: &rng)
        #expect(throws: SessionEnvelopeError.formMismatch(.chain)) { try decode(Data(), like: e, as: .chain, mode: .classic) }
    }

    // ===== o corpo interno aberto é segredo nosso (§19.18.6): lido no lugar, partes com buffer próprio, zeradas pelo dono (G4, área 1) =====

    @Test("decodeBody — as partes (enc, ek, cifrado) têm buffer PRÓPRIO: nenhuma aponta para dentro do corpo; zerar o corpo (o que a fachada faz) zera o buffer de verdade e não toca as partes, nas 3 formas × 3 modos")
    func decodedPartsAreOwnedCopies() throws {
        var rng = SplitMix64(state: 0x0A51)
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            for form: SessionForm in [.chain, .round, .opening] {
                let e = try sample(mode: mode, form: form, using: &rng)
                let encoded = try SessionEnvelopeCodec().encodeBody(e, mode: mode)
                let raw = UnsafeMutableRawPointer.allocate(byteCount: encoded.count, alignment: 1)
                defer { raw.deallocate() }
                encoded.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: encoded.count) }
                var body = Data(bytesNoCopy: raw, count: encoded.count, deallocator: .none)   // buffer MEU, referência única
                var parsed = try decode(body, like: e, as: form, mode: mode)
                let inside = { (d: Data?) -> Bool in (d ?? Data()).withUnsafeBytes { p in
                    guard let b = p.baseAddress else { return false }
                    return b >= UnsafeRawPointer(raw) && b < UnsafeRawPointer(raw + encoded.count) } }
                #expect(![parsed.enc, parsed.ekNew, parsed.ekInitial, parsed.ciphertext].contains(where: inside),
                        "uma parte aponta para dentro do corpo (\(form), \(mode))")
                body.secureScrub()
                #expect((0..<encoded.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                        "zerar o corpo não zerou o buffer: uma parte ainda o compartilha (\(form), \(mode))")
                #expect(parsed == e, "zerar o corpo mudou uma parte (\(form), \(mode))")
                parsed.scrub()
            }
        }
    }

    @Test("SessionEnvelope.scrub — zera no buffer em que moram o enc, a ek_nova, a ek_inicial e o cifrado; o rótulo e o enchimento (o cabeçalho em claro) ficam")
    func envelopeScrubZeroesInPlace() throws {
        // um INÍCIO (enc, ek_inicial, cifrado) e uma RODADA (enc, ek_nova, cifrado): os quatro campos, cada envelope coerente
        let sizes = [40, 32, 32, 300, 40, 300]   // enc, ek_nova, ek_inicial, cifrado do início; enc, cifrado da rodada
        let buffers = sizes.map { UnsafeMutableRawBufferPointer.allocate(byteCount: $0, alignment: 1) }
        defer { buffers.forEach { $0.deallocate() } }
        for b in buffers { b.initializeMemory(as: UInt8.self, repeating: 0xA5) }
        // cada Data em linha, sem outra referência viva: com uma segunda, o secureScrub zeraria uma cópia (o COW medido)
        let own = { (i: Int) in Data(bytesNoCopy: buffers[i].baseAddress!, count: buffers[i].count, deallocator: .none) }
        var e = try SessionEnvelope(form: .opening, label: Data(repeating: 1, count: 8), filler: Data(repeating: 2, count: 2),
                                    ekNew: nil, enc: own(0), ekInitial: own(2), ciphertext: own(3))
        var round = try SessionEnvelope(form: .round, label: Data(repeating: 1, count: 8), filler: Data(repeating: 2, count: 2),
                                        ekNew: own(1), enc: own(4), ekInitial: nil, ciphertext: own(5))
        e.scrub()
        round.scrub()
        for (i, b) in buffers.enumerated() {
            #expect(b.allSatisfy { $0 == 0 }, "o campo \(i) não foi zerado no buffer em que mora")
        }
        #expect(e.label == Data(repeating: 1, count: 8) && e.filler == Data(repeating: 2, count: 2))
    }

    @Test("encodeBody — o corpo interno sai num buffer PRÓPRIO (o que o wrap zera depois de selar): não aponta para dentro do enc, da ek nem do cifrado, e zerá-lo não toca o envelope, nas 3 formas × 3 modos")
    func encodedBodyIsOwnBuffer() throws {
        var rng = SplitMix64(state: 0x0B0D)
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            for form: SessionForm in [.chain, .round, .opening] {
                let e = try sample(mode: mode, form: form, using: &rng)
                var body = try SessionEnvelopeCodec().encodeBody(e, mode: mode)
                let parts = [e.enc, e.ekNew, e.ekInitial, e.ciphertext].compactMap { $0 }
                let aliases = body.withUnsafeBytes { p in parts.contains { part in part.withUnsafeBytes { q in
                    guard let b = p.baseAddress, let c = q.baseAddress else { return false }
                    return (b >= c && b < c + q.count) || (c >= b && c < b + p.count) } } }
                #expect(!aliases, "o corpo e um campo do envelope dividem memória (\(form), \(mode))")
                body.secureScrub()
                #expect(try SessionEnvelopeCodec().encodeBody(e, mode: mode).count == body.count && e.ciphertext.contains { $0 != 0 },
                        "zerar o corpo tocou o envelope (\(form), \(mode))")
            }
        }
    }

    @Test("valida antes de copiar: um corpo interno que falha (cortado depois do enc, depois da ek, no cifrado, ou com sobra) não copia NADA; o que decodifica copia os campos da forma, nas formas com campos fixos × 3 modos (G4, área 1, rodada 5)")
    func validatesBeforeCopying() throws {
        var rng = SplitMix64(state: 0x0C0D)
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            for form: SessionForm in [.round, .opening] {
                let e = try sample(mode: mode, form: form, using: &rng)
                let body = try SessionEnvelopeCodec().encodeBody(e, mode: mode)
                let failing = [Data(body.prefix(s.enc + 1)), Data(body.prefix(s.enc + s.ek + 2)), Data(body.dropLast()), body + Data([0x00])]
                for wire in failing {
                    let buffers = TestOwnedBuffers()
                    #expect(throws: SessionEnvelopeError.self) {
                        _ = try SessionEnvelopeCodec().decodeBody(wire, label: e.label, filler: e.filler, as: form, mode: mode, buffers: buffers.make)
                    }
                    #expect(buffers.count == 0, "o decode copiou antes de o corpo inteiro valer (\(form), \(mode))")
                }
                let buffers = TestOwnedBuffers()
                var ok = try SessionEnvelopeCodec().decodeBody(body, label: e.label, filler: e.filler, as: form, mode: mode, buffers: buffers.make)
                #expect(buffers.count == 3 && ok == e && buffers.owns(ok.ciphertext))
                ok.scrub()
            }
        }
    }

    @Test("SessionEnvelope.init recusa campo fora da forma (o molde do Payload): CADEIA com enc, ek_nova ou ek_inicial; RODADA sem enc, sem ek_nova ou com ek_inicial; INÍCIO sem enc, sem ek_inicial ou com ek_nova — formMismatch da forma; os tamanhos, que dependem do modo, ficam no encodeBody (G4, área 1, rodada 7)")
    func initRefusesFieldsOutsideTheForm() {
        let k = Data(repeating: 7, count: 32), label = Data(count: 8), filler = Data(count: 2), ct = Data([1])
        let bad: [(SessionForm, Data?, Data?, Data?)] = [   // (forma, ek_nova, enc, ek_inicial)
            (.chain, k, nil, nil), (.chain, nil, k, nil), (.chain, nil, nil, k),
            (.round, k, nil, nil), (.round, nil, k, nil), (.round, k, k, k),
            (.opening, nil, k, nil), (.opening, nil, nil, k), (.opening, k, k, k),
        ]
        for (form, ekNew, enc, ekInitial) in bad {
            #expect(throws: SessionEnvelopeError.formMismatch(form)) {
                try SessionEnvelope(form: form, label: label, filler: filler, ekNew: ekNew, enc: enc, ekInitial: ekInitial, ciphertext: ct)
            }
        }
    }
}
