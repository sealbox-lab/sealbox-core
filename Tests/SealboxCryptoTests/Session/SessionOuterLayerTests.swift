import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §19.18.1 — a camada de fora da mensagem de sessão: HPKE `mode_base` do corpo interno, selado para a chave KEM ESTÁTICA do
/// destinatário no modo, com `info` próprio (`"Sealbox v1 session envelope"`) e a AAD = os 14 B do cabeçalho; o wire
/// `magic ‖ rótulo ‖ enchimento ‖ encE ‖ ctELength ‖ ctE`, decode estrito; e o corpo interno = a mensagem de hoje sem os 14 B.
@Suite("Camada de fora da sessão (§19.18.1)")
struct SessionOuterLayerTests {
    private static let modes: [CryptoMode] = [.classic, .compact, .quantum]

    private func recipient() throws -> (bundle: KeyBundle, keys: InMemoryKeyStore) {
        let keys = InMemoryKeyStore()
        return (try keys.generateIdentity(name: "Bia", hardwareMode: .software), keys)
    }

    private func header(_ seed: UInt8) -> Data {
        SessionOuterLayer.header(label: Data(repeating: seed, count: 8), filler: Data([seed, seed &+ 1]))
    }

    @Test("selar e abrir nos três modos; o encE tem o tamanho do modo (65 / 32 / 1120) e o ctE é o corpo mais a tag de 16 B do AEAD (a conta do bloco 6b do Z3)")
    func sealOpenRoundTrip() throws {
        let (bundle, keys) = try recipient()
        for mode in Self.modes {
            let body = Data("corpo interno \(mode)".utf8)
            let h = header(7)
            let sealed = try SessionOuterLayer.seal(body: body, header: h, recipient: bundle, mode: mode)
            #expect(sealed.encE.count == SessionOuterCodec.encSize(mode: mode))
            #expect(sealed.ctE.count == body.count + 16, "a camada de fora soma ao corpo exatamente a tag do AEAD")
            let opened = try SessionOuterLayer.open(encE: sealed.encE, ctE: sealed.ctE, header: h, mode: mode,
                                                    with: try keys.hpkeOperations(forMode: mode))
            #expect(opened == body)
        }
        #expect(SessionOuterCodec.encSize(mode: .classic) == 65)
        #expect(SessionOuterCodec.encSize(mode: .compact) == 32)
        #expect(SessionOuterCodec.encSize(mode: .quantum) == 1120)
    }

    @Test("a AAD é o cabeçalho: um byte do rótulo ou do enchimento trocado e a camada de fora não abre")
    func headerIsAAD() throws {
        let (bundle, keys) = try recipient()
        for mode in Self.modes {
            let sealed = try SessionOuterLayer.seal(body: Data("x".utf8), header: header(1), recipient: bundle, mode: mode)
            let ops = try keys.hpkeOperations(forMode: mode)
            #expect(throws: (any Error).self) {
                _ = try SessionOuterLayer.open(encE: sealed.encE, ctE: sealed.ctE, header: header(2), mode: mode, with: ops)
            }
        }
    }

    @Test("o info é próprio: um HPKE do regime de época (info \"Sealbox-v1\") para a mesma chave não abre como camada de fora")
    func durableCiphertextDoesNotOpen() throws {
        let (bundle, keys) = try recipient()
        let h = header(3)
        var sender = try HPKE.Sender(recipientKey: bundle.kemCompact, ciphersuite: HPKEParameters.ciphersuite(for: .compact),
                                     info: HPKEParameters.info)
        let ct = try sender.seal(Data("x".utf8), authenticating: h)
        let ops = try keys.hpkeOperations(forMode: .compact)
        #expect(throws: (any Error).self) {
            _ = try SessionOuterLayer.open(encE: sender.encapsulatedKey, ctE: ct, header: h, mode: .compact, with: ops)
        }
    }

    @Test("selada para outra identidade, a camada de fora não abre com a minha chave")
    func otherRecipientDoesNotOpen() throws {
        let (mine, keys) = try recipient()
        _ = mine
        let (other, _) = try recipient()
        let sealed = try SessionOuterLayer.seal(body: Data("x".utf8), header: header(4), recipient: other, mode: .compact)
        let ops = try keys.hpkeOperations(forMode: .compact)
        #expect(throws: (any Error).self) {
            _ = try SessionOuterLayer.open(encE: sealed.encE, ctE: sealed.ctE, header: header(4), mode: .compact, with: ops)
        }
    }

    @Test("duas selagens do mesmo corpo nunca repetem encE nem ctE (HPKE novo a cada envio físico, §19.18.7)")
    func freshEverySeal() throws {
        let (bundle, _) = try recipient()
        for mode in Self.modes {
            let a = try SessionOuterLayer.seal(body: Data("x".utf8), header: header(5), recipient: bundle, mode: mode)
            let b = try SessionOuterLayer.seal(body: Data("x".utf8), header: header(5), recipient: bundle, mode: mode)
            #expect(a.encE != b.encE && a.ctE != b.ctE)
        }
    }

    // MARK: - o wire de fora

    @Test("wire de fora: round-trip e layout magic ‖ rótulo ‖ enchimento ‖ encE ‖ ctELength ‖ ctE")
    func outerWireRoundTrip() throws {
        let codec = SessionOuterCodec()
        for mode in Self.modes {
            let w = SessionOuterWire(label: Data(repeating: 1, count: 8), filler: Data([2, 3]),
                                     encE: Data(repeating: 4, count: SessionOuterCodec.encSize(mode: mode)),
                                     ctE: Data(repeating: 5, count: 300))
            let wire = try codec.encode(w, mode: mode)
            #expect(wire.count == 14 + SessionOuterCodec.encSize(mode: mode) + 4 + 300)
            #expect(wire.prefix(14) == SessionOuterLayer.header(label: w.label, filler: w.filler))
            #expect(try codec.decode(wire, mode: mode) == w)
        }
    }

    @Test("wire de fora: decode estrito — magic, curto, ctELength estourado, byte a mais, encE de outro modo")
    func outerWireStrict() throws {
        let codec = SessionOuterCodec()
        let w = SessionOuterWire(label: Data(repeating: 1, count: 8), filler: Data([2, 3]),
                                 encE: Data(repeating: 4, count: 32), ctE: Data(repeating: 5, count: 40))
        let wire = try codec.encode(w, mode: .compact)
        var badMagic = wire
        badMagic[0] ^= 0xFF
        #expect(throws: SessionEnvelopeError.badMagic) { _ = try codec.decode(badMagic, mode: .compact) }
        #expect(throws: SessionEnvelopeError.short) { _ = try codec.decode(wire.prefix(20), mode: .compact) }
        #expect(throws: SessionEnvelopeError.short) { _ = try codec.decode(wire.dropLast(), mode: .compact) }
        #expect(throws: SessionEnvelopeError.trailingBytes) { _ = try codec.decode(wire + Data([0]), mode: .compact) }
        // lido como Quantum, o encE de 32 B não fecha: os 1120 B esperados passam do fim
        #expect(throws: SessionEnvelopeError.short) { _ = try codec.decode(wire, mode: .quantum) }
        #expect(throws: SessionEnvelopeError.badLength) {
            _ = try codec.encode(SessionOuterWire(label: w.label, filler: w.filler, encE: Data(count: 31), ctE: w.ctE),
                                 mode: .compact)
        }
    }

    // MARK: - o corpo interno

    @Test("corpo interno = a mensagem de hoje sem os 14 B do cabeçalho, nas três formas e três modos; decode de volta")
    func innerBody() throws {
        let codec = SessionEnvelopeCodec()
        var rng = SplitMix64(state: 0x19_18)
        for mode in Self.modes {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            func r(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }
            let label = r(8), filler = r(2), ct = r(200)
            let envelopes = [
                try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil, ekInitial: nil, ciphertext: ct),
                try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: r(s.ek), enc: r(s.enc), ekInitial: nil,
                                ciphertext: ct),
                try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: r(s.enc), ekInitial: r(s.ek),
                                ciphertext: ct),
            ]
            for e in envelopes {
                let body = try codec.encodeBody(e, mode: mode)
                // §19.18.1: o corpo é `[enc][ek][ctLength][ct]` pela forma, sem o cabeçalho (que é da camada de fora)
                #expect(body == (e.enc ?? Data()) + (e.ekNew ?? e.ekInitial ?? Data()) + BE.u32(UInt32(e.ciphertext.count)) + e.ciphertext)
                #expect(try codec.decodeBody(body, label: label, filler: filler, as: e.form, mode: mode) == e)
                #expect(throws: SessionEnvelopeError.trailingBytes) {
                    _ = try codec.decodeBody(body + Data([0]), label: label, filler: filler, as: e.form, mode: mode)
                }
            }
        }
    }
}
