import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-130 (§3.3) — o interno da mensagem de época: `assinatura(Nsig) ‖ senderEpoch(4 BE) ‖ certLength(4 BE) ‖ cert_object ‖ PAD(corpo)`.
/// Decode estrito e posicional (falha FECHADO, erro tipado), injetividade (dois internos diferentes nunca dão os mesmos bytes) e o
/// preenchimento só no Quantum, só no corpo. O corpo é opaco aqui: o `MessageBodyCodec` o lê depois do remetente provado (§5.5).
@Suite("EpochInnerCodec — o interno da mensagem de época (§3.3)")
struct EpochInnerCodecTests {
    private static let versions: [UInt8] = [0x01, 0x02, 0x03, 0x04]
    private static let cert = Data("SBXB".utf8) + Data([0x02, 0xFF, 0x10])

    private func nsig(_ version: UInt8) -> Int { SBX1Codec.sizes(version: version)!.sig }
    private func isPadded(_ version: UInt8) -> Bool { version == 0x03 || version == 0x04 }

    private func inner(version: UInt8, sigByte: UInt8 = 0x55, epoch: UInt32 = 7, cert: Data? = nil,
                       body: Data = Data([0x01]) + Data("oi".utf8)) throws -> EpochInner {
        try EpochInner(version: version, signature: Data(repeating: sigByte, count: nsig(version)), senderEpoch: epoch,
                       certObject: cert, body: body)
    }

    // --- ida e volta ---------------------------------------------------------------------------

    @Test("ida e volta por version (0x01–0x04), com e sem anexo, corpo vazio, curto e acima do piso do balde")
    func roundTrip() throws {
        for v in Self.versions {
            for cert in [nil, Self.cert] as [Data?] {
                for body in [Data(), Data([0x01]) + Data("oi".utf8), Data(repeating: 0x42, count: 300)] {
                    let i = try inner(version: v, cert: cert, body: body)
                    let wire = EpochInnerCodec.encode(i)
                    #expect(try EpochInnerCodec.decode(wire, version: v) == i)
                    if !isPadded(v) { #expect(wire.count == nsig(v) + 8 + (cert?.count ?? 0) + body.count) }   // identidade no Clássico e no Compacto
                }
            }
        }
    }

    @Test("o corpo que termina em 0x80 ou 0x00 volta intacto no Quantum (os zeros legítimos ficam antes do delimitador)")
    func bodyEndingInPaddingBytesSurvives() throws {
        for v: UInt8 in [0x03, 0x04] {
            for tail in [[0x01, 0x80], [0x01, 0x00, 0x00], [0x01, 0x80, 0x00]] as [[UInt8]] {
                let i = try inner(version: v, body: Data(tail))
                #expect(try EpochInnerCodec.decode(EpochInnerCodec.encode(i), version: v) == i)
            }
        }
    }

    // --- o layout, byte a byte -----------------------------------------------------------------

    @Test("layout do Compacto (0x02): assinatura(64) ‖ senderEpoch BE ‖ certLength BE ‖ cert ‖ corpo, sem preenchimento")
    func layoutClassic() throws {
        let body = Data([0x05]) + Data("abc".utf8)
        let i = try inner(version: 0x02, sigByte: 0xA1, epoch: 0x0102_0304, cert: Self.cert, body: body)
        let expected = Data(repeating: 0xA1, count: 64) + Data([0x01, 0x02, 0x03, 0x04]) + Data([0, 0, 0, UInt8(Self.cert.count)])
            + Self.cert + body
        #expect(EpochInnerCodec.encode(i) == expected)
    }

    @Test("layout do Quantum (0x03): o preenchimento cobre SÓ o corpo, e o balde é o do LengthPadding (piso 256)")
    func layoutQuantumPadsOnlyTheBody() throws {
        let body = Data([0x01]) + Data("oi".utf8)
        let i = try inner(version: 0x03, sigByte: 0xA1, epoch: 9, cert: Self.cert, body: body)
        let wire = EpochInnerCodec.encode(i)
        let head = Data(repeating: 0xA1, count: 3309) + Data([0, 0, 0, 9]) + Data([0, 0, 0, UInt8(Self.cert.count)]) + Self.cert
        #expect(wire.prefix(head.count) == head)                                  // assinatura, época e anexo: sem preenchimento
        let padded = Data(wire.dropFirst(head.count))
        #expect(padded.count == LengthPadding.floor)
        #expect(padded.prefix(body.count) == body && padded[padded.startIndex + body.count] == 0x80)
        #expect(padded.dropFirst(body.count + 1).allSatisfy { $0 == 0 })
    }

    @Test("certLength = 0 ⇔ sem anexo: o sem anexo põe 00000000 e volta nil; o anexo vazio (não-nil) não nasce — LP vazio e ausente não são dois valores")
    func absentCertIsZeroLength() throws {
        for v in Self.versions {
            let wire = EpochInnerCodec.encode(try inner(version: v, cert: nil))
            #expect(Data(wire.dropFirst(nsig(v) + 4).prefix(4)) == Data([0, 0, 0, 0]))
            #expect(try EpochInnerCodec.decode(wire, version: v).certObject == nil)
            #expect(throws: EpochInnerDecodeError.invalidCertObject) { _ = try inner(version: v, cert: Data()) }
        }
    }

    // --- decode estrito ------------------------------------------------------------------------

    @Test("decode estrito — qualquer corte antes do fim do certLength é truncated; o certLength além do fim também (inclusive 0xFFFFFFFF)")
    func truncation() throws {
        for v in Self.versions {
            let wire = EpochInnerCodec.encode(try inner(version: v, cert: Self.cert))
            let headEnd = nsig(v) + 8 + Self.cert.count
            for cut in stride(from: 0, to: headEnd, by: 1) {
                let short = Data(wire.prefix(cut))
                #expect(throws: EpochInnerDecodeError.truncated) { _ = try EpochInnerCodec.decode(short, version: v) }
            }
            var past = wire
            past.replaceSubrange((nsig(v) + 4)..<(nsig(v) + 8), with: BE.u32(UInt32(wire.count - nsig(v) - 8 + 1)))   // um byte além do fim
            let beyond = past
            #expect(throws: EpochInnerDecodeError.truncated) { _ = try EpochInnerCodec.decode(beyond, version: v) }
            var huge = wire
            huge.replaceSubrange((nsig(v) + 4)..<(nsig(v) + 8), with: Data([0xFF, 0xFF, 0xFF, 0xFF]))
            let enormous = huge
            #expect(throws: EpochInnerDecodeError.truncated) { _ = try EpochInnerCodec.decode(enormous, version: v) }
        }
    }

    @Test("decode estrito — o anexo sem o magic SBXB recusa, e o de 1 a 3 bytes também (não há SBXB que caiba)")
    func certWithoutMagicIsRefused() throws {
        for v in Self.versions {
            let base = Data(repeating: 0x55, count: nsig(v)) + BE.u32(7)
            for cert in [Data("ZZZZ".utf8) + Data([1, 2]), Data("SBX".utf8), Data("S".utf8), Data("SBXC".utf8)] {
                let wire = base + BE.u32(UInt32(cert.count)) + cert + Data([0x01, 0x80])
                #expect(throws: EpochInnerDecodeError.invalidCertObject) { _ = try EpochInnerCodec.decode(wire, version: v) }
            }
            let exactly = base + BE.u32(4) + Data("SBXB".utf8) + Data([0x01, 0x80])   // SBXB mínimo: passa (a avaliação o decodifica, §7.1)
            #expect(try EpochInnerCodec.decode(exactly, version: v).certObject == Data("SBXB".utf8))
        }
    }

    @Test("decode estrito — version sem tamanhos recusa; assinatura de outro tamanho não nasce")
    func versionAndSignatureLength() throws {
        #expect(throws: EpochInnerDecodeError.unsupportedVersion(0x05)) { _ = try EpochInnerCodec.decode(Data(count: 4000), version: 0x05) }
        #expect(throws: EpochInnerDecodeError.unsupportedVersion(0x00)) { _ = try EpochInnerCodec.decode(Data(count: 4000), version: 0x00) }
        for v in Self.versions {
            for delta in [-1, 1] {
                #expect(throws: EpochInnerDecodeError.badSignatureLength) {
                    _ = try EpochInner(version: v, signature: Data(repeating: 1, count: nsig(v) + delta), senderEpoch: 1,
                                       certObject: nil, body: Data([0x01]))
                }
            }
            #expect(throws: EpochInnerDecodeError.unsupportedVersion(0x05)) {
                _ = try EpochInner(version: 0x05, signature: Data(count: 64), senderEpoch: 1, certObject: nil, body: Data())
            }
        }
    }

    @Test("o Nsig é por version: o mesmo interno lido com outra version desalinha e não vira outro valor em silêncio")
    func nsigBindsTheVersion() throws {
        let wire = EpochInnerCodec.encode(try inner(version: 0x02, cert: nil))   // Nsig 64
        let asQuantum = try? EpochInnerCodec.decode(wire, version: 0x03)         // Nsig 3309: curto demais
        #expect(asQuantum == nil)
    }

    @Test("o corpo é opaco: o kind desconhecido NÃO é recusado aqui (é do MessageBodyCodec, depois do remetente provado), nem o corpo vazio")
    func bodyIsOpaque() throws {
        for v in Self.versions {
            let i = try inner(version: v, body: Data([0xEE, 0x01, 0x02]))
            #expect(try EpochInnerCodec.decode(EpochInnerCodec.encode(i), version: v).body == Data([0xEE, 0x01, 0x02]))
        }
        let empty = try inner(version: 0x02, body: Data())
        #expect(try EpochInnerCodec.decode(EpochInnerCodec.encode(empty), version: 0x02).body.isEmpty)
    }

    @Test("Quantum: o corpo sem o delimitador 0x80 é malformedPadding (nada devolvido); o Clássico e o Compacto não têm preenchimento a desfazer")
    func malformedPadding() throws {
        for v: UInt8 in [0x03, 0x04] {
            let head = Data(repeating: 0x55, count: nsig(v)) + BE.u32(7) + BE.u32(0)
            #expect(throws: EpochInnerDecodeError.malformedPadding) { _ = try EpochInnerCodec.decode(head, version: v) }                       // sem corpo
            #expect(throws: EpochInnerDecodeError.malformedPadding) { _ = try EpochInnerCodec.decode(head + Data(count: 256), version: v) }     // só zeros
            #expect(throws: EpochInnerDecodeError.malformedPadding) { _ = try EpochInnerCodec.decode(head + Data([0x01, 0x02, 0x03]), version: v) }   // sem 0x80
        }
        let head = Data(repeating: 0x55, count: nsig(0x02)) + BE.u32(7) + BE.u32(0)
        #expect(try EpochInnerCodec.decode(head + Data(count: 256), version: 0x02).body == Data(count: 256))   // Compacto: os bytes são o corpo
    }

    @Test("§3.7 — o decode aceita QUALQUER balde (o unpad é agnóstico ao esquema): o mesmo conteúdo em outro balde dá o mesmo EpochInner")
    func anyBucketDecodesToTheSameContent() throws {
        let i = try inner(version: 0x03, cert: Self.cert)
        let canonical = EpochInnerCodec.encode(i)
        var other = Data(canonical.prefix(3309 + 8 + Self.cert.count)) + i.body + Data([0x80])
        other.append(Data(count: 1000))                                          // um balde que o LengthPadding não escolheria
        #expect(other != canonical)
        #expect(try EpochInnerCodec.decode(other, version: 0x03) == i)
    }

    // --- injetividade --------------------------------------------------------------------------

    @Test("injetividade — dois internos que diferem em UM campo (assinatura, época, anexo, corpo) nunca dão os mesmos bytes, em nenhuma version")
    func everyFieldCounts() throws {
        for v in Self.versions {
            let base = try inner(version: v, cert: Self.cert)
            let variants = [try inner(version: v, sigByte: 0x56, cert: Self.cert),
                            try inner(version: v, epoch: 8, cert: Self.cert),
                            try inner(version: v, cert: nil),
                            try inner(version: v, cert: Data("SBXB".utf8) + Data([0x02, 0xFF, 0x11])),
                            try inner(version: v, cert: Self.cert, body: Data([0x01]) + Data("ox".utf8)),
                            try inner(version: v, cert: Self.cert, body: Data([0x01]))]
            let baseWire = EpochInnerCodec.encode(base)
            for other in variants { #expect(EpochInnerCodec.encode(other) != baseWire) }
            #expect(Set(variants.map(EpochInnerCodec.encode) + [baseWire]).count == variants.count + 1)   // e entre si
        }
    }

    @Test("injetividade — a fronteira anexo/corpo não se desloca: o mesmo conjunto de bytes dividido em outro ponto dá outro interno (o certLength decide)")
    func certBodyBoundaryIsFixedByTheLength() throws {
        for v in Self.versions {
            let tail = Data("XYZ".utf8)
            let a = try inner(version: v, cert: Self.cert + tail, body: Data([0x01]))
            let b = try inner(version: v, cert: Self.cert, body: tail + Data([0x01]))
            #expect(EpochInnerCodec.encode(a) != EpochInnerCodec.encode(b))
            // e um corpo que COMEÇA com "SBXB" sem anexo não vira anexo
            let c = try inner(version: v, cert: nil, body: Data("SBXB".utf8) + Data([1, 2]))
            let decoded = try EpochInnerCodec.decode(EpochInnerCodec.encode(c), version: v)
            #expect(decoded.certObject == nil && decoded.body == c.body)
        }
    }

    // --- segredo -------------------------------------------------------------------------------

    @Test("o corpo decodificado é CÓPIA com buffer próprio: zerar o plaintext não o muda, e o scrub dele o zera")
    func bodyIsAnOwnedCopy() throws {
        let body = Data([0x01]) + Data(repeating: 0x5A, count: 40)
        let encoded = EpochInnerCodec.encode(try inner(version: 0x02, cert: Self.cert, body: body))
        let raw = UnsafeMutableRawPointer.allocate(byteCount: encoded.count, alignment: 1)
        defer { raw.deallocate() }
        encoded.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: encoded.count) }
        var plaintext = Data(bytesNoCopy: raw, count: encoded.count, deallocator: .none)   // buffer MEU, referência única
        var parsed = try EpochInnerCodec.decode(plaintext, version: 0x02)
        plaintext.secureScrub()
        #expect((0..<encoded.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "o scrub do plaintext não zerou o buffer: uma das partes ainda o compartilha")
        #expect(parsed.body == body && parsed.certObject == Self.cert, "zerar o plaintext mudou uma parte: ela aliasava o buffer")
        parsed.scrub()
        #expect(parsed.body.allSatisfy { $0 == 0 })
    }

    /// TASK-55 (mutante `EpochInnerCodec.swift:74` RSE `body.secureScrub()`): no Quantum (0x03/0x04), quando `LengthPadding.unpad` falha
    /// com `.malformedPadding`, a cópia do corpo feita por `PlaintextReader.readToEnd()` tem de ser zerada fisicamente no buffer em que mora
    /// antes do `throw`. O `TestOwnedBuffers` fornece a memória fora do heap (padrão 0xEE) para observar o que sobra após a recusa
    /// (independente do `ZeroingAllocator` / libmalloc): ler 0x00 prova escrita + `secureScrub` in-place; sem a L74, o marcador sobrevive intacto.
    @Test("Quantum (0x03/0x04): falha em malformedPadding zera fisicamente o buffer copiado do corpo antes de lançar (mata RSE na L74)")
    func malformedPaddingScrubsBodyCopyInPlace() throws {
        let marker = Data((0..<64).map { UInt8(0x41 + ($0 % 26)) })   // 64 B (> 14 B, fora do inline), sem 0x80 nem 0x00
        for v: UInt8 in [0x03, 0x04] {
            let head = Data(repeating: 0x55, count: nsig(v)) + BE.u32(7) + BE.u32(0)
            var plaintext = Data(concatenating: [head, marker])
            defer { plaintext.secureScrub() }
            let owned = TestOwnedBuffers()
            #expect(throws: EpochInnerDecodeError.malformedPadding, "version \(v)") {
                _ = try EpochInnerCodec.decode(plaintext, version: v, buffers: owned.make)
            }
            // buffers pedidos na ordem do decode: [0] assinatura (Nsig), [1] cert (0 B), [2] corpo (64 B)
            try #require(owned.count == 3, "version \(v): esperados 3 buffers do PlaintextReader, vieram \(owned.count)")
            let bodyBuffer = owned.contents[2]
            try #require(bodyBuffer.count == marker.count, "version \(v): o buffer do corpo devia ter \(marker.count) B")
            #expect(bodyBuffer == Data(repeating: 0, count: marker.count),
                    "version \(v): o corpo copiado não foi zerado no caminho de erro malformedPadding (sobrou \(bodyBuffer.prefix(8).map { $0 }))")
        }
    }

    // --- fuzz ----------------------------------------------------------------------------------

    @Test("N19 / fuzz — 10k entradas hostis por version: erro tipado ou um EpochInner que se codifica de volta ao mesmo conteúdo")
    func fuzz() throws {
        var rng = SplitMix64(state: 0x5BC0_DEF0_2026_1611)
        for v in Self.versions {
            let valids = [try inner(version: v), try inner(version: v, cert: Self.cert),
                          try inner(version: v, cert: Self.cert, body: Data(repeating: 0x33, count: 90))].map(EpochInnerCodec.encode)
            for _ in 0..<2_500 {
                var w: Data
                if Bool.random(using: &rng) {
                    let n = Int.random(in: 0...(nsig(v) + 400), using: &rng)
                    w = Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
                } else {
                    w = valids[Int.random(in: 0..<valids.count, using: &rng)]
                    for _ in 0..<Int.random(in: 1...4, using: &rng) where !w.isEmpty {
                        w[Int.random(in: 0..<w.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
                    }
                }
                do {
                    let i = try EpochInnerCodec.decode(w, version: v)
                    #expect(try EpochInnerCodec.decode(EpochInnerCodec.encode(i), version: v) == i)   // o conteúdo aceito re-emite o MESMO conteúdo
                    if !isPadded(v) { #expect(EpochInnerCodec.encode(i) == w) }                       // e, sem preenchimento, os MESMOS bytes
                } catch is EpochInnerDecodeError {
                    // erro tipado — esperado p/ entrada hostil
                }
            }
        }
    }
}

extension EpochInnerCodecTests {
    @Test("KAT (TASK-130 §9.3) — o interno que a Swift codifica é o do vetor do Go, byte a byte (o preenchimento do corpo no Quantum inclusive), e o decode devolve os campos")
    func innerMatchesTheGoVector() throws {
        let cases = SBX1EnclosedVectors.loaded.cases
        #expect(cases.count == 8)
        for c in cases {
            let h = SBX1EnclosedVectors.hex
            let cert = h(c.cert)
            let built = try EpochInner(version: c.version, signature: h(c.signature), senderEpoch: c.senderEpoch,
                                       certObject: cert.isEmpty ? nil : cert, body: h(c.corpo))
            #expect(EpochInnerCodec.encode(built) == h(c.inner), "\(c.name): o encode")
            #expect(h(c.inner).suffix(h(c.paddedCorpo).count) == h(c.paddedCorpo), "\(c.name): o corpo preenchido fecha o interno")
            let decoded = try EpochInnerCodec.decode(h(c.inner), version: c.version)
            #expect(decoded == built, "\(c.name): o decode")
        }
    }
}
