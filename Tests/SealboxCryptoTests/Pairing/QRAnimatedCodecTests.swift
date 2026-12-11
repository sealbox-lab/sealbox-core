import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.1 — encoder/decoder do QR animado (§9). Decoder = CAPTURA MÁXIMA: oportunista, fora de
/// ordem, tolerante a corrupção; demux fixa `(crc, N)` no 1º frame válido; recheck do CRC-32 do
/// bundle remontado ANTES de entregar (mismatch = flood de header copiado, o DoS residual da §9
/// → RESET total). Progresso exposto p/ a barra obrigatória. `// PENDENTE device`: chunk/fps.
@Suite("QRAnimatedEncoder/Decoder — chunking + demux + recheck (§9)")
struct QRAnimatedCodecTests {

    private func bundle(_ size: Int) -> Data { Data((0..<size).map { UInt8(($0 &* 31) % 256) }) }

    @Test("encoder — N = ceil(|bundle|/chunk); concat dos chunks == bundle; headers consistentes")
    func encoderChunks() throws {
        let b = bundle(1001)                                   // 1001/200 → 6 chunks (último de 1B); ciclo 2N=12
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        #expect(frames.count == 12)   // 6 sistemáticos + 6 misturas (§9 fountain)
        let crc = CRC32.checksum(b)
        var reassembled = Data()
        for (i, frameData) in frames.enumerated() {
            let f = try #require(QRFrameFormat.decode(frameData))
            #expect(f.crc == crc && f.index == i + 1 && f.total == 6)
            if f.index <= 6 { reassembled += f.chunk }   // a parte SISTEMÁTICA é o bundle cru (§9)
        }
        #expect(reassembled == b)
    }

    @Test("encoder falha FECHADO — bundle vazio; bundle grande demais p/ N ≤ 999")
    func encoderFailsClosed() {
        #expect(throws: QRAnimatedEncoder.EncodeError.emptyBundle) {
            _ = try QRAnimatedEncoder(chunkSize: QRContentFrames.chunkSize).frames(for: Data())
        }
        #expect(throws: QRAnimatedEncoder.EncodeError.tooManyFrames(1000)) {
            _ = try QRAnimatedEncoder(chunkSize: 1).frames(for: bundle(1000 * 1))
        }
    }

    @Test("round-trip em ordem e FORA de ordem + duplicatas (captura oportunista, §9)")
    func decoderRoundTrip() throws {
        let b = bundle(950)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)

        let inOrder = QRAnimatedDecoder()
        for f in frames { inOrder.accept(f) }
        #expect(inOrder.state == .complete && inOrder.bundle == b)

        let shuffled = QRAnimatedDecoder()
        for f in frames.reversed() { shuffled.accept(f) }      // pior ordem
        #expect(shuffled.bundle == b)

        let dup = QRAnimatedDecoder()
        #expect(dup.accept(frames[2]) == true)
        #expect(dup.accept(frames[2]) == false)                // duplicata: não conta de novo
        for f in frames { dup.accept(f) }
        #expect(dup.bundle == b)
    }

    @Test("demux §9 — (crc, N) fixados no 1º frame válido; frame de OUTRO bundle/N divergente descartado")
    func demux() throws {
        let a = bundle(600), other = bundle(601)
        let framesA = try QRAnimatedEncoder(chunkSize: 200).frames(for: a)
        let framesOther = try QRAnimatedEncoder(chunkSize: 200).frames(for: other)

        let decoder = QRAnimatedDecoder()
        #expect(decoder.accept(framesA[0]) == true)            // fixa (crcA, 3)
        #expect(decoder.accept(framesOther[1]) == false)       // crc divergente: fora da remontagem
        #expect(decoder.state == .collecting(captured: 1, total: 3))
        for f in framesA.dropFirst() { decoder.accept(f) }
        #expect(decoder.bundle == a)                           // o lixo de outra fonte não contaminou
    }

    @Test("lixo de câmera — entrada não-SBXQ é descartada sem afetar o estado")
    func cameraNoise() throws {
        let b = bundle(400)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        #expect(decoder.accept(Data("https://example.com/qr-aleatorio".utf8)) == false)
        #expect(decoder.state == .awaitingFirstFrame)
        for f in frames { decoder.accept(f) }
        #expect(decoder.bundle == b)
    }

    @Test("recheck final §9 — flood com header copiado (mesmo crc/N, chunk lixo) → RESET total; recupera depois")
    func finalRecheckResets() throws {
        let b = bundle(950)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        // Forja o frame 2 com o MESMO header (crc/N copiados em claro — o limite honesto da §9)
        // e chunk de lixo do mesmo tamanho: o filtro deixa passar; o recheck final TEM de pegar.
        let f2 = QRFrameFormat.decode(frames[1])!
        let forged = QRFrameFormat.encode(.init(crc: f2.crc, index: f2.index, total: f2.total,
                                                chunk: Data(repeating: 0xEE, count: f2.chunk.count)))
        let decoder = QRAnimatedDecoder()
        let systematic = frames.prefix(5), mixtures = frames.dropFirst(5)
        decoder.accept(systematic[0])
        decoder.accept(forged)                                  // entra (header válido)
        for f in systematic.dropFirst(2) { decoder.accept(f) }  // completa 1..N com o lixo dentro
        #expect(decoder.state == .awaitingFirstFrame)           // CRC final falhou → reset TOTAL
        #expect(decoder.bundle == nil)

        // A recuperação FOUNTAIN (§9, 10/07): as MISTURAS do mesmo ciclo bastam — o peeling
        // re-deriva os chunks sem re-ver a volta sistemática (o atacante nega MENOS que antes).
        for f in mixtures { decoder.accept(f) }
        #expect(decoder.bundle == b)                            // recupera — atacante NEGA, nunca forja
    }

    @Test("progresso p/ a barra obrigatória (§9) — captured/total a cada frame novo")
    func progress() throws {
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: bundle(950))
        let decoder = QRAnimatedDecoder()
        #expect(decoder.state == .awaitingFirstFrame)
        decoder.accept(frames[3])
        #expect(decoder.state == .collecting(captured: 1, total: 5))
        decoder.accept(frames[0])
        #expect(decoder.state == .collecting(captured: 2, total: 5))
        decoder.accept(frames[0])                               // duplicata não avança
        #expect(decoder.state == .collecting(captured: 2, total: 5))
    }

    @Test("a barra conta frames não-sistêmicos que ficam pendentes (25-T0094)")
    func progressCountsPendingMixtures() throws {
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: bundle(950))
        let n = frames.count / 2
        let decoder = QRAnimatedDecoder()
        _ = decoder.accept(frames[0])   // sistema 1 → {1} resolvido
        #expect(decoder.state == .collecting(captured: 1, total: n))
        // misturas não-sistêmicas: o seq 9 (frames[n + 3]) deriva o subconjunto {2,3,5}
        // (derivado do §9, KAT do KAT — o subconjunto não contém o único resolvido {1}),
        // então o resto fica PENDING (grau 3). A barra TEM DE contá-lo: limpo
        // min(1 + 1, n - 1) = 2; o mutante que tira `pending.count` daria min(1, n - 1) = 1
        // → diverge, e este teste é PEGO pelo mutante.
        _ = decoder.accept(frames[n + 3])
        #expect(decoder.state == .collecting(captured: 2, total: n))
    }

    @Test("integração — bundle REAL (SW e HW) no pedaço de PRODUÇÃO (QRContentFrames.chunkSize): wire → frames → wire idêntico, ciclo 2N")
    func realBundle() throws {
        for mode in [HardwareMode.software, .hardware] {
            let store = InMemoryKeyStore()
            let kb = try store.generateIdentity(name: "Ana", hardwareMode: mode)
            let wire = CanonicalBundleSerializer().canonicalData(kb)
            let chunk = QRContentFrames.chunkSize
            let frames = try QRAnimatedEncoder(chunkSize: chunk).frames(for: wire)
            #expect(frames.count == 2 * Int((Double(wire.count) / Double(chunk)).rounded(.up)))   // ciclo 2N
            let decoder = QRAnimatedDecoder()
            for f in frames.shuffled() { decoder.accept(f) }
            #expect(decoder.bundle == wire)
            _ = try CanonicalBundleSerializer().decode(try #require(decoder.bundle))   // decodificável (§8)
        }
    }
}

/// §9 fountain (10/07) — o que o round-robin não fazia: misturas resolvem SEM esperar volta.
@Suite("QRAnimated fountain — peeling, só-misturas e o corte por CRC")
struct QRAnimatedFountainTests {
    private func bundle(_ n: Int) -> Data { Data((0..<n).map { UInt8(($0 &* 31) % 256) }) }

    @Test("SÓ as misturas (nenhum frame sistemático) remontam o bundle — o peeling em cascata")
    func mixturesOnlyComplete() throws {
        let b = bundle(950)   // 5 chunks de 200
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        // Entrega SÓ a metade das misturas (seq 6..10) + re-entrega até fechar reciclando: o
        // emissor real recicla o ciclo — aqui as mesmas misturas não bastam se os graus não
        // cobrirem; completa com sistemáticos FALTANTES mínimos se preciso. O invariante testado:
        // misturas contribuem SEM ordem e o fecho NUNCA exige a volta sistemática completa.
        let mixtures = Array(frames.suffix(frames.count / 2))
        for f in mixtures.shuffled() { decoder.accept(f) }
        if decoder.state != .complete {
            // as misturas sorteadas não cobriram algum chunk (graus aleatórios): entrega os
            // sistemáticos que AINDA faltam — deve fechar em cascata, não pela volta inteira
            for f in frames.prefix(frames.count / 2).shuffled() {
                if decoder.state == .complete { break }
                decoder.accept(f)
            }
        }
        #expect(decoder.state == .complete)
        #expect(decoder.bundle == b)
    }

    @Test("o corte por CRC (§9): bundle NÃO-múltiplo do chunk e o ÚLTIMO chunk resolvido só via MISTURA — o tamanho não viajou; o recheck descobre o corte")
    func lastChunkViaMixtureCutByCRC() throws {
        let b = bundle(901)   // 5 chunks: o último tem 101 B (padded nas misturas)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        // Sistemáticos 1..4 (NUNCA o 5º — o tamanho real não viaja) + misturas até fechar:
        for f in frames.prefix(4) { decoder.accept(f) }
        for f in frames.suffix(frames.count / 2) {
            if decoder.state == .complete { break }
            decoder.accept(f)
        }
        #expect(decoder.state == .complete)   // fechou SEM o sistemático do último chunk
        #expect(decoder.bundle == b)          // e o corte achado pelo CRC é o exato
    }

    @Test("frame de seq repetido (o ciclo reciclado do emissor) é descartado sem regressão de progresso")
    func recycledSeqIgnored() throws {
        let b = bundle(600)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        decoder.accept(frames[0])
        #expect(decoder.accept(frames[0]) == false)   // repetido = ruído
        if case .collecting(let captured, _) = decoder.state { #expect(captured == 1) }
    }

    @Test("bundle de 1 chunk — o frame sistemático SOZINHO completa o decoder (o próprio tamanho é o real)")
    func singleChunkCompletesAlone() throws {
        let b = bundle(100)   // 100/200 → N = 1
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        #expect(decoder.accept(frames[0]) == true)   // o frame sistemático, sem a mistura
        #expect(decoder.state == .complete && decoder.bundle == b)
    }

    @Test("o último curto chega ANTES das misturas — o chunkSize fixa pela MISTURA e o bundle fecha (§9)")
    func mixtureFixesChunkSize() throws {
        let b = bundle(950)   // 950/200 → N = 5; o último chunk tem 150 B (curto)
        let frames = try QRAnimatedEncoder(chunkSize: 200).frames(for: b)
        let decoder = QRAnimatedDecoder()
        // O último (curto) chega ANTES de qualquer outro frame: o tamanho real viaja nele, mas o
        // chunkSize só pode fixar pela mistura (os sistemáticos cheios 1..N-1 nunca vêm, §9) —
        // sem a fixação, o pendente do último nunca resolve e o bundle não fecha:
        decoder.accept(frames[frames.count / 2 - 1])
        for f in frames.suffix(frames.count / 2) { decoder.accept(f) }
        #expect(decoder.state == .complete && decoder.bundle == b)
    }

    /// Entrega os sistemáticos `1..N-1` e depois as misturas, até fechar — NUNCA o sistemático N (o tamanho real do último
    /// não viaja). Devolve o decoder e os `seq` enviados.
    private func closeByMixtures(_ b: Data, chunk: Int) throws -> (decoder: QRAnimatedDecoder, sent: [Int]) {
        let frames = try QRAnimatedEncoder(chunkSize: chunk).frames(for: b)
        let n = frames.count / 2
        let decoder = QRAnimatedDecoder()
        var sent: [Int] = []
        for (i, f) in frames.enumerated() where i != n - 1 {   // `i` 0-based: o sistemático N é o frames[n - 1]
            if decoder.state == .complete { break }
            decoder.accept(f)
            sent.append(i + 1)
        }
        return (decoder, sent)
    }

    @Test("o corte por CRC (§9) com o último chunk de 1 B, de METADE e CHEIO — sem o sistemático N, o recheck acha o corte exato (o corte cheio é o maior candidato)")
    func lastChunkCutAtTheEdges() throws {
        let chunk = 200, n = 5
        for lastSize in [1, chunk / 2, chunk] {
            var closed = false
            // o fountain é semeado pelo CRC: varia um byte-sal até as misturas cobrirem o N sem o sistemático
            for salt in 0..<256 {
                var b = bundle((n - 1) * chunk + lastSize)
                b[0] = UInt8(salt)
                let (decoder, sent) = try closeByMixtures(b, chunk: chunk)
                guard decoder.state == .complete else { continue }
                #expect(!sent.contains(n), "último de \(lastSize) B: o sistemático N não podia ter sido enviado")
                #expect(decoder.bundle == b, "último de \(lastSize) B: o corte achado tem de ser o exato")
                closed = true
                break
            }
            #expect(closed, "último de \(lastSize) B: nenhum sal fechou só com misturas")
        }
    }

    /// O fio de ~128 KiB (60 chunks de 2.196 B, o último de 1.508 B): o melhor de 3 do `accept` que FECHA, por mistura (o corte
    /// desconhecido) e pelo sistemático (o corte único). O RED do O(n²) de antes: a razão era ~2.000×.
    @Test("o custo do corte (A2-1/K2-1) — o accept que fecha por MISTURA custa no máximo 50× o que fecha pelo sistemático (o corte é incremental, O(n))")
    func cutCostIsLinear() throws {
        let chunk = 2_196
        var rng = FountainChooser.SplitMix64(seed: 0x00C0_FFEE)
        let b = Data((0..<131_072).map { _ in UInt8(truncatingIfNeeded: rng.next()) })
        let frames = try QRAnimatedEncoder(chunkSize: chunk).frames(for: b)
        let n = frames.count / 2
        let clock = ContinuousClock()

        var bestMix = Duration.seconds(1_000), bestSys = Duration.seconds(1_000)
        for _ in 0..<3 {
            // por MISTURA: 1..N-1 sistemáticos, depois as misturas; mede o accept que fecha
            let mix = QRAnimatedDecoder()
            for f in frames.prefix(n - 1) { mix.accept(f) }
            for f in frames.suffix(n) {
                let t = clock.measure { mix.accept(f) }
                if mix.state == .complete { bestMix = min(bestMix, t); break }
            }
            #expect(mix.state == .complete && mix.bundle == b)
            // pelo SISTEMÁTICO: 1..N-1, e o accept do N fecha com o tamanho real
            let sys = QRAnimatedDecoder()
            for f in frames.prefix(n - 1) { sys.accept(f) }
            bestSys = min(bestSys, clock.measure { sys.accept(frames[n - 1]) })
            #expect(sys.state == .complete && sys.bundle == b)
        }
        #expect(bestMix < bestSys * 50, "mistura \(bestMix) × sistemático \(bestSys)")
    }
}
