import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O áudio selado (spec-audio-compor §16.3.2 e §16.3.3, TASK-129 K9a): o parse estrito e o escritor da forma canônica contra os vetores do
/// decoder de referência em Go (`verify/internal/audioaac`, o molde do `sbxvvector`): o arquivo traz as entradas da lista (a v1 saiu do TSV
/// da sonda pelo `gerar`) e, por vetor, o veredito do `Parse` do Go — nenhum veredito à mão. Os pacotes são sintéticos (o enquadramento não
/// lê dentro do pacote); o vetor do codificador real entra na A7.
@Suite("SealedAudioCodec — o áudio selado contra os vetores do Go (spec-audio-compor §16.3.2, §16.3.3)")
struct SealedAudioCodecTests {
    struct Vectors: Decodable {
        struct Entry: Decodable {
            let codec, taxa: Int
            let taxaHz, bitrate, atraso, quadrosPorPacote, pacoteMax, m, nMax: Int
            let cookie: String
        }
        struct Run: Decodable { let comprimento, vezes, byte: Int }
        struct Case: Decodable {
            let nome, prefixo, sufixo, veredito: String
            let pacotes: [Run]
            let tamanho, entrada, amostras, nPacotes: Int
        }
        let orcamento: Int
        let entradas: [Entry]
        let casos: [Case]
    }

    static let vectors: Vectors = {
        let url = Bundle.module.url(forResource: "sealed_audio_vectors", withExtension: "json")!
        return try! JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }()

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    /// `prefixo ‖ corridas ‖ sufixo`; cada pacote da corrida é `u16(comprimento) ‖ comprimento × byte`.
    static func bytes(_ c: Vectors.Case) -> Data {
        var out = hex(c.prefixo)
        for r in c.pacotes {
            var one = Data([UInt8(r.comprimento >> 8), UInt8(r.comprimento & 0xFF)])
            one.append(Data(repeating: UInt8(r.byte), count: r.comprimento))
            for _ in 0..<r.vezes { out.append(one) }
        }
        out.append(hex(c.sufixo))
        return out
    }

    static func verdict(_ audio: Data) -> String {
        do {
            _ = try SealedAudioCodec.parse(audio)
            return "aceito"
        } catch {
            return error.rule
        }
    }

    /// Escreve de novo, pelo escritor, os pacotes que o parse achou: a forma canônica é única.
    static func rewrite(_ audio: Data, _ header: SealedAudioHeader) throws -> Data {
        let writer = SealedAudioWriter(capacity: SealedAudioCodec.budget)
        for range in header.packets(in: audio) {
            try audio[range].withUnsafeBytes { try writer.append($0) }
        }
        try writer.finish(validSampleCount: header.validSampleCount)
        return writer.withBytes { Data($0) }
    }

    @Test("a lista do Swift é a do arquivo (a entrada v1 do TSV): codec, taxa, bitrate, A, quadros, pacote máximo, K; e M e n_max derivados iguais aos do Go")
    func aListaEAEntradaDoArquivo() {
        let v = Self.vectors
        #expect(SealedAudioCodec.budget == v.orcamento)
        #expect(SealedAudioCodec.known.count == v.entradas.count)
        for (c, e) in zip(SealedAudioCodec.known, v.entradas) {
            #expect(Int(c.codec) == e.codec && Int(c.rate) == e.taxa && c.sampleRate == e.taxaHz && c.bitRate == e.bitrate)
            #expect(c.primingFrames == e.atraso && c.framesPerPacket == e.quadrosPorPacote && c.maxPacketBytes == e.pacoteMax)
            #expect(Data(c.cookie) == Self.hex(e.cookie))
            #expect(c.maxValidSamples == e.m && c.maxPacketWalk == e.nMax)
        }
        #expect(SealedAudioCodec.current == SealedAudioCodec.known.last)
    }

    @Test("cada vetor do Go tem no Swift o mesmo veredito (aceito ou a regra: 1–10, 12(a), 12(a′)), o mesmo cabeçalho e, se aceito, o escritor o reproduz byte a byte")
    func cadaVetorTemOVereditoDoGo() throws {
        #expect(Self.vectors.casos.count >= 40)
        for c in Self.vectors.casos {
            let audio = Self.bytes(c)
            #expect(audio.count == c.tamanho, "\(c.nome)")
            #expect(Self.verdict(audio) == c.veredito, "\(c.nome)")
            guard c.veredito == "aceito" else { continue }
            let h = try SealedAudioCodec.parse(audio)
            #expect(h.validSampleCount == c.amostras && h.packetCount == c.nPacotes && h.configuration == SealedAudioCodec.known[c.entrada], "\(c.nome)")
            #expect(Array(h.packets(in: audio)).count == h.packetCount, "\(c.nome)")
            #expect(try Self.rewrite(audio, h) == audio, "\(c.nome)")
        }
    }

    @Test("os vetores nomeados dos extremos (§16.3.2) estão no arquivo, cada um com a regra da tabela")
    func osVetoresNomeados() {
        let want: [String: String] = [
            "amostras-0": "5", "amostras-1": "aceito", "amostras-M": "aceito", "amostras-M+1": "12a", "amostras-ffffffff": "12a",
            "n-max": "10", "n-max+1": "12a'", "a2-13B": "12a", "pacote-0": "8", "pacote-1": "aceito", "pacote-768": "aceito",
            "pacote-769": "8", "pacote-ffff": "8", "cookie-ffffffff": "7",
        ]
        let byName = Dictionary(uniqueKeysWithValues: Self.vectors.casos.map { ($0.nome, $0) })
        for (name, rule) in want {
            guard let c = byName[name] else { Issue.record("sem o vetor \(name)"); continue }
            #expect(Self.verdict(Self.bytes(c)) == rule, "\(name)")
        }
    }

    @Test("§16.3.3 todaConfiguracaoDaListaContinuaAbrindo: o vetor de cada entrada abre com a SUA entrada")
    func todaConfiguracaoDaListaContinuaAbrindo() throws {
        #expect(!SealedAudioCodec.known.isEmpty)
        for i in SealedAudioCodec.known.indices {
            let c = try #require(Self.vectors.casos.first { $0.nome == "entrada-\(i)" })
            let h = try SealedAudioCodec.parse(Self.bytes(c))
            #expect(h.configuration == SealedAudioCodec.known[i])
        }
    }

    @Test("todo byte trocado num campo estrutural é recusado; nas amostras válidas a troca é recusada ou lida como o valor novo; todo byte a mais ou a menos é recusado")
    func mutacaoPosicional() throws {
        let writer = SealedAudioWriter(capacity: SealedAudioCodec.budget)
        for (n, b) in [(1, UInt8(0xA1)), (2, 0xA2), (3, 0xA3)] {
            try Data(repeating: b, count: n).withUnsafeBytes { try writer.append($0) }
        }
        try writer.finish(validSampleCount: 1)
        let audio = writer.withBytes { Data($0) }
        _ = try SealedAudioCodec.parse(audio)
        let packetsStart = 13 + SealedAudioCodec.current.cookie.count
        var structural = Set((0..<packetsStart).filter { $0 < 3 || $0 > 6 })
        var p = packetsStart
        for n in 1...3 { structural.formUnion([p, p + 1]); p += 2 + n }
        for i in audio.indices {
            for v in 0...255 where UInt8(v) != audio[i] {
                var m = audio
                m[i] = UInt8(v)
                let h = try? SealedAudioCodec.parse(m)
                if structural.contains(i) {
                    #expect(h == nil, "byte \(i) = \(v) aceito")
                } else if (3...6).contains(i), let h {
                    #expect(h.validSampleCount == m[3...6].reduce(0) { $0 << 8 | Int($1) }, "byte \(i) = \(v)")
                }
            }
        }
        for i in 0...audio.count {
            for v: UInt8 in [0x00, 0x01, 0xFF] {
                var m = audio
                m.insert(v, at: i)
                #expect((try? SealedAudioCodec.parse(m)) == nil, "\(v) inserido em \(i)")
            }
            if i < audio.count {
                var m = audio
                m.remove(at: i)
                #expect((try? SealedAudioCodec.parse(m)) == nil, "byte \(i) removido")
            }
        }
    }

    @Test("a 12(a′) recusa no pacote n_max + 1 sem lê-lo (o que segue é um comprimento 0, que a regra 8 recusaria)")
    func oPercursoParaNoPacoteNMaxMais1() {
        let c = SealedAudioCodec.current
        var audio = Data([0x01, c.codec, c.rate]) + BE.u32(UInt32(c.maxValidSamples)) + BE.u16(UInt16(c.primingFrames))
        audio += BE.u32(UInt32(c.cookie.count)) + c.cookie
        for _ in 0..<c.maxPacketWalk { audio += Data([0x00, 0x01, 0x5A]) }
        audio += Data([0x00, 0x00])
        #expect(Self.verdict(audio) == "12a'")
    }

    @Test("as contas são em Int de 64 bits: o pior u32 somado ao atraso e arredondado não estoura")
    func contasEm64Bits() {
        #expect(Int.bitWidth == 64)
        let c = SealedAudioCodec.current
        #expect(c.packetCount(forValidSamples: 0xFFFF_FFFF) == (0xFFFF_FFFF + c.primingFrames + c.framesPerPacket - 1) / c.framesPerPacket)
    }

    @Test("o escritor falha cedo, sem gravar o pacote ruim: 0 B, acima de 768 B, além de ⌈(M + A) ÷ 1024⌉ pacotes, além da capacidade; e o fim confere as amostras")
    func escritorFalhaCedo() throws {
        let c = SealedAudioCodec.current
        let w = SealedAudioWriter(capacity: SealedAudioCodec.budget)
        #expect(throws: SealedAudioWriter.Failure.emptyPacket) { try Data().withUnsafeBytes { try w.append($0) } }
        #expect(throws: SealedAudioWriter.Failure.packetTooLarge) { try Data(count: c.maxPacketBytes + 1).withUnsafeBytes { try w.append($0) } }
        #expect(w.packetCount == 0)
        for _ in 0..<3 { try Data([0x01]).withUnsafeBytes { try w.append($0) } }
        #expect(throws: SealedAudioWriter.Failure.noValidSamples) { try w.finish(validSampleCount: 0) }
        #expect(throws: SealedAudioWriter.Failure.overDuration) { try w.finish(validSampleCount: c.maxValidSamples + 1) }
        #expect(throws: SealedAudioWriter.Failure.packetCountMismatch) { try w.finish(validSampleCount: 961) }
        try w.finish(validSampleCount: 960)
        #expect(throws: SealedAudioWriter.Failure.finished) { try Data([0x01]).withUnsafeBytes { try w.append($0) } }

        // a duração: o pacote que passaria de ⌈(M + A) ÷ 1024⌉ não entra
        let d = SealedAudioWriter(capacity: SealedAudioCodec.budget)
        let maxPackets = c.packetCount(forValidSamples: c.maxValidSamples)
        for _ in 0..<maxPackets { try Data([0x01]).withUnsafeBytes { try d.append($0) } }
        #expect(throws: SealedAudioWriter.Failure.overDuration) { try Data([0x01]).withUnsafeBytes { try d.append($0) } }
        // as amostras ENTREGUES (decisão da sessão, 16/11): M com os ⌈(M + A) ÷ 1024⌉ = 7 831 pacotes fecha; M + 1, não
        #expect(maxPackets == 7831)
        #expect(throws: SealedAudioWriter.Failure.overDuration) { try d.finish(validSampleCount: c.maxValidSamples + 1) }
        try d.finish(validSampleCount: c.maxValidSamples)
        #expect(Self.verdict(d.withBytes { Data($0) }) == "aceito")

        // a capacidade: o pacote que não cabe não entra
        let small = SealedAudioWriter(capacity: 13 + c.cookie.count + 2 + 10)
        #expect(throws: SealedAudioWriter.Failure.overBudget) { try Data(count: 11).withUnsafeBytes { try small.append($0) } }
        try Data(count: 10).withUnsafeBytes { try small.append($0) }
        #expect(small.packetCount == 1)
    }

    @Test("§16.5 escritorParaNoPacoteDeZeroOuAcimaDe768EMantemOValido: depois da recusa, o que já entrou fecha um clipe que o parse aceita")
    func escritorParaNoPacoteDeZeroOuAcimaDe768EMantemOValido() throws {
        let c = SealedAudioCodec.current
        for bad in [0, c.maxPacketBytes + 1] {
            let w = SealedAudioWriter(capacity: SealedAudioCodec.budget)
            for n in [100, 200, 300, 400] { try Data(repeating: 0x33, count: n).withUnsafeBytes { try w.append($0) } }
            #expect(throws: (any Error).self) { try Data(count: bad).withUnsafeBytes { try w.append($0) } }
            #expect(w.packetCount == 4)
            try w.finish(validSampleCount: 4 * c.framesPerPacket - c.primingFrames)
            let h = try SealedAudioCodec.parse(w.withBytes { Data($0) })
            #expect(h.packetCount == 4 && h.validSampleCount == 4 * c.framesPerPacket - c.primingFrames)
            #expect(h.packets(in: w.withBytes { Data($0) }).map(\.count) == [100, 200, 300, 400])
        }
    }

    @Test("o escritor zera: depois do scrub o buffer inteiro é zero e o escritor volta vazio")
    func escritorZera() throws {
        let w = SealedAudioWriter(capacity: 200)
        try Data(repeating: 0x77, count: 50).withUnsafeBytes { try w.append($0) }
        w.scrub()
        #expect(w.packetCount == 0)
        #expect(w.withStorage { $0.allSatisfy { $0 == 0 } })
    }
}
