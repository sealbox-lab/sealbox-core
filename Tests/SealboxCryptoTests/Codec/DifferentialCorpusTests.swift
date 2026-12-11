import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// V4 (plano de verificação do código próprio) — gera o CORPUS e o ORÁCULO Swift para o differential
/// testing contra o decoder INDEPENDENTE (`verify/internal/sbx`, em Go, implementação independente da spec —
/// não do código, mas lida depois do Swift: independente na implementação, não na leitura). Toda divergência entre os dois é bug garantido em um deles ou ambiguidade da spec.
///
/// Gated por env, skipped-VISÍVEL (padrão R.16 da casa — a via que chega ao runner é o prefixo
/// `TEST_RUNNER_`): `env TEST_RUNNER_SEALBOX_DIFFERENTIAL_DIR=/caminho xcodebuild test …`.
/// Determinístico quanto ao que o gerador escolhe (SplitMix64, seed fixa); a igualdade byte a byte entre duas gerações não está
/// medida (o README do verify diz que as chaves do fixture não se regeneram). Depois: `go run ./cmd/verify differential -dir /caminho`.
@Suite("Differential (V4) — corpus + oráculo Swift dos wires (gated: SEALBOX_DIFFERENTIAL_DIR)")
struct DifferentialCorpusTests {
    private static var outputDir: String? { ProcessInfo.processInfo.environment["SEALBOX_DIFFERENTIAL_DIR"] }
    private let codec = SBX1Codec()

    // --- o formato do oráculo (espelhado por verify/internal/differential) --------------------------
    private enum JSONValue: Encodable {
        case int(Int), string(String), null
        func encode(to encoder: Encoder) throws {
            var c = encoder.singleValueContainer()
            switch self {
            case .int(let v): try c.encode(v)
            case .string(let s): try c.encode(s)
            case .null: try c.encodeNil()
            }
        }
    }
    private struct Entry: Encodable {
        let id: String
        let `class`: String
        var quantum: Bool? = nil
        let result: String            // "ok" | "err"
        var form: String? = nil       // só sessionbody — a forma do corpo interno (no topo, não em fields)
        var mode: String? = nil       // session e sessionbody — o modo da sessão (no topo, não em fields)
        var error: String? = nil      // nome do caso Swift — o decoder Go usa os mesmos nomes
        var fields: [String: JSONValue]? = nil
    }
    private final class Corpus {
        let dir: URL
        var sbx1: [Entry] = [], plain: [Entry] = [], b64url: [Entry] = [], session: [Entry] = [], sessionBody: [Entry] = [],
            bundle: [Entry] = [], qrframe: [Entry] = [], sbxk: [Entry] = [], sbxv: [Entry] = [], sbxg: [Entry] = [],
            sbxt: [Entry] = [], sessionPlain: [Entry] = [], startPlain: [Entry] = [], reveal: [Entry] = []
        init(dir: URL) { self.dir = dir }
    }

    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    /// O nome da política no manifesto (§61, G1): o valor do `copy` que o decoder Swift devolveu, nunca um rótulo da classe de geração.
    private func copyName(_ copy: CopyPolicy) -> String {
        switch copy {
        case .blocked: "blocked"
        case .allowed: "allowed"
        }
    }

    private func fields(_ p: Payload) -> [String: JSONValue] {
        // TASK-130: a assinatura, a época do remetente e o anexo foram para dentro do cifrado — o fio só tem estes campos
        ["version": .int(Int(p.version)), "flags": .int(Int(p.flags)),
         "recipientEpoch": .int(Int(p.recipientEpoch)),
         "enc": .string(hex(p.encapsulated)),
         "encSep": p.hardwareEnvelope.map { .string(hex($0)) } ?? .null,
         "ct": .string(hex(p.ciphertext))]
    }

    private func name(_ e: Error) -> String {
        if let d = e as? SBX1DecodeError {
            switch d {
            case .badMagic: return "badMagic"
            case .unsupportedVersion: return "unsupportedVersion"
            case .reservedFlagsSet: return "reservedFlagsSet"
            case .truncated: return "truncated"
            case .trailingData: return "trailingData"
            }
        }
        if e is LengthPaddingError { return "paddingMalformed" }
        if let m = e as? MessageBodyError {
            switch m {
            case .empty: return "empty"
            case .unknownKind: return "unknownKind"
            case .malformedPairingCode: return "malformedPairingCode"
            case .malformedAudio: return "malformedAudio"
            }
        }
        return "other:\(type(of: e))"
    }

    // --- gravação: um arquivo por input + a entrada do oráculo ------------------------------------
    private func recordSBX1(_ c: Corpus, _ cls: String, _ wire: Data) throws {
        let id = String(format: "%04d-%@", c.sbx1.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("sbx1/\(id).bin"))
        do {
            let p = try codec.decode(wire)
            c.sbx1.append(Entry(id: id, class: cls, result: "ok", fields: fields(p)))
        } catch {
            c.sbx1.append(Entry(id: id, class: cls, result: "err", error: name(error)))
        }
    }
    private func recordPlain(_ c: Corpus, _ cls: String, _ bytes: Data, quantum: Bool) throws {
        let id = String(format: "%04d-%@", c.plain.count, cls)
        try bytes.write(to: c.dir.appendingPathComponent("plain/\(id).bin"))
        do {
            var d = bytes
            if quantum { try LengthPadding.unpad(&d) }
            let decoded = try MessageBodyCodec.decode(d)
            let (kind, body) = (decoded.kind, decoded.body)
            let hasAudio = decoded.audio != nil || decoded.audioDiscarded != nil   // K9b: o 0x0C/0x0D com o áudio recusado segue sendo o kind de áudio
            var fl: [String: JSONValue] = ["kind": .int(Int(MessageBodyCodec.wireKind(kind, decoded.copy, hasAudio: hasAudio))),
                                           "copy": .string(copyName(decoded.copy)), "body": .string(hex(body))]
            if let a = decoded.audio { fl["audio"] = .string(hex(a)) }   // spec-audio-compor §16.3.1: o 0x0C/0x0D
            if let r = decoded.audioDiscarded { fl["audioDiscarded"] = .string(r.rule) }   // §16.3.2 (R-5a): o texto abre, a regra sobe
            c.plain.append(Entry(id: id, class: cls, quantum: quantum, result: "ok", fields: fl))
        } catch {
            c.plain.append(Entry(id: id, class: cls, quantum: quantum, result: "err", error: name(error)))
        }
    }
    private func recordB64(_ c: Corpus, _ cls: String, _ text: String) throws {
        let id = String(format: "%04d-%@", c.b64url.count, cls)
        try text.write(to: c.dir.appendingPathComponent("b64url/\(id).txt"), atomically: true, encoding: .utf8)
        if let d = Data(base64URLEncoded: text) {
            c.b64url.append(Entry(id: id, class: cls, result: "ok", fields: ["bytes": .string(hex(d))]))
        } else {
            c.b64url.append(Entry(id: id, class: cls, result: "err", error: "invalidBase64URL"))
        }
    }

    private func sessionErrorName(_ err: SessionEnvelopeError) -> String {
        switch err {
        case .badMagic: "badMagic"
        case .short: "short"
        case .badLength: "badLength"
        case .trailingBytes: "trailingBytes"
        case .formMismatch: "formMismatch"
        }
    }

    private func cryptoMode(_ mode: String) -> CryptoMode {
        mode == "quantum" ? .quantum : (mode == "classic" ? .classic : .compact)
    }

    /// O wire (§19.18.1): a camada de fora, decodificada pelo modo.
    private func recordSession(_ c: Corpus, _ cls: String, _ wire: Data, mode: String) throws {
        let id = String(format: "%04d-%@", c.session.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("session/\(id).bin"))
        do {
            let w = try SessionOuterCodec().decode(wire, mode: cryptoMode(mode))
            let fl: [String: JSONValue] = ["label": .string(hex(w.label)), "filler": .string(hex(w.filler)),
                                           "encE": .string(hex(w.encE)), "ctE": .string(hex(w.ctE))]
            c.session.append(Entry(id: id, class: cls, result: "ok", mode: mode, fields: fl))
        } catch let err as SessionEnvelopeError {
            c.session.append(Entry(id: id, class: cls, result: "err", mode: mode, error: sessionErrorName(err)))
        }
    }

    /// O corpo interno (§19.18.1): o plaintext da camada de fora, decodificado pela forma e pelo modo.
    private func recordSessionBody(_ c: Corpus, _ cls: String, _ body: Data, form: String, mode: String) throws {
        let id = String(format: "%04d-%@", c.sessionBody.count, cls)
        try body.write(to: c.dir.appendingPathComponent("sessionbody/\(id).bin"))
        let f: SessionForm = form == "chain" ? .chain : (form == "round" ? .round : .opening)
        do {
            let e = try SessionEnvelopeCodec().decodeBody(body, label: Data(count: 8), filler: Data(count: 2), as: f,
                                                          mode: cryptoMode(mode))
            var fl: [String: JSONValue] = ["ct": .string(hex(e.ciphertext))]
            if let x = e.ekNew { fl["ekNew"] = .string(hex(x)) }
            if let x = e.enc { fl["enc"] = .string(hex(x)) }
            if let x = e.ekInitial { fl["ekInitial"] = .string(hex(x)) }
            c.sessionBody.append(Entry(id: id, class: cls, result: "ok", form: form, mode: mode, fields: fl))
        } catch let err as SessionEnvelopeError {
            c.sessionBody.append(Entry(id: id, class: cls, result: "err", form: form, mode: mode, error: sessionErrorName(err)))
        }
    }


    // --- o texto em claro mais interno da sessão (§19.3, §19.17.1): o corpo depois do AEAD e o plaintext do início -------------
    private func plainErrorName(_ e: Error) -> String {
        if let b = e as? SessionBodyError {
            switch b {
            case .empty: return "empty"
            case .unknownKind: return "unknownKind"
            case .shortLP: return "shortLP"
            case .trailingBytes: return "trailingBytes"
            case .malformedAudio: return "malformedAudio"
            }
        }
        if let s = e as? SessionStartPlaintextError {
            switch s {
            case .shortLP: return "shortLP"
            case .badSignature: return "badSignature"
            case .badHash: return "badHash"
            }
        }
        return "other:\(type(of: e))"
    }

    private func recordSessionPlain(_ c: Corpus, _ cls: String, _ plain: Data) throws {
        let id = String(format: "%04d-%@", c.sessionPlain.count, cls)
        try plain.write(to: c.dir.appendingPathComponent("sessionplain/\(id).bin"))
        do {
            let b = try SessionBodyCodec.decode(plain)
            var fl: [String: JSONValue] = ["kind": .int(Int(SessionBodyCodec.wireKind(b.kind, b.copy, hasAudio: b.audio != nil || b.audioDiscarded != nil))),
                                           "copy": .string(copyName(b.copy)), "text": .string(hex(b.text))]
            if let x = b.repostedOpening { fl["reposted"] = .string(hex(x)) }
            if let x = b.certObject { fl["cert"] = .string(hex(x)) }
            if let x = b.audio { fl["audio"] = .string(hex(x)) }   // spec-audio-compor §16.3.1: o 0x0E/0x0F
            if let r = b.audioDiscarded { fl["audioDiscarded"] = .string(r.rule) }   // §16.3.2 (R-5a): o texto abre, a regra sobe
            c.sessionPlain.append(Entry(id: id, class: cls, result: "ok", fields: fl))
        } catch let err as SessionBodyError {
            c.sessionPlain.append(Entry(id: id, class: cls, result: "err", error: plainErrorName(err)))
        }
    }

    private func recordStartPlain(_ c: Corpus, _ cls: String, _ plain: Data, mode: String) throws {
        let id = String(format: "%04d-%@", c.startPlain.count, cls)
        try plain.write(to: c.dir.appendingPathComponent("startplain/\(id).bin"))
        do {
            let s = try SessionStartPlaintext.decode(plain, mode: cryptoMode(mode))
            var fl: [String: JSONValue] = ["sig": .string(hex(s.signature)), "body": .string(hex(s.body))]
            if let h = s.signedBodyHash { fl["hash"] = .string(hex(h)) }
            c.startPlain.append(Entry(id: id, class: cls, result: "ok", mode: mode, fields: fl))
        } catch let err as SessionStartPlaintextError {
            c.startPlain.append(Entry(id: id, class: cls, result: "err", mode: mode, error: plainErrorName(err)))
        }
    }

    /// Os dois formatos: válidos (os dois kinds, os anexos presentes e ausentes; o h presente e ausente, nos 3 modos), as mutações de
    /// cada válido, e uma classe por regra — bem formado em tudo menos numa —, para o corpus discriminar cada recusa.
    private func generateSessionPlain(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        for sub in ["sessionplain", "startplain"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        func rand(_ n: Int, _ rng: inout SplitMix64) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }
        func lp(_ d: Data) -> Data { BE.u32(UInt32(d.count)) + d }
        var bodies: [Data] = []
        // os pares (kind, política) que o codec emite (§61): o `.keyShare` só com `.blocked` (o byte é o mesmo com qualquer política, e o roundtrip
        // abaixo reprovaria o `(.keyShare, .allowed)`); o primeiro par segue o `.attachment` bloqueado, que o `bodies[0]` e o `bodies[5]` supõem
        let bodyPairs: [(SessionBodyKind, CopyPolicy)] = [(.attachment, .blocked), (.attachment, .allowed), (.keyShare, .blocked)]
        for (kind, copy) in bodyPairs {
            for textSize in [0, 1, 40, 300] {
                for repostedSize in [0, 36, 1220] {
                    for certSize in [0, 40] {
                        let body = SessionBody(kind: kind, copy: copy, text: rand(textSize, &rng),
                                               repostedOpening: repostedSize == 0 ? nil : rand(repostedSize, &rng),
                                               certObject: certSize == 0 ? nil : rand(certSize, &rng))
                        let wire = SessionBodyCodec.encode(body)
                        #expect(try SessionBodyCodec.decode(wire) == body)   // o oráculo dos válidos é o roundtrip
                        bodies.append(wire)
                        try recordSessionPlain(c, "valid", wire)
                    }
                }
            }
        }
        for wire in bodies { try mutate(wire, rng: &rng) { try recordSessionPlain(c, $0, $1) } }
        let empties = lp(Data()) + lp(Data()) + lp(Data())
        try recordSessionPlain(c, "empty", Data())
        // todo byte fora da tabela da sessão {0x03, 0x04, 0x06, 0x0A, 0x0B} (os 251): o 0x07 e os kinds do regime de época (0x01, 0x02, 0x05, 0x08, 0x09) entre eles; o veredito
        // sai do decoder, em `recordSessionPlain`
        for k in UInt8.min...UInt8.max where ![0x03, 0x04, 0x06, 0x0A, 0x0B].contains(k) { try recordSessionPlain(c, "kind", Data([k]) + empties) }
        for present in 0..<3 { try recordSessionPlain(c, "lp-missing", Data([0x03]) + Data(empties.prefix(4 * present))) }
        for at in 0..<3 {
            var parts = [lp(rand(5, &rng)), lp(rand(5, &rng)), lp(rand(5, &rng))]
            parts[at] = BE.u32(1000) + rand(5, &rng)
            try recordSessionPlain(c, "lp-over", Data([0x03]) + parts.reduce(Data(), +))
        }
        try recordSessionPlain(c, "trailing-one", bodies[0] + Data([0x00]))
        for mode in ["quantum", "classic", "compact"] {
            let nsig = SessionEnvelopeCodec.sizes(mode: cryptoMode(mode)).sig
            var starts: [Data] = []
            for hashed in [false, true] {
                for body in [bodies[0], bodies[5], Data()] {
                    let start = SessionStartPlaintext.encode(signature: rand(nsig, &rng), signedBodyHash: hashed ? rand(32, &rng) : nil,
                                                             body: body)
                    starts.append(start)
                    try recordStartPlain(c, "valid", start, mode: mode)
                }
            }
            for start in starts { try mutate(start, rng: &rng) { try recordStartPlain(c, $0, $1, mode: mode) } }
            for delta in [-1, 1] { try recordStartPlain(c, "sig-size", lp(rand(nsig + delta, &rng)) + lp(Data()) + bodies[0], mode: mode) }
            for n in [1, 16, 31, 33] { try recordStartPlain(c, "hash-size", lp(rand(nsig, &rng)) + lp(rand(n, &rng)) + bodies[0], mode: mode) }
            try recordStartPlain(c, "lp-over", BE.u32(UInt32(nsig + 10)) + rand(nsig, &rng), mode: mode)
            try recordStartPlain(c, "empty", Data(), mode: mode)
        }
    }

    // --- o gerador -------------------------------------------------------------------------------
    private func payload(version: UInt8, ctSize: Int, rng: inout SplitMix64) throws -> Payload {
        let s = SBX1Codec.sizes(version: version)!
        func bytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }
        return try Payload(version: version, flags: 0x00,
                       recipientEpoch: UInt32.random(in: 0...1000, using: &rng),
                       encapsulated: bytes(s.enc), ciphertext: bytes(ctSize),
                       hardwareEnvelope: s.encSEP.map { bytes($0) })
    }

    @Test("gera corpus + oráculo (SBX1 · plaintext · base64url · sessão · SBXB · frame do QR · SBXK · SBXV · SBXG · SBXT · o texto em claro mais interno da sessão) — determinístico, seed fixa",
          .enabled(if: outputDir != nil))
    func generate() throws {
        let dir = URL(fileURLWithPath: Self.outputDir!)
        for sub in ["sbx1", "plain", "b64url"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        let c = Corpus(dir: dir)
        var rng = SplitMix64(state: 0xD1FF_0001)
        func rand(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }

        // ===== SBX1: válidos (4 versions × 3 sorteios × tamanhos de ct) — e ASSERÇÃO de roundtrip. TASK-130: o anexo saiu do fio (vai
        // dentro do cifrado); os 3 sorteios por forma mantêm o volume de antes (eram 3 variantes de anexo)
        var valids: [Data] = []
        for version: UInt8 in [0x01, 0x02, 0x03, 0x04] {
            for _ in 0..<3 {
                for ctSize in [0, 1, 2, 17, 272, 1000] {
                    let p = try payload(version: version, ctSize: ctSize, rng: &rng)
                    let w = codec.encode(p)
                    #expect(try codec.decode(w) == p)       // o oráculo dos válidos é o roundtrip
                    valids.append(w)
                    try recordSBX1(c, "valid", w)
                }
            }
        }
        // ===== SBX1: mutações determinísticas de cada válido
        for w in valids {
            for _ in 0..<3 {                                   // bit-flip de 1 bit
                var m = w; let i = Int.random(in: 0..<m.count, using: &rng)
                m[i] ^= UInt8(1 << Int.random(in: 0...7, using: &rng)); try recordSBX1(c, "bitflip", m)
            }
            for _ in 0..<2 {                                   // truncamento
                try recordSBX1(c, "truncate", w.prefix(Int.random(in: 0..<w.count, using: &rng)))
            }
            try recordSBX1(c, "trailing", w + rand(Int.random(in: 1...3, using: &rng)))
            var v = w; v[4] = UInt8.random(in: 0x00...0x06, using: &rng); try recordSBX1(c, "version", v)
            var f = w; f[5] |= UInt8(1 << Int.random(in: 0...7, using: &rng)); try recordSBX1(c, "flags", f)   // TASK-130: o bit0 também é reservado
            var g = w; g[Int.random(in: 0..<4, using: &rng)] ^= 0xFF; try recordSBX1(c, "magic", g)
            // ctLength adulterado (posição = o cabeçalho de 10 B + enc [+ enc_sep])
            let s = SBX1Codec.sizes(version: w[4])!
            let pos = SBX1Codec.aad(version: w[4], flags: 0, recipientEpoch: 0).count + s.enc + (s.encSEP ?? 0)
            var l = w
            let delta = [1, -1, 100, 0x7FFF_FFFF][Int.random(in: 0...3, using: &rng)]
            let cur = Int(UInt32(bigEndian: l.subdata(in: pos..<pos + 4).withUnsafeBytes { $0.load(as: UInt32.self) }))
            let nv = UInt32(clamping: max(0, cur + delta)).bigEndian
            l.replaceSubrange(pos..<pos + 4, with: withUnsafeBytes(of: nv) { Data($0) })
            try recordSBX1(c, "ctlen", l)
        }
        for _ in 0..<100 { try recordSBX1(c, "random", rand(Int.random(in: 0...64, using: &rng))) }

        // ===== plaintext: kind‖body, com padding H10 no Quantum; e mutações
        // os pares (kind, política) que o codec emite (§61): o `.keyShare` só com `.blocked` (o byte é o mesmo com qualquer política)
        let plainPairs: [(MessagePayloadKind, CopyPolicy)] = [(.text, .blocked), (.text, .allowed), (.keyShare, .blocked)]
        for (kind, copy) in plainPairs {
            for n in [0, 1, 3, 255, 256, 300, 5000] {
                let body = rand(n)
                var q = MessageBodyCodec.encode(kind: kind, copy: copy, body: body); LengthPadding.pad(&q)
                try recordPlain(c, "valid-quantum", q, quantum: true)
                try recordPlain(c, "valid-compact", MessageBodyCodec.encode(kind: kind, copy: copy, body: body), quantum: false)
                var noDelim = q; noDelim[1 + n] = 0x00; try recordPlain(c, "nodelim", noDelim, quantum: true)   // some o 0x80
                try recordPlain(c, "truncate", q.prefix(Int.random(in: 0..<q.count, using: &rng)), quantum: true)
                try recordPlain(c, "unpadded-as-quantum", MessageBodyCodec.encode(kind: kind, copy: copy, body: body), quantum: true)
            }
        }
        // todo byte fora da tabela do regime de época {0x01, 0x02, 0x05, 0x07, 0x08, 0x09} (os 250), sobre um Quantum válido com o enchimento preservado: os
        // kinds da sessão (0x03, 0x04, 0x06, 0x0A, 0x0B) entre eles. O nome da classe é literal e um só; o veredito sai do decoder, em `recordPlain`.
        var q0 = MessageBodyCodec.encode(kind: .text, copy: .blocked, body: rand(3)); LengthPadding.pad(&q0)
        for b in UInt8.min...UInt8.max where ![0x01, 0x02, 0x05, 0x07, 0x08, 0x09].contains(b) {
            var bk = q0; bk[0] = b; try recordPlain(c, "badkind", bk, quantum: true)
        }
        try recordPlain(c, "empty", Data(), quantum: true)
        try recordPlain(c, "empty", Data(), quantum: false)
        try recordPlain(c, "allzero", Data(repeating: 0x00, count: 256), quantum: true)
        try recordPlain(c, "onlydelim", Data([0x80]), quantum: true)

        // ===== base64url: o encoding final do wire (§7) — válidos, com padding, inválidos, não-canônicos
        for n in 0...40 { try recordB64(c, "valid", rand(n).base64URLEncodedString()) }
        for w in valids.prefix(8) { try recordB64(c, "valid", w.base64URLEncodedString()) }
        for n in 1...12 {
            let t = rand(n).base64URLEncodedString()
            try recordB64(c, "padded", t + String(repeating: "=", count: (4 - t.count % 4) % 4))
        }
        for bad in ["QUJD+", "QUJD/", "QU JD", "QUJD!", "Q=UJD", "Q", "QUJDQ", "====", "QUJD===", "\u{00E9}"] {
            try recordB64(c, "invalid", bad)
        }
        try recordB64(c, "noncanonical", "QR")     // 1 byte: "QQ" é canônico; "QR" carrega bits residuais
        try recordB64(c, "noncanonical", "QUJ")    // 2 bytes: "QUI" canônico; "QUJ" bits residuais
        try recordB64(c, "empty", "")

        // ===== session: 3 formas × 3 modos — válidos e mutados (§19.3)
        try generateSession(c, dir: dir, rng: &rng)

        // ===== bundle SBXB (§8): Software e Hardware, com e sem convite — válidos e mutados na moldura
        try generateBundle(c, dir: dir, rng: &rng)
        // ===== o frame do QR animado (§9): válidos e mutados no texto
        try generateQRFrame(c, dir: dir, rng: &rng)
        // ===== os contêineres simétricos: SBXK (§12), SBXV (§12.5), SBXG (§12.6)
        try generateContainers(c, dir: dir, rng: &rng)
        // ===== o estado de sessão SBXT (§19.14 e emendas)
        try generateSBXT(c, dir: dir, rng: &rng)
        try generateSessionPlain(c, dir: dir, rng: &rng)
        // ===== a revelação do código curto (SBXB kind 0x05, TASK-76, U2-F): no FIM do gerador e com `rng` PRÓPRIO, para o `rng` das classes de antes e a lista de SOFT não se moverem
        try generateReveal(c, dir: dir)
        // ===== o corpo 0x07 do código curto (TASK-76, 76.4.1), no FIM do gerador e com `rng` PRÓPRIO (o molde da revelação, acima): as classes do 0x07 não podem mover o `rng` das de antes nem a lista de SOFT.
        // O 0x07 tem classes próprias: o corpo da confirmação do código curto, 42 B de plaintext EXATOS e a SAS de 70 bits; o veredito sai do decoder, em `recordPlain`
        var pairingRng = SplitMix64(state: 0xD1FF_0007)
        func pairingBody(_ n: Int, high: UInt8 = 0) -> Data {
            var b = Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &pairingRng) })
            if n > 0 { b[0] = (b[0] & 0x3F) | high }
            return MessageBodyCodec.encode(kind: .pairingCode, copy: .blocked, body: b)
        }
        for _ in 0..<3 {
            var q = pairingBody(41); LengthPadding.pad(&q)
            try recordPlain(c, "pairingcode-ok-quantum", q, quantum: true)
            try recordPlain(c, "pairingcode-ok", pairingBody(41), quantum: false)
            try recordPlain(c, "pairingcode-short", pairingBody(40), quantum: false)
            try recordPlain(c, "pairingcode-long", pairingBody(42), quantum: false)
            try recordPlain(c, "pairingcode-sasbits", pairingBody(41, high: [0x40, 0x80, 0xC0].randomElement(using: &pairingRng)!), quantum: false)
        }

        // ===== o áudio (spec-audio-compor §16.3.1 e §16.3.2, K2/K9b): o 0x0C/0x0D de época e o 0x0E/0x0F de sessão, no FIM do gerador e com `rng`
        // PRÓPRIO (o molde do 0x07, acima). Válidos (o áudio selado do `SealedAudioFixture`, do menor ao de 4 000 B; texto+áudio e só áudio, as duas
        // políticas; na época, também com o enchimento do Quantum); o áudio que o `parse` recusa com a estrutura válida (o cookie trocado, 1 B, o
        // formato 0: o texto abre e a regra sobe, `audioDiscarded`); os kinds de antes (0x08–0x0B ⇒ `unknownKind`); e uma classe por recusa da
        // ESTRUTURA: o áudio vazio, a soma acima do teto, o byte depois do último `LP`, o `LP` incompleto. O veredito sai do decoder, em
        // `recordPlain`/`recordSessionPlain`.
        var audioRng = SplitMix64(state: 0xD1FF_0008)
        func audioBytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &audioRng) }) }
        func lpAudio(_ d: Data) -> Data { BE.u32(UInt32(d.count)) + d }
        let ceiling = PastedWireLimit.maxPlaintextUTF8Bytes, reserve = AudioClip.reservedTextBytes
        var cookieSwapped = SealedAudioFixture.clip(byteCount: 300)
        cookieSwapped[cookieSwapped.startIndex + 13] ^= 0xFF
        for copy in [CopyPolicy.blocked, .allowed] {
            for (textSize, audioSize) in [(0, SealedAudioFixture.minimumByteCount), (5, 300), (0, 4000)] {
                let clip = SealedAudioFixture.clip(byteCount: audioSize, fill: UInt8.random(in: 0...255, using: &audioRng))
                let body = try MessageBody(kind: .text, copy: copy, body: audioBytes(textSize), audio: clip)
                var q = MessageBodyCodec.encode(body); LengthPadding.pad(&q)
                try recordPlain(c, "audio-ok-quantum", q, quantum: true)
                try recordPlain(c, "audio-ok", MessageBodyCodec.encode(body), quantum: false)
                let session = try SessionBody(kind: .attachment, copy: copy, text: audioBytes(textSize),
                                              repostedOpening: textSize == 0 ? nil : audioBytes(36), certObject: nil, audio: clip)
                try recordSessionPlain(c, "audio-ok", SessionBodyCodec.encode(session))
            }
            for rejected in [cookieSwapped, audioBytes(1), Data(count: 300)] {
                let body = try MessageBody(kind: .text, copy: copy, body: audioBytes(5), audio: rejected)
                try recordPlain(c, "audio-discarded", MessageBodyCodec.encode(body), quantum: false)
                let session = try SessionBody(kind: .attachment, copy: copy, text: audioBytes(5), repostedOpening: nil, certObject: nil, audio: rejected)
                try recordSessionPlain(c, "audio-discarded", SessionBodyCodec.encode(session))
            }
        }
        for old: UInt8 in [0x08, 0x09] {
            try recordPlain(c, "audio-oldkind", Data([old]) + lpAudio(audioBytes(5)) + lpAudio(SealedAudioFixture.clip(byteCount: 300)), quantum: false)
        }
        for old: UInt8 in [0x0A, 0x0B] {
            try recordSessionPlain(c, "audio-oldkind", Data([old]) + lpAudio(audioBytes(5)) + lpAudio(Data()) + lpAudio(Data())
                                   + lpAudio(SealedAudioFixture.clip(byteCount: 300)))
        }
        let kEpoch: UInt8 = 0x0C, kSession: UInt8 = 0x0E, three = lpAudio(Data()) + lpAudio(Data()) + lpAudio(Data())
        try recordPlain(c, "audio-empty", Data([kEpoch]) + lpAudio(audioBytes(5)) + lpAudio(Data()), quantum: false)
        try recordPlain(c, "audio-overlimit", Data([kEpoch]) + lpAudio(audioBytes(1)) + lpAudio(Data(count: ceiling)), quantum: false)
        try recordPlain(c, "audio-atlimit", Data([kEpoch]) + lpAudio(audioBytes(1)) + lpAudio(Data(count: ceiling - reserve)), quantum: false)
        // as bordas de D2 (§16.4): a soma no teto com o texto = R; o áudio 1 B dentro dos R do texto; o texto R + 1 com o áudio máximo
        try recordPlain(c, "audio-d2-sumlimit", Data([kEpoch]) + lpAudio(Data(count: reserve)) + lpAudio(Data(count: ceiling - reserve)), quantum: false)
        try recordPlain(c, "audio-d2-reserve", Data([kEpoch]) + lpAudio(Data()) + lpAudio(Data(count: ceiling - reserve + 1)), quantum: false)
        try recordPlain(c, "audio-d2-text", Data([kEpoch]) + lpAudio(Data(count: reserve + 1)) + lpAudio(Data(count: ceiling - reserve)), quantum: false)
        try recordPlain(c, "audio-trailing", Data([kEpoch]) + lpAudio(Data()) + lpAudio(audioBytes(3)) + Data([0]), quantum: false)
        try recordPlain(c, "audio-shortlp", Data([kEpoch]) + lpAudio(Data()) + BE.u32(9) + audioBytes(3), quantum: false)
        try recordSessionPlain(c, "audio-empty", Data([kSession]) + lpAudio(audioBytes(5)) + lpAudio(Data()) + lpAudio(Data()) + lpAudio(Data()))
        try recordSessionPlain(c, "audio-overlimit", Data([kSession]) + lpAudio(audioBytes(1)) + lpAudio(Data()) + lpAudio(Data()) + lpAudio(Data(count: ceiling)))
        try recordSessionPlain(c, "audio-atlimit", Data([kSession]) + lpAudio(audioBytes(1)) + lpAudio(Data()) + lpAudio(Data()) + lpAudio(Data(count: ceiling - reserve)))
        let noAttachments = lpAudio(Data()) + lpAudio(Data())   // o `LP(abertura_reposta) ‖ LP(cert_object)` vazios
        try recordSessionPlain(c, "audio-d2-sumlimit", Data([kSession]) + lpAudio(Data(count: reserve)) + noAttachments + lpAudio(Data(count: ceiling - reserve)))
        try recordSessionPlain(c, "audio-d2-reserve", Data([kSession]) + lpAudio(Data()) + noAttachments + lpAudio(Data(count: ceiling - reserve + 1)))
        try recordSessionPlain(c, "audio-d2-text", Data([kSession]) + lpAudio(Data(count: reserve + 1)) + noAttachments + lpAudio(Data(count: ceiling - reserve)))
        try recordSessionPlain(c, "audio-trailing", Data([kSession]) + three + lpAudio(audioBytes(3)) + Data([0]))
        try recordSessionPlain(c, "audio-shortlp", Data([kSession]) + three + BE.u32(9) + audioBytes(3))

        // ===== manifestos (chaves ordenadas → determinístico)
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys]
        try enc.encode(c.sbx1).write(to: dir.appendingPathComponent("sbx1.json"))
        try enc.encode(c.plain).write(to: dir.appendingPathComponent("plain.json"))
        try enc.encode(c.b64url).write(to: dir.appendingPathComponent("b64url.json"))
        #expect(c.sbx1.count > 600)
        #expect(c.plain.count > 80)
        #expect(c.b64url.count > 60)
        try enc.encode(c.session).write(to: dir.appendingPathComponent("session.json"))
        try enc.encode(c.sessionBody).write(to: dir.appendingPathComponent("sessionbody.json"))
        #expect(c.session.count >= 300)
        #expect(c.sessionBody.count >= 300)
        try enc.encode(c.bundle).write(to: dir.appendingPathComponent("bundle.json"))
        #expect(c.bundle.count >= 300)
        try enc.encode(c.qrframe).write(to: dir.appendingPathComponent("qrframe.json"))
        #expect(c.qrframe.count >= 500)
        try enc.encode(c.sbxk).write(to: dir.appendingPathComponent("sbxk.json"))
        try enc.encode(c.sbxv).write(to: dir.appendingPathComponent("sbxv.json"))
        try enc.encode(c.sbxg).write(to: dir.appendingPathComponent("sbxg.json"))
        #expect(c.sbxk.count >= 200)
        #expect(c.sbxv.count >= 200)
        #expect(c.sbxg.count >= 200)
        try enc.encode(c.sbxt).write(to: dir.appendingPathComponent("sbxt.json"))
        #expect(c.sbxt.count >= 200)
        try enc.encode(c.sessionPlain).write(to: dir.appendingPathComponent("sessionplain.json"))
        try enc.encode(c.startPlain).write(to: dir.appendingPathComponent("startplain.json"))
        try enc.encode(c.reveal).write(to: dir.appendingPathComponent("reveal.json"))
        #expect(c.reveal.count >= 60)
        #expect(c.sessionPlain.count >= 300)
        #expect(c.startPlain.count >= 150)
    }

    /// As mutações determinísticas de cada válido — 3 bitflips, 2 truncamentos, 1 trailing — pelo `record` da camada.
    private func mutate(_ valid: Data, rng: inout SplitMix64, _ record: (String, Data) throws -> Void) rethrows {
        for _ in 0..<3 {                                   // bit-flip de 1 bit
            var m = valid; let i = Int.random(in: 0..<m.count, using: &rng)
            m[i] ^= UInt8(1 << Int.random(in: 0...7, using: &rng))
            try record("bitflip", m)
        }
        for _ in 0..<2 {                                   // truncamento
            try record("truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng)))
        }
        var trailing = valid
        for _ in 0..<Int.random(in: 1...3, using: &rng) { trailing.append(UInt8.random(in: 0...255, using: &rng)) }
        try record("trailing", trailing)
    }

    /// Gera o corpus das duas camadas (§19.18.1): o wire de fora nos 3 modos e o corpo interno nas 3 formas × 3 modos —
    /// válidos, mutados e aleatórios.
    private func generateSession(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        for sub in ["session", "sessionbody"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        func rand(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }

        // o wire de fora: 50 por modo, o ctE do tamanho de um corpo interno selado (corpo + tag)
        var outers: [(wire: Data, mode: String)] = []
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            for _ in 0..<50 {
                let w = SessionOuterWire(label: rand(8), filler: rand(2), encE: rand(SessionOuterCodec.encSize(mode: mode)),
                                         ctE: rand(Int.random(in: 20...2_600, using: &rng)))
                outers.append((try SessionOuterCodec().encode(w, mode: mode), String(describing: mode)))
            }
        }
        for (w, mode) in outers { try recordSession(c, "valid", w, mode: mode) }
        for (w, mode) in outers { try mutate(w, rng: &rng) { try recordSession(c, $0, $1, mode: mode) } }
        // o wire de UMA camada (cabeçalho ‖ corpo de cadeia), o formato anterior: nunca é wire vigente
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            for _ in 0..<10 {
                let env = try SessionEnvelope(form: .chain, label: rand(8), filler: rand(2), ekNew: nil, enc: nil, ekInitial: nil,
                                          ciphertext: rand(Int.random(in: 16...64, using: &rng)))
                try recordSession(c, "singlelayer", SessionOuterLayer.header(label: env.label, filler: env.filler)
                                  + (try SessionEnvelopeCodec().encodeBody(env, mode: mode)), mode: String(describing: mode))
            }
        }
        for _ in 0..<50 {
            try recordSession(c, "random", rand(Int.random(in: 0...64, using: &rng)), mode: "compact")
        }

        // o corpo interno: 3 formas × 3 modos, 30 cada
        var bodies: [(body: Data, form: String, mode: String)] = []
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            for form: SessionForm in [.chain, .round, .opening] {
                for _ in 0..<30 {
                    let enc = form == .chain ? nil : rand(s.enc)
                    let env = try SessionEnvelope(form: form, label: rand(8), filler: rand(2),
                                              ekNew: form == .round ? rand(s.ek) : nil, enc: enc,
                                              ekInitial: form == .opening ? rand(s.ek) : nil,
                                              ciphertext: rand(Int.random(in: 16...64, using: &rng)))
                    bodies.append((try SessionEnvelopeCodec().encodeBody(env, mode: mode), String(describing: form),
                                   String(describing: mode)))
                }
            }
        }
        for (b, form, mode) in bodies { try recordSessionBody(c, "valid", b, form: form, mode: mode) }
        for (b, form, mode) in bodies { try mutate(b, rng: &rng) { try recordSessionBody(c, $0, $1, form: form, mode: mode) } }
        for _ in 0..<50 {
            try recordSessionBody(c, "random", rand(Int.random(in: 0...64, using: &rng)), form: "chain", mode: "classic")
        }
    }

    // --- o bundle SBXB (§8) --------------------------------------------------------------------------

    private func bundleErrorName(_ e: BundleDecodeError) -> String {
        switch e {
        case .badMagic: "badMagic"
        case .unsupportedVersion: "unsupportedVersion"
        case .unexpectedKind: "unexpectedKind"
        case .truncated: "truncated"
        case .trailingData: "trailingData"
        case .unknownTypeTag: "unknownTypeTag"
        case .tagsOutOfOrder: "tagsOutOfOrder"
        case .inconsistentKeyCount: "inconsistentKeyCount"
        case .nameTooLong: "nameTooLong"
        case .invalidName: "invalidName"
        case .invalidHardwareMode: "invalidHardwareMode"
        case .invalidRootLength: "invalidRootLength"
        case .missingRequiredKey: "missingRequiredKey"
        case .invalidPublicKey: "invalidPublicKey"
        case .invalidInvite: "invalidInvite"
        case .zeroInviteID: "zeroInviteID"
        }
    }

    /// Os campos que o decode do Swift devolve, na forma do decoder Go (`internal/sbx/bundle.go`): as chaves em hex pelo tag, os
    /// inteiros de 64 bits em hex de 8 bytes, o nome pelos bytes UTF-8, e a seção do convite com cada abertura como modo ‖ série ‖ pub.
    private func bundleFields(_ b: KeyBundle) -> [String: JSONValue] {
        var f: [String: JSONValue] = [
            "kind": .int(b.invite == nil ? 1 : (b.invite?.commitment == nil ? 3 : 4)), "certEpoch": .int(Int(b.certEpoch)),
            "notAfter": .string(hex(BE.u64(b.notAfter))),
            "p256": .string(hex(b.kemClassic.compressedRepresentation)), "x25519": .string(hex(b.kemCompact.rawRepresentation)),
            "xwing": .string(hex(b.kemQuantum.rawRepresentation)), "ed25519": .string(hex(b.signClassic.rawRepresentation)),
            "mldsa": .string(hex(b.signQuantum.rawRepresentation)),
            "root": .string(hex(b.identityRoot.mldsa.rawRepresentation + b.identityRoot.ed25519.rawRepresentation)),
            "cert": .string(hex(b.certificate)), "name": .string(hex(Data(b.name.utf8))),
            "hardwareMode": .int(b.hardwareMode == .hardware ? 1 : 2)]
        if let k = b.kemQuantumHW { f["kemHW"] = .string(hex(k.rawRepresentation)) }
        if let inv = b.invite {
            var aberturas = Data()
            for o in inv.openings { aberturas += Data([o.key.modeTag]) + BE.u32(o.series) + o.key.rawRepresentation }
            f["conviteID"] = .string(hex(inv.id))
            f["conviteNotAfter"] = .string(hex(BE.u64(inv.notAfter)))
            f["usedConviteID"] = .string(hex(inv.usedInviteID))
            if let commitment = inv.commitment { f["commitment"] = .string(hex(commitment)) }
            f["aberturas"] = .string(hex(aberturas))
            f["conviteSig"] = .string(hex(inv.signature))
        }
        return f
    }

    private func recordBundle(_ c: Corpus, _ cls: String, _ wire: Data) throws {
        let id = String(format: "%04d-%@", c.bundle.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("bundle/\(id).bin"))
        do {
            let b = try CanonicalBundleSerializer().decode(wire)
            c.bundle.append(Entry(id: id, class: cls, result: "ok", fields: bundleFields(b)))
        } catch let err as BundleDecodeError {
            c.bundle.append(Entry(id: id, class: cls, result: "err", error: bundleErrorName(err)))
        } catch {
            // um erro fora do tipo do decode é achado por si só: vai ao manifesto com o nome do tipo, e o Go nunca o dá (SOFT visível)
            c.bundle.append(Entry(id: id, class: cls, result: "err", error: "other:\(type(of: error))"))
        }
    }

    /// Os lugares da moldura de um SBXB válido, pelo layout do §8 — as mutações mexem só neles, nunca nos bytes das chaves (a
    /// validade de cada ponto é do CryptoKit, fora do escopo do decoder Go, como no SBX1).
    private struct BundleLayout {
        var keyEntries: [Int] = []   // o offset do tag de cada chave
        var certLenAt = 0, certAt = 0, certLen = 0, nameLenAt = 0, nameAt = 0, nameLen = 0, hwModeAt = 0
        var invite: (idAt: Int, countAt: Int, records: [Int], sigLenAt: Int)?
    }

    private func bundleLayout(hardware: Bool, invite: Bool, commitment: Bool = false, nameLen: Int, certLen: Int) -> BundleLayout {
        let keySizes: [(UInt8, Int)] = [(1, 33), (2, 32), (3, 1216), (4, 32), (5, 1952)] + (hardware ? [(6, 1184)] : []) + [(7, 1984)]
        var l = BundleLayout()
        var p = 19                                    // magic 4 + versão 1 + kind 1 + certEpoch 4 + notAfter 8 + keyCount 1
        for (_, size) in keySizes { l.keyEntries.append(p); p += 3 + size }
        l.certLenAt = p; l.certAt = p + 2; l.certLen = certLen; p += 2 + certLen
        l.nameLenAt = p; l.nameAt = p + 1; l.nameLen = nameLen; p += 1 + nameLen
        l.hwModeAt = p; p += 1
        if invite {
            let idAt = p
            p += 16 + 8 + 16 + (commitment ? 32 : 0)   // o compromisso do kind 0x04 vem logo depois do usedInviteID
            let countAt = p; p += 1
            var records: [Int] = []
            for size in [33, 33, 32, 32, 1216, 1216] { records.append(p); p += 1 + 4 + 2 + size }
            l.invite = (idAt, countAt, records, p)
        }
        return l
    }

    private func seededBytes(_ n: Int, _ rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    /// Um bundle válido com chaves derivadas da semente (o corpus é regenerável byte a byte): cada chave pelo `seedRepresentation`
    /// ou `rawRepresentation` do CryptoKit, o cert e a assinatura do convite como bytes (o decode não os confere; a cadeia do import,
    /// sim — §8).
    private func seededBundle(hardware: Bool, invite: Bool, commitment: Bool = false, name: String, rng: inout SplitMix64) throws -> KeyBundle {
        func p256() -> P256.KeyAgreement.PublicKey {
            while true {   // o escalar fora de [1, n−1] é recusado pelo CryptoKit: outra semente
                if let k = try? P256.KeyAgreement.PrivateKey(rawRepresentation: seededBytes(32, &rng)) { return k.publicKey }
            }
        }
        func x25519() throws -> Curve25519.KeyAgreement.PublicKey {
            try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seededBytes(32, &rng)).publicKey
        }
        func xwing() throws -> XWingMLKEM768X25519.PublicKey {
            try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seededBytes(32, &rng), publicKey: nil).publicKey
        }
        func ed25519() throws -> Curve25519.Signing.PublicKey {
            try Curve25519.Signing.PrivateKey(rawRepresentation: seededBytes(32, &rng)).publicKey
        }
        func mldsa() throws -> MLDSA65.PublicKey {
            try MLDSA65.PrivateKey(seedRepresentation: seededBytes(32, &rng), publicKey: nil).publicKey
        }
        var inv: Invite?
        if invite {
            let openings = [
                InviteOpening(key: .classic(p256()), series: 1), InviteOpening(key: .classic(p256()), series: 2),
                InviteOpening(key: .compact(try x25519()), series: 1), InviteOpening(key: .compact(try x25519()), series: 2),
                InviteOpening(key: .quantum(try xwing()), series: 1), InviteOpening(key: .quantum(try xwing()), series: 2),
            ]
            let used = Bool.random(using: &rng) ? Invite.noUsedInviteID : seededBytes(16, &rng)
            inv = try Invite(id: seededBytes(16, &rng), notAfter: UInt64.random(in: 0...UInt64.max, using: &rng),
                             usedInviteID: used, commitment: commitment ? seededBytes(32, &rng) : nil, openings: openings,
                             signature: seededBytes(Invite.signatureLength, &rng))
        }
        return try KeyBundle(
            kemClassic: p256(), kemCompact: try x25519(), kemQuantum: try xwing(), signClassic: try ed25519(),
            signQuantum: try mldsa(),
            kemQuantumHW: hardware ? try MLKEM768.PrivateKey(seedRepresentation: seededBytes(64, &rng), publicKey: nil).publicKey : nil,
            identityRoot: IdentityRootPublicKey(mldsa: try mldsa(), ed25519: try ed25519()),
            certificate: seededBytes(3373, &rng), name: name, hardwareMode: hardware ? .hardware : .software,
            certEpoch: UInt32.random(in: 0...UInt32.max, using: &rng), notAfter: UInt64.random(in: 0...UInt64.max, using: &rng),
            invite: inv)
    }

    /// As mutações da moldura de um SBXB válido, cada classe pelo lugar que ela toca (o `BundleLayout`).
    private func mutateBundle(_ valid: Data, _ l: BundleLayout, rng: inout SplitMix64,
                              _ record: (String, Data) throws -> Void) rethrows {
        func with(_ at: Int, _ v: UInt8) -> Data { var m = valid; m[at] = v; return m }
        func withU16(_ at: Int, _ v: UInt16) -> Data { var m = valid; m[at] = UInt8(v >> 8); m[at + 1] = UInt8(v & 0xFF); return m }
        func other(_ original: UInt8) -> UInt8 {
            var v = UInt8.random(in: 0...255, using: &rng)
            while v == original { v = UInt8.random(in: 0...255, using: &rng) }
            return v
        }
        for _ in 0..<2 { try record("truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng))) }
        var trailing = valid
        for _ in 0..<Int.random(in: 1...3, using: &rng) { trailing.append(UInt8.random(in: 0...255, using: &rng)) }
        try record("trailing", trailing)
        let m = Int.random(in: 0...3, using: &rng)
        try record("magic", with(m, other(valid[m])))
        try record("version", with(4, other(0x03)))
        // U2 (TASK-76): o 0x04 (convite com compromisso) e o 0x05 (revelação) deixaram de ser kinds desconhecidos nos dois decoders (o Go os lê desde
        // a unidade E; o 0x04 é classe ACEITA no fim de `generateBundle`): o 0x06 ocupa o lugar do 0x04 na classe.
        try record("kind", with(5, [0x00, 0x01, 0x02, 0x03, 0x06, 0xFF].filter { $0 != valid[5] }[Int.random(in: 0...4, using: &rng)]))
        try record("keycount", with(18, other(valid[18])))
        let k = l.keyEntries[Int.random(in: 0..<l.keyEntries.count, using: &rng)]
        try record("tag", with(k, other(valid[k])))
        let len = UInt16(valid[k + 1]) << 8 | UInt16(valid[k + 2])
        let lens = [len &- 1, len &+ 1, 0, UInt16.random(in: 0...UInt16.max, using: &rng)]
        try record("keylen", withU16(k + 1, lens[Int.random(in: 0...3, using: &rng)]))
        try record("certlen", withU16(l.certLenAt, UInt16.random(in: 0...UInt16(l.certLen + 64), using: &rng)))
        try record("certflip", with(l.certAt + Int.random(in: 0..<l.certLen, using: &rng), other(0)))   // estrutura intacta
        try record("namelen", with(l.nameLenAt, UInt8.random(in: 65...255, using: &rng)))
        if l.nameLen > 0 { try record("nameutf8", with(l.nameAt, 0xFF)) }
        try record("hwmode", with(l.hwModeAt, other(valid[l.hwModeAt])))
        if let inv = l.invite {
            try record("invcount", with(inv.countAt, other(0x06)))
            let r = inv.records[Int.random(in: 0..<inv.records.count, using: &rng)]
            try record("invmode", with(r, other(valid[r])))
            try record("invserie", with(r + 4, other(valid[r + 4])))   // o byte baixo da série (u32 BE)
            let pubLen = UInt16(valid[r + 5]) << 8 | UInt16(valid[r + 6])
            let pubLens = [pubLen &- 1, pubLen &+ 1, 1216, 33].filter { $0 != pubLen }
            try record("invpublen", withU16(r + 5, pubLens[Int.random(in: 0...2, using: &rng)]))
            try record("invsiglen", withU16(inv.sigLenAt, [3372, 3374, 0, 3309].randomElement(using: &rng)!))
            try record("invidflip", with(inv.idAt + Int.random(in: 0..<16, using: &rng), other(0)))   // estrutura intacta
        }
        // Bem-formadas em tudo menos numa regra: a mutação que quebra a moldura inteira não prova a regra (as duas implementações
        // recusam por outro motivo); estas, sim — o decoder que esquece a regra aceita, e o differential acusa HARD.
        func splice(_ r: Range<Int>, _ bytes: Data) -> Data { var m = valid; m.replaceSubrange(r, with: bytes); return m }
        try record("hwflip", with(l.hwModeAt, valid[l.hwModeAt] == 0x01 ? 0x02 : 0x01))
        let longName = Int.random(in: 65...100, using: &rng)
        try record("longname", splice(l.nameLenAt..<(l.nameAt + l.nameLen), Data([UInt8(longName)]) + Data(repeating: 0x61, count: longName)))
        // o nome com BOM inicial (K1-2, G4 r24): UTF-8 válido, mas o Foundation descarta o BOM ao ler e o re-encode deixa de ser o wire
        // lido — o Swift o recusa (`invalidName`), e o decoder do Go tem de recusar igual (4 bytes: EF BB BF 41).
        try record("bom-name", splice(l.nameLenAt..<(l.nameAt + l.nameLen), Data([4, 0xEF, 0xBB, 0xBF, 0x41])))
        if l.keyEntries.count == 6 {   // Software: a ML-DSA duas vezes, 7 chaves sem a kemHW, modo software — a contagem casa
            let e = l.keyEntries[4], size = 3 + 1952
            var m = valid
            m.insert(contentsOf: valid[e..<(e + size)], at: e + size)
            m[18] = 7
            try record("dupkey", m)
        }
        let ki = Int.random(in: 0..<(l.keyEntries.count - 1), using: &rng)   // uma chave de operação, com o comprimento que casa
        let kAt = l.keyEntries[ki], kLen = Int(UInt16(valid[kAt + 1]) << 8 | UInt16(valid[kAt + 2]))
        let newKLen = kLen + (Bool.random(using: &rng) ? 1 : -1)
        try record("keysize", splice((kAt + 1)..<(kAt + 3 + kLen), BE.u16(UInt16(newKLen)) + seededBytes(newKLen, &rng)))
        let rAt = l.keyEntries[l.keyEntries.count - 1]
        try record("rootsize", splice((rAt + 1)..<(rAt + 3 + 1984), BE.u16(1983) + valid[(rAt + 3)..<(rAt + 3 + 1983)]))
        if let inv = l.invite {
            let sigLen = Bool.random(using: &rng) ? 3372 : 3374
            try record("invsigsize", splice(inv.sigLenAt..<(inv.sigLenAt + 2 + 3373), BE.u16(UInt16(sigLen)) + seededBytes(sigLen, &rng)))
            var five = valid
            five.removeSubrange(inv.records[5]..<inv.sigLenAt)
            five[inv.countAt] = 5
            try record("invfive", five)
            let r1 = inv.records[1], r2 = inv.records[2], r3 = inv.records[3]
            try record("invorder", splice(r1..<r3, Data(valid[r2..<r3]) + Data(valid[r1..<r2])))
        }
    }

    /// Software e Hardware, com e sem convite, nomes vazio, ASCII, com acento e no limite de 64 bytes — válidos e mutados na moldura;
    /// e bytes aleatórios, com e sem o magic.
    private func generateBundle(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("bundle"), withIntermediateDirectories: true)
        let names = ["", "Ana", "José da Conceição", String(repeating: "ã", count: 32)]   // "ã" = 2 bytes: 64 bytes no limite
        for hardware in [false, true] {
            for invite in [false, true] {
                for name in names {
                    let b = try seededBundle(hardware: hardware, invite: invite, name: name, rng: &rng)
                    let wire = CanonicalBundleSerializer().canonicalData(b)
                    try recordBundle(c, "valid", wire)
                    let l = bundleLayout(hardware: hardware, invite: invite, nameLen: Data(name.utf8).count,
                                         certLen: b.certificate.count)
                    try mutateBundle(wire, l, rng: &rng) { try recordBundle(c, $0, $1) }
                }
            }
        }
        for _ in 0..<20 { try recordBundle(c, "random", seededBytes(Int.random(in: 0...64, using: &rng), &rng)) }
        for _ in 0..<20 { try recordBundle(c, "random-magic", Data("SBXB".utf8) + seededBytes(Int.random(in: 0...64, using: &rng), &rng)) }
        // U2 (TASK-76): o kind 0x04 (o convite com compromisso) como classe ACEITA, e o convite de id zero recusado (WR-8). No FIM e com um `rng`
        // PRÓPRIO: o `rng` das classes de antes (e a contagem da lista de SOFT) não se move.
        var rng04 = SplitMix64(state: 0x5EA1_B0C5_0004_0004)
        for hardware in [false, true] {
            let b = try seededBundle(hardware: hardware, invite: true, commitment: true, name: "Ana", rng: &rng04)
            let wire = CanonicalBundleSerializer().canonicalData(b)
            try recordBundle(c, "valid", wire)
            let l = bundleLayout(hardware: hardware, invite: true, commitment: true, nameLen: 3, certLen: b.certificate.count)
            var zero = wire
            zero.replaceSubrange(l.invite!.idAt..<(l.invite!.idAt + 16), with: Data(repeating: 0, count: 16))
            try recordBundle(c, "invzeroid", zero)
        }
    }

    // --- a revelação do código curto (kind 0x05, 76.5.2) ----------------------------------------------

    /// O nome do erro no manifesto: o MESMO nome do `DecodeReveal` Go (`PairingRevealError` e o oráculo Go dão os seis nomes iguais; nenhum mapeamento).
    private func revealErrorName(_ e: PairingRevealError) -> String {
        switch e {
        case .truncated: "truncated"
        case .badMagic: "badMagic"
        case .unsupportedVersion: "unsupportedVersion"
        case .unexpectedKind: "unexpectedKind"
        case .badRBits: "badRBits"
        case .trailingData: "trailingData"
        }
    }

    private func recordReveal(_ c: Corpus, _ cls: String, _ wire: Data) throws {
        let id = String(format: "%04d-%@", c.reveal.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("reveal/\(id).bin"))
        do {
            let r = try CanonicalBundleSerializer().decodeReveal(wire)
            c.reveal.append(Entry(id: id, class: cls, result: "ok", fields: [
                "meuInviteID": .string(hex(r.meuInviteID)), "idDoOutro": .string(hex(r.idDoOutro)),
                "r": .string(hex(r.r)), "nonce": .string(hex(r.nonce)),
            ]))
        } catch let err as PairingRevealError {
            c.reveal.append(Entry(id: id, class: cls, result: "err", error: revealErrorName(err)))
        } catch {
            // um erro fora do tipo do decode é achado por si só: vai ao manifesto com o nome do tipo, e o Go nunca o dá (SOFT visível)
            c.reveal.append(Entry(id: id, class: cls, result: "err", error: "other:\(type(of: error))"))
        }
    }

    /// A revelação de 63 B: aceita (`valid`); curta (`short`): `R` bom em qualquer tamanho de 0 a 62 B, e `R` ruim em 46 B (o `R` ainda não foi lido por
    /// inteiro: `truncated`); com sobra de 1 a 8 B (`trailing`); e com `R` ruim (`badrbits`) em 63 B, de 47 a 62 B e com 64 B ou mais: o `R` ruim vem antes
    /// do tamanho (76.5.2, v2.11). `rng` PRÓPRIO: o `rng` das classes de antes não se move.
    private func generateReveal(_ c: Corpus, dir: URL) throws {
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("reveal"), withIntermediateDirectories: true)
        var rng = SplitMix64(state: 0x5EA1_B0C5_0005_0005)
        let rAt = 4 + 1 + 1 + 16 + 16   // o 1º byte de R: depois do magic, da versão, do kind e dos dois ids
        func goodWire() throws -> Data {
            var r = seededBytes(9, &rng)
            r[r.startIndex] &= 0x3F
            let reveal = try #require(PairingReveal(meuInviteID: seededBytes(16, &rng), idDoOutro: seededBytes(16, &rng), r: r, nonce: seededBytes(16, &rng)))
            return CanonicalBundleSerializer().encodeReveal(reveal)
        }
        for _ in 0..<12 { try recordReveal(c, "valid", try goodWire()) }
        let good = try goodWire()
        for n in 0...62 { try recordReveal(c, "short", good.prefix(n)) }
        for n in 1...8 { try recordReveal(c, "trailing", good + seededBytes(n, &rng)) }
        for bits: UInt8 in [0x40, 0x80, 0xC0] {
            var bad = good
            bad[rAt] |= bits
            try recordReveal(c, "badrbits", bad)
            for n in [47, 55, 62] { try recordReveal(c, "badrbits", bad.prefix(n)) }
            try recordReveal(c, "badrbits", bad + seededBytes(1, &rng))
            try recordReveal(c, "badrbits", bad + seededBytes(40, &rng))
            try recordReveal(c, "short", bad.prefix(46))
        }
    }

    // --- o frame do QR animado (§9) ------------------------------------------------------------------

    /// O oráculo: o `QRFrameFormat.decode` do kit (oportunista — `nil` para o que não é frame; por isso um nome de erro só).
    private func recordQRFrame(_ c: Corpus, _ cls: String, _ frame: Data) throws {
        let id = String(format: "%04d-%@", c.qrframe.count, cls)
        try frame.write(to: c.dir.appendingPathComponent("qrframe/\(id).bin"))
        if let f = QRFrameFormat.decode(frame) {
            c.qrframe.append(Entry(id: id, class: cls, result: "ok",
                                   fields: ["crc": .string(String(format: "%08x", f.crc)), "seq": .int(f.index),
                                            "total": .int(f.total), "payload": .string(hex(f.chunk))]))
        } else {
            c.qrframe.append(Entry(id: id, class: cls, result: "err", error: "invalid"))
        }
    }

    /// Frames válidos (sistemáticos e misturas, seq > N), e as mutações do texto: as que quebram a sintaxe e as bem-formadas em
    /// tudo menos numa regra da spec (o hex maiúsculo, o zero à esquerda, o seq ou o N fora de 1..999, o padding, o não canônico).
    private func generateQRFrame(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("qrframe"), withIntermediateDirectories: true)
        func ascii(_ s: String) -> Data { Data(s.utf8) }
        for _ in 0..<40 {
            let crc = UInt32.random(in: 0...UInt32.max, using: &rng)
            let total = Int.random(in: 1...999, using: &rng)
            let seq = Bool.random(using: &rng) ? Int.random(in: 1...total, using: &rng) : Int.random(in: 1...999, using: &rng)
            let chunk = seededBytes(Int.random(in: 1...300, using: &rng), &rng)
            let hexCRC = String(format: "%08x", crc), b64 = chunk.base64URLEncodedString()
            func frame(_ crcText: String = hexCRC, _ seqText: String? = nil, _ totalText: String? = nil, _ payload: String? = nil,
                       prefix: String = "SBXQ:") -> Data {
                ascii("\(prefix)\(crcText):\(seqText ?? String(seq))/\(totalText ?? String(total)):\(payload ?? b64)")
            }
            try recordQRFrame(c, "valid", QRFrameFormat.encode(.init(crc: crc, index: seq, total: total, chunk: chunk)))
            try recordQRFrame(c, "hexupper", frame(hexCRC.uppercased()))
            if seq < 100 { try recordQRFrame(c, "leadingzero", frame(hexCRC, "0\(seq)")) }
            try recordQRFrame(c, "seq0", frame(hexCRC, "0"))
            try recordQRFrame(c, "seq1000", frame(hexCRC, "1000"))
            try recordQRFrame(c, "total0", frame(hexCRC, nil, "0"))
            try recordQRFrame(c, "prefixcase", frame(prefix: "sbxq:"))
            try recordQRFrame(c, "crc7", frame(String(hexCRC.dropLast())))
            try recordQRFrame(c, "crc9", frame(hexCRC + "0"))
            try recordQRFrame(c, "sign", frame(hexCRC, "+\(seq)"))
            try recordQRFrame(c, "noslash", ascii("SBXQ:\(hexCRC):\(seq)\(total):\(b64)"))
            try recordQRFrame(c, "emptypayload", frame(hexCRC, nil, nil, ""))
            try recordQRFrame(c, "b64pad", frame(hexCRC, nil, nil, b64 + "="))
            var chars = Array(b64)
            chars[Int.random(in: 0..<chars.count, using: &rng)] = "+"
            try recordQRFrame(c, "b64char", frame(hexCRC, nil, nil, String(chars)))
            if chunk.count % 3 != 0 {   // o último caractere com os bits de sobra ligados: não canônico
                var nc = Array(b64)
                let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
                let v = alphabet.firstIndex(of: nc[nc.count - 1])!
                nc[nc.count - 1] = alphabet[v | 1]
                if nc[nc.count - 1] != Array(b64)[nc.count - 1] { try recordQRFrame(c, "b64noncanon", frame(hexCRC, nil, nil, String(nc))) }
            }
            let valid = QRFrameFormat.encode(.init(crc: crc, index: seq, total: total, chunk: chunk))
            try recordQRFrame(c, "truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng)))
            try recordQRFrame(c, "trailing", valid + Data([[0x0A, 0x20, 0x3D, 0xC3][Int.random(in: 0...3, using: &rng)]]))
        }
        for _ in 0..<20 { try recordQRFrame(c, "random", seededBytes(Int.random(in: 0...40, using: &rng), &rng)) }
        for _ in 0..<20 { try recordQRFrame(c, "random-prefix", ascii("SBXQ:") + seededBytes(Int.random(in: 0...40, using: &rng), &rng)) }
    }

    // --- os contêineres simétricos: SBXK (§12), SBXV (§12.5) e SBXG (§12.6) ---------------------------

    private func sbxkErrorName(_ e: SBXKDecodeError) -> String {
        switch e {
        case .badMagic: "badMagic"
        case .unsupportedVersion: "unsupportedVersion"
        case .unsupportedAEAD: "unsupportedAEAD"
        case .unexpectedKDFParams: "unexpectedKDFParams"
        case .truncated: "truncated"
        }
    }

    private func sbxvErrorName(_ e: SBXVDecodeError) -> String {
        switch e {
        case .badMagic: "badMagic"
        case .unsupportedVersion: "unsupportedVersion"
        case .unsupportedAEAD: "unsupportedAEAD"
        case .truncated: "truncated"
        }
    }

    private func recordSBXK(_ c: Corpus, _ cls: String, _ wire: Data) throws {
        let id = String(format: "%04d-%@", c.sbxk.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("sbxk/\(id).bin"))
        do {
            let k = try SBXKCodec().decode(wire)
            c.sbxk.append(Entry(id: id, class: cls, result: "ok",
                                fields: ["aeadID": .int(Int(k.aeadID)), "salt": .string(hex(k.salt)),
                                         "commitment": .string(hex(k.commitment)), "box": .string(hex(k.box))]))
        } catch let err as SBXKDecodeError {
            c.sbxk.append(Entry(id: id, class: cls, result: "err", error: sbxkErrorName(err)))
        }
    }

    /// O SBXV e o SBXG, pelo mesmo codec com o magic do eixo; `kind` é o nome do manifesto ("sbxv" ou "sbxg").
    private func recordSBXV(_ c: Corpus, kind: String, _ cls: String, _ wire: Data) throws {
        let magic = kind == "sbxv" ? SBXVCodec.magicSBXV : Data("SBXG".utf8)
        let id = String(format: "%04d-%@", kind == "sbxv" ? c.sbxv.count : c.sbxg.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("\(kind)/\(id).bin"))
        let entry: Entry
        do {
            let v = try SBXVCodec(magic: magic).decode(wire)
            entry = Entry(id: id, class: cls, result: "ok",
                          fields: ["version": .int(Int(v.version)), "aeadID": .int(Int(v.aeadID)), "keyId": .string(hex(v.keyId)),
                                   "commit": .string(hex(v.commit)), "box": .string(hex(v.box))])
        } catch let err as SBXVDecodeError {
            entry = Entry(id: id, class: cls, result: "err", error: sbxvErrorName(err))
        }
        if kind == "sbxv" { c.sbxv.append(entry) } else { c.sbxg.append(entry) }
    }

    /// Válidos pelo `header` de cada codec (o encoder canônico) mais um box aleatório — o decode é estrutural e não abre o AEAD —; e
    /// as mutações: as que quebram a moldura e as bem-formadas em tudo menos numa regra (cada byte dos params do KDF, o aeadID fora
    /// dos aceitos, o box um byte abaixo do mínimo, o magic do outro eixo).
    private func generateContainers(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        for sub in ["sbxk", "sbxv", "sbxg"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        func other(_ original: UInt8) -> UInt8 {
            var v = UInt8.random(in: 0...255, using: &rng)
            while v == original { v = UInt8.random(in: 0...255, using: &rng) }
            return v
        }
        for _ in 0..<30 {
            let aead: UInt8 = Bool.random(using: &rng) ? 0x01 : 0x02
            let header = SBXKCodec().header(aeadID: aead, salt: seededBytes(16, &rng), commitment: seededBytes(32, &rng))
            let valid = header + seededBytes(Int.random(in: 28...200, using: &rng), &rng)
            func with(_ at: Int, _ v: UInt8) -> Data { var m = valid; m[at] = v; return m }
            try recordSBXK(c, "valid", valid)
            let m = Int.random(in: 0...3, using: &rng)
            try recordSBXK(c, "magic", with(m, other(valid[m])))
            var unknown = other(0x03)   // nem a 0x03 nem a 0x04, as duas que se leem (TASK-129, §9.2)
            while unknown == 0x04 { unknown = other(0x03) }
            try recordSBXK(c, "version", with(4, unknown))
            try recordSBXK(c, "v03", with(4, 0x03))   // o pacote 0x03 de antes segue lido (o escritor grava 0x04)
            try recordSBXK(c, "nearversion", with(4, [0x01, 0x02, 0x05][Int.random(in: 0...2, using: &rng)]))   // a 0x01 e a 0x02, cortadas (§12); a 0x05, a seguinte
            try recordSBXK(c, "aead", with(5, [0x00, 0x03, 0xFF][Int.random(in: 0...2, using: &rng)]))
            let p = 6 + Int.random(in: 0..<12, using: &rng)   // um byte dos params do KDF, o resto intacto
            try recordSBXK(c, "kdfparam", with(p, other(valid[p])))
            try recordSBXK(c, "box27", header + seededBytes(27, &rng))
            try recordSBXK(c, "truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng)))
            try recordSBXK(c, "trailing", valid + seededBytes(Int.random(in: 1...3, using: &rng), &rng))   // o box cresce: ok
        }
        for kind in ["sbxv", "sbxg"] {
            let codec = SBXVCodec(magic: kind == "sbxv" ? SBXVCodec.magicSBXV : Data("SBXG".utf8))
            let otherMagic = kind == "sbxv" ? Data("SBXG".utf8) : SBXVCodec.magicSBXV
            for _ in 0..<30 {
                let header = codec.header(aeadID: 0x01, keyId: seededBytes(8, &rng), commit: seededBytes(32, &rng))
                let valid = header + seededBytes(Int.random(in: 28...200, using: &rng), &rng)
                func with(_ at: Int, _ v: UInt8) -> Data { var m = valid; m[at] = v; return m }
                try recordSBXV(c, kind: kind, "valid", valid)
                try recordSBXV(c, kind: kind, "v02", with(4, SBXVCodec.versionAudio))   // TASK-129 D1: o 0x02 (com áudio), o mesmo header de 46 B
                try recordSBXV(c, kind: kind, "othermagic", otherMagic + valid.dropFirst(4))
                var unknown = other(0x01)   // nem a 0x01 nem a 0x02, as duas que se leem
                while unknown == SBXVCodec.versionAudio { unknown = other(0x01) }
                try recordSBXV(c, kind: kind, "version", with(4, unknown))
                try recordSBXV(c, kind: kind, "nearversion", with(4, Bool.random(using: &rng) ? 0x00 : 0x03))
                try recordSBXV(c, kind: kind, "aead", with(5, [0x00, 0x02, 0xFF][Int.random(in: 0...2, using: &rng)]))
                try recordSBXV(c, kind: kind, "box27", header + seededBytes(27, &rng))
                try recordSBXV(c, kind: kind, "truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng)))
                try recordSBXV(c, kind: kind, "trailing", valid + seededBytes(Int.random(in: 1...3, using: &rng), &rng))
            }
        }
        for _ in 0..<15 {
            try recordSBXK(c, "random", seededBytes(Int.random(in: 0...120, using: &rng), &rng))
            try recordSBXV(c, kind: "sbxv", "random", seededBytes(Int.random(in: 0...90, using: &rng), &rng))
            try recordSBXV(c, kind: "sbxg", "random", seededBytes(Int.random(in: 0...90, using: &rng), &rng))
        }
    }

    // --- o estado de sessão SBXT (§19.14, com as emendas até a §26) -----------------------------------

    private func sbxtErrorName(_ e: SessionStateError) -> String { String(describing: e) }

    /// O oráculo: o `SessionStateCodec().decode` do kit; os campos são as contagens do estado decodificado (a aceitação é o que o
    /// differential compara aqui — o conteúdo de cada campo é segredo e não vai ao manifesto).
    private func recordSBXT(_ c: Corpus, _ cls: String, _ wire: Data) throws {
        let id = String(format: "%04d-%@", c.sbxt.count, cls)
        try wire.write(to: c.dir.appendingPathComponent("sbxt/\(id).bin"))
        do {
            let s = try SessionStateCodec().decode(wire)
            c.sbxt.append(Entry(id: id, class: cls, result: "ok", fields: [
                "version": .int(Int(wire[4])), "invites": .int(s.groups.filter { $0.pairedContact == nil }.count),
                "pairings": .int(s.groups.filter { $0.pairing != nil }.count),
                "groups": .int(s.groups.count), "sessions": .int(s.sessions.count),
                "keysets": .int(s.table.registeredKeys.filter { !$0.value.isEmpty }.count),
                "positions": .int(s.table.allPositions.count), "series": .int(s.table.consumedSeries.count)]))
        } catch let err as SessionStateError {
            c.sbxt.append(Entry(id: id, class: cls, result: "err", error: sbxtErrorName(err)))
        } catch {
            c.sbxt.append(Entry(id: id, class: cls, result: "err", error: "other:\(type(of: error))"))
        }
    }

    /// As duas partes do `0x07` depois do cabeçalho (magic ‖ versão): `LP(convites) ‖ LP(sessões)` (§62.3), os corpos sem o `LP`.
    private func sbxtParts(_ wire: Data) -> (invites: Data, sessions: Data) {
        let w = Data(wire)
        func part(at p: Int) -> Data {
            let n = Int(w[p]) << 24 | Int(w[p + 1]) << 16 | Int(w[p + 2]) << 8 | Int(w[p + 3])
            return Data(w[(p + 4)..<(p + 4 + n)])
        }
        let invites = part(at: 5)
        return (invites, part(at: 5 + 4 + invites.count))
    }

    /// As seções LP (u32 BE ‖ corpo) uma depois da outra em `w`, os corpos sem o `LP`.
    private func sbxtSplit(_ w: Data) -> [Data] {
        var out: [Data] = [], p = 0
        while p + 4 <= w.count {
            let n = Int(w[p]) << 24 | Int(w[p + 1]) << 16 | Int(w[p + 2]) << 8 | Int(w[p + 3])
            out.append(Data(w[(p + 4)..<(p + 4 + n)]))
            p += 4 + n
        }
        return out
    }

    /// As cinco seções da parte das sessões do `0x07` (grupos pareados, sessões, chaves, tabela, séries).
    private func sbxtSections(_ wire: Data) -> [Data] { sbxtSplit(sbxtParts(wire).sessions) }

    /// As cinco seções do legado plano (`0x06`/`0x05`), depois do cabeçalho (magic ‖ versão): grupos de TODOS os papéis, sessões, chaves, tabela, séries.
    private func sbxtFlatSections(_ wire: Data) -> [Data] { sbxtSplit(Data(wire.dropFirst(5))) }

    /// O `0x07` com as cinco seções trocadas dentro da parte das sessões; o cabeçalho e a parte dos convites ficam como no `wire`, salvo se
    /// `invites` trouxer a parte dos convites trocada (§62.3: R2 vive nela).
    private func sbxtRebuild(_ wire: Data, _ secs: [Data], invites newInvites: Data? = nil) -> Data {
        var sessions = Data()
        for s in secs { sessions += BE.u32(UInt32(s.count)) + s }
        let invites = newInvites ?? sbxtParts(wire).invites
        return Data(wire.prefix(5)) + BE.u32(UInt32(invites.count)) + invites + BE.u32(UInt32(sessions.count)) + sessions
    }

    /// Os offsets das posições na seção da tabela: count(4) ‖ por posição n(1) ‖ n × 40 ‖ 55 bytes de campos.
    private func sbxtPositions(_ table: Data) -> [(at: Int, n: Int)] {
        var out: [(Int, Int)] = [], p = 4
        let t = Data(table)
        while p < t.count { let n = Int(t[p]); out.append((p, n)); p += 1 + 40 * n + 55 }
        return out
    }

    /// O legado `0x05` de `state` (§60.2 item 5): o layout plano de cinco seções, que o `encodeLegacy` escreve (§62.12), e o legado do
    /// corpus é o estado JÁ ALARGADO, gravado com o byte `0x05`. Sem o alargar prévio, o decode do legado acrescentaria posições (o fixture guarda a recepção
    /// da s1 no contador 5 com a janela registrada a partir do 0), o oráculo grava o estado decodificado e o Go lê a tabela crua: o
    /// `legacy-valid` divergiria. A segunda `widenWindows` não pode mudar nada.
    private func legacyWire(of state: SessionState) throws -> Data {
        var widened = state
        widened.widenWindows()
        var again = widened
        again.widenWindows()
        try #require(again == widened, "a widenWindows é idempotente: a segunda chamada não muda nada")
        return try SessionStateCodec().encodeLegacy(widened, version: SessionStateCodec.legacyVersion)
    }

    private func nek(_ m: CryptoMode) -> Int { m == .quantum ? 1216 : (m == .classic ? 65 : 32) }

    /// Estados válidos pelo fixture do kit (três sessões, uma por modo, os grupos, a tabela e as séries), e as mutações: as da
    /// moldura, as das invariantes da sessão (o estado editado e codificado pelo próprio codec) e as da tabela, das chaves, das
    /// séries e dos grupos (bem-formadas em tudo menos numa regra, nos bytes da seção). As chaves nascem do CSPRNG do fixture: a
    /// estrutura do corpus é determinística, os bytes das chaves não (o corpus gravado re-executa com `-dir`).
    private func generateSBXT(_ c: Corpus, dir: URL, rng: inout SplitMix64) throws {
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("sbxt"), withIntermediateDirectories: true)
        let codec = SessionStateCodec()
        for round in 0..<8 {
            var w = try TestFixtures.makeSessionState(now: 1_700_000_000 + UInt64(round) * 1000)
            if round % 2 == 1, let sid = w.state.sessions.first?.sessionID,
               let p = w.state.table.allPositions.first(where: { $0.form != .opening && $0.session == sid }) {
                let now = Date(timeIntervalSince1970: 1_700_000_000)
                w.state.table.markConsumed(session: sid, round: p.round, counter: p.counter, now: now)
                w.state.table.supersede(session: sid, now: now)
            }
            let valid = try codec.encode(w.state)
            try recordSBXT(c, "valid", valid)
            // a moldura
            for _ in 0..<2 { try recordSBXT(c, "truncate", valid.prefix(Int.random(in: 0..<valid.count, using: &rng))) }
            try recordSBXT(c, "trailing", valid + Data([0x00]))
            try recordSBXT(c, "version", { var m = valid; m[4] = [0x03, 0x04, 0x0A][Int.random(in: 0...2, using: &rng)]; return m }())   // AT79-02: nunca o 0x09 (vigente) nem o 0x08/0x07/0x06/0x05 (os que o decode lê para migrar)
            try recordSBXT(c, "asv4", { var m = valid; m[4] = 0x04; return m }())
            let secs = sbxtSections(valid)
            let si = Int.random(in: 0..<secs.count, using: &rng)
            try recordSBXT(c, "sectionlen", sbxtRebuild(valid, secs.enumerated().map { $0.offset == si ? $0.element + Data([0]) : $0.element }))
            // as invariantes da sessão: o estado editado
            func edited(_ cls: String, _ edit: (inout StoredSession) -> Bool) throws {
                var st = w.state
                for i in st.sessions.indices where edit(&st.sessions[i]) { try recordSBXT(c, cls, codec.encodeUnvalidated(st)); return }
            }
            try edited("dkxor") { s in guard s.dk != nil else { return false }; s.ekOwed = Data(repeating: 1, count: nek(s.mode)); return true }
            try edited("dkrule") { s in guard s.send != nil else { return false }; s.send!.acknowledged.toggle(); return true }
            try edited("pendingrule") { s in guard s.pending != nil else { return false }; s.pending = nil; return true }
            try edited("startpendingrule") { s in guard s.startPending != nil else { return false }; s.startPending = nil; return true }
            try edited("startopeningrule") { s in s.startOpening = s.startOpening == nil ? Data(repeating: 2, count: s.mode == .quantum ? 1216 : (s.mode == .classic ? 33 : 32)) : nil
                return true }
            try edited("prevrecv") { s in guard let r = s.recv else { return false }; s.previousReceiveRound = r.chain.round &+ 1; return true }
            try edited("lastsent-max") { s in s.lastSent = 1 << 53; return true }                    // no limite: aceita
            try edited("lastsent-over") { s in s.lastSent = (1 << 53) + 1; return true }
            try edited("lastaccepted-over") { s in s.lastAccepted = (1 << 53) + 1; return true }
            try edited("skipped-round") { s in
                s.skipped.append(SkippedKey(round: 999_999, counter: 0, mk: Data(count: 32), registeredAt: 1_700_000_000)); return true
            }
            try edited("skipped-ahead") { s in
                guard let r = s.recv else { return false }
                s.skipped.append(SkippedKey(round: r.chain.round, counter: r.chain.counter, mk: Data(count: 32), registeredAt: 1_700_000_000))
                return true
            }
            try edited("skipped-order") { s in guard let first = s.skipped.first else { return false }; s.skipped.append(first); return true }
            // as fronteiras dos tetos (G4 RR8, §60): B e B + 1 skipped numa rodada, 2B e 2B + 1 em duas/três, a janela O − 1 e O da
            // abertura sem sessão, pelas constantes do kit (B = `maxSkippedPerRound`, O = `openingWindow`). O
            // estado é o tipado (o `edited` e o `encodeUnvalidated`), sem offset de byte, e nenhuma classe sorteia no `rng`. O veredito
            // de cada uma SEGUE vindo do decoder (`recordSBXT`); o `#expect` só confere que a classe gravou uma entrada nesta volta e
            // que o decoder deu o veredito da fronteira — a classe existe e discrimina.
            func expectBoundary(_ cls: String, _ want: String) {
                let mine = c.sbxt.filter { $0.class == cls }
                #expect(mine.count == round + 1, "\(cls): uma entrada por volta")
                #expect(mine.last.map { $0.result == "ok" ? "ok" : ($0.error ?? "?") } == want, "\(cls): o veredito do decoder")
            }
            // a recepção da rodada 1 da s1 (eu iniciei, o outro envia nas ímpares) vira a da `rodada` (mesma paridade), com o contador
            // 100 (acima de todo skipped) e a raiz na mesma rodada; `previous` é a `previousReceiveRound`.
            func skipBoundary(_ cls: String, round recvRound: UInt32, previous: UInt32?, skipped keys: [(round: UInt32, counter: UInt32)],
                              expecting want: String) throws {
                try edited(cls) { s in
                    guard s.initiatedByMe, let r = s.recv, r.chain.round == 1 else { return false }
                    s.recv = .init(chain: SessionChain(direction: r.chain.direction, round: recvRound, ck: r.chain.ck, counter: 100,
                                                       sessionID: r.chain.sessionID), labelKey: r.labelKey)
                    s.root = SessionRoot(rk: s.root.rk, sessionID: s.root.sessionID, round: recvRound)
                    s.previousReceiveRound = previous
                    s.skipped = keys.map { SkippedKey(round: $0.round, counter: $0.counter, mk: Data(count: 32), registeredAt: 1_700_000_000) }
                    return true
                }
                expectBoundary(cls, want)
            }
            func numbered(_ r: UInt32, _ n: UInt32) -> [(round: UInt32, counter: UInt32)] { (0..<n).map { (r, $0) } }
            let b = UInt32(StoredSession.maxSkippedPerRound)
            try skipBoundary("skip-teto", round: 1, previous: nil, skipped: numbered(1, b), expecting: "ok")
            try skipBoundary("skip-acima", round: 1, previous: nil, skipped: numbered(1, b + 1), expecting: "tooManySkipped")
            try skipBoundary("skip-teto-duas-rodadas", round: 3, previous: 1, skipped: numbered(1, b) + numbered(3, b), expecting: "ok")
            try skipBoundary("skip-acima-tres-rodadas", round: 3, previous: 1, skipped: numbered(1, b) + numbered(2, 1) + numbered(3, b),
                             expecting: "tooManySkipped")
            // a posição de INÍCIO de uma abertura ainda não usada (a sessão zerada) vale na janela 0…O − 1
            func openingBoundary(_ cls: String, counter: UInt32, expecting want: String) throws {
                var st = w.state
                var ps = st.table.allPositions
                if let i = ps.firstIndex(where: { $0.form == .opening }) {
                    let p = ps[i]
                    ps[i] = SessionLookupTable.Position(session: Data(count: 16), contact: p.contact, form: .opening, mode: p.mode,
                                                        state: p.state, round: 0, counter: counter, series: p.series,
                                                        registeredAt: p.registeredAt, labels: p.labels)
                    st.table = SessionLookupTable(positions: ps, registeredKeys: st.table.registeredKeys,
                                                  lastConsumedSeries: st.table.consumedSeries)
                    try recordSBXT(c, cls, codec.encodeUnvalidated(st))
                }
                expectBoundary(cls, want)
            }
            try openingBoundary("opening-zero-ultima", counter: SessionDerivation.openingWindow - 1, expecting: "ok")
            try openingBoundary("opening-zero-fora", counter: SessionDerivation.openingWindow, expecting: "openingEntryNotZero")
            // a tabela, nos bytes: cada posição tem n ‖ n × 40 ‖ sessão 16 ‖ contato 16 ‖ forma ‖ modo ‖ estado ‖ rodada ‖ contador ‖
            // série ‖ registro
            let table = secs[3], ps = sbxtPositions(table)
            func withTable(_ cls: String, _ t: Data) throws { var s = secs; s[3] = t; try recordSBXT(c, cls, sbxtRebuild(valid, s)) }
            func setByte(_ t: Data, _ at: Int, _ v: UInt8) -> Data { var m = t; m[at] = v; return m }
            if let chosen = ps.randomElement(using: &rng) {
                let (at, n) = chosen
                let f = at + 1 + 40 * n
                try withTable("pos-state4", setByte(table, f + 34, 0x04))
                try withTable("pos-state3", setByte(table, f + 34, 0x03))   // encerrada (§26): aceita no vigente
                try withTable("pos-form4", setByte(table, f + 32, 0x04))
                try withTable("pos-mode4", setByte(table, f + 33, 0x04))
                var over = table; over.replaceSubrange((f + 47)..<(f + 55), with: BE.u64((1 << 53) + 1))
                try withTable("pos-registro", over)
                var noLabel = table; noLabel.replaceSubrange(at..<(f), with: Data([0]))
                try withTable("pos-nolabel", noLabel)
                try withTable("pos-keyflip", setByte(table, at + 1 + 8, table[at + 1 + 8] ^ 0x01))
            }
            if let chain = ps.first(where: { table[$0.at + 1 + 40 * $0.n + 32] != 0x03 }) {   // CADEIA ou RODADA
                let (at, n) = chain
                var zero = table; zero.replaceSubrange((at + 1 + 40 * n + 16)..<(at + 1 + 40 * n + 32), with: Data(count: 16))
                try withTable("pos-contactzero", zero)
            }
            if let opening = ps.first(where: { table[$0.at + 1 + 40 * $0.n + 32] == 0x03 }) {   // INÍCIO
                let (at, n) = opening
                var r1 = table; r1.replaceSubrange((at + 1 + 40 * n + 35)..<(at + 1 + 40 * n + 39), with: BE.u32(1))
                try withTable("pos-openinground", r1)
                // §62.3 (R3): na 0x07 a posição de INÍCIO sem contato é recusada (a 0x06/0x05 a descartava: `legacy-opening-sem-contato`)
                var noContact = table; noContact.replaceSubrange((at + 1 + 40 * n + 16)..<(at + 1 + 40 * n + 32), with: Data(count: 16))
                try withTable("pos-opening-nocontact", noContact)
            }
            expectBoundary("pos-opening-nocontact", "entryWithoutContact")
            if ps.count >= 2 {
                let a = ps[0], b = ps[1], endB = b.at + 1 + 40 * b.n + 55
                var swapped = table
                swapped.replaceSubrange(a.at..<endB, with: Data(table[b.at..<endB]) + Data(table[a.at..<b.at]))
                try withTable("pos-swap", swapped)
            }
            // as chaves: count(4) ‖ por modo modo(1) ‖ n(4) ‖ n × 32
            let keys = secs[2]
            if keys.count >= 4 + 5 + 32 {
                let n0 = Int(keys[5]) << 24 | Int(keys[6]) << 16 | Int(keys[7]) << 8 | Int(keys[8])
                var empty = keys; empty.replaceSubrange(5..<(9 + 32 * n0), with: BE.u32(0))
                var s = secs; s[2] = empty; try recordSBXT(c, "keys-empty", sbxtRebuild(valid, s))
                if keys.count > 9 + 32 * n0 {
                    var dup = keys; dup[9 + 32 * n0] = keys[4]
                    var s2 = secs; s2[2] = dup; try recordSBXT(c, "keys-dupmode", sbxtRebuild(valid, s2))
                }
            }
            // as séries: count(4) ‖ por (contato, modo) contato 16 ‖ modo ‖ última 4
            let series = secs[4]
            if series.count >= 4 + 21 {
                var s = secs; s[4] = setByte(series, 4 + 16, 0x04); try recordSBXT(c, "series-mode4", sbxtRebuild(valid, s))
            }
            // as séries fora de ordem (G4 r24, C2-4): a seção vem da TABELA (`consumedSeries`), e o corpus tem no máximo uma série por
            // estado, então a classe nunca saía. Soma duas (o mesmo contato, dois modos), codifica pelo codec (que as ordena) e troca os
            // dois primeiros registros DEPOIS: o decode exige ordem estritamente crescente. O controle — as duas séries em ordem — tem de
            // ser aceito, para a recusa da troca ser pela ordem e por nada mais. `w.state` e o `valid` ficam como estão (o `series-dup`
            // depende deles).
            if let contact = w.state.table.allPositions.first?.contact {
                var two = w.state.table.consumedSeries
                two[SessionLookupTable.SeriesKey(contact: contact, mode: .classic)] = 1
                two[SessionLookupTable.SeriesKey(contact: contact, mode: .compact)] = 2
                var st = w.state
                st.table = SessionLookupTable(positions: st.table.allPositions, registeredKeys: st.table.registeredKeys, lastConsumedSeries: two)
                let ordered = try codec.encodeUnvalidated(st)
                try recordSBXT(c, "series-two", ordered)
                var s2 = sbxtSections(ordered)
                var swapped = s2[4]
                swapped.replaceSubrange(4..<46, with: Data(s2[4][25..<46]) + Data(s2[4][4..<25]))
                s2[4] = swapped
                try recordSBXT(c, "series-swap", sbxtRebuild(ordered, s2))
            }
            expectBoundary("series-two", "ok")
            expectBoundary("series-swap", "unorderedEntries")
            // isoladas numa regra só (a primeira versão deixava outra regra recusar junto, e o decoder que esquecia a do alvo saía SOFT)
            try edited("dkrule-alone") { s in   // envio não reconhecido sem o dk, com a ekDevida no lugar: só a regra do dk
                guard s.dk != nil, let send = s.send, !send.acknowledged else { return false }
                s.dk = nil; s.ekOwed = Data(repeating: 3, count: nek(s.mode)); return true
            }
            try edited("startpending-alone") { s in   // sem o início pendente, e sem a abertura que só ele justificava
                guard s.startPending != nil else { return false }
                s.startPending = nil
                if !(s.recv.map { $0.chain.round == 0 } ?? false) { s.startOpening = nil }
                return true
            }
            // a sessão 0 nos bytes: contato 16 ‖ série 4 ‖ modo ‖ iniciador ‖ id 16 ‖ rk 32 ‖ rodada 4 (a sessão começa no byte 4 da seção)
            let sessions = secs[1]
            if sessions.count >= 4 + 74 {
                var flip = sessions; flip[4 + 21] ^= 0x01
                var s = secs; s[1] = flip; try recordSBXT(c, "initiator-flip", sbxtRebuild(valid, s))
                let r = UInt32(sessions[4 + 70]) << 24 | UInt32(sessions[4 + 71]) << 16 | UInt32(sessions[4 + 72]) << 8 | UInt32(sessions[4 + 73])
                var round2 = sessions; round2.replaceSubrange((4 + 70)..<(4 + 74), with: BE.u32(r &+ 2))
                var s2 = secs; s2[1] = round2; try recordSBXT(c, "sessionround", sbxtRebuild(valid, s2))
            }
            if series.count == 4 + 21 {   // uma série só: a mesma duas vezes (repetição é fora de ordem)
                var s = secs; s[4] = BE.u32(2) + Data(series[4..<25]) + Data(series[4..<25]); try recordSBXT(c, "series-dup", sbxtRebuild(valid, s))
            }
            // as chaves isoladas: tirar da tabela as posições do modo afetado, para só a regra do conjunto recusar
            func tableWithout(mode: UInt8) -> Data {
                var kept = Data(), n = 0
                for p in ps where table[p.at + 1 + 40 * p.n + 33] != mode {
                    kept += table[p.at..<(p.at + 1 + 40 * p.n + 55)]; n += 1
                }
                return BE.u32(UInt32(n)) + kept
            }
            var entries: [(at: Int, end: Int, mode: UInt8)] = [], kp = 4
            while kp + 5 <= keys.count {
                let n = Int(keys[kp + 1]) << 24 | Int(keys[kp + 2]) << 16 | Int(keys[kp + 3]) << 8 | Int(keys[kp + 4])
                entries.append((kp, kp + 5 + 32 * n, keys[kp])); kp += 5 + 32 * n
            }
            if let first = entries.first {
                var k = keys; k.replaceSubrange(first.at..<first.end, with: Data([first.mode]) + BE.u32(0))
                var s = secs; s[2] = k; s[3] = tableWithout(mode: first.mode); try recordSBXT(c, "keys-empty-alone", sbxtRebuild(valid, s))
            }
            if entries.count >= 2 {
                let a = entries[0], b = entries[1]
                var k = keys; k.replaceSubrange(b.at..<b.end, with: Data(keys[a.at..<a.end]))
                var s = secs; s[2] = k; s[3] = tableWithout(mode: b.mode); try recordSBXT(c, "keys-dupmode-alone", sbxtRebuild(valid, s))
            }
            // os grupos: count(4) ‖ por grupo 56 bytes ‖ count(1) ‖ registros de 39 (modo ‖ série ‖ privLen ‖ privada)
            let groups = secs[0]
            if groups.count >= 4 + 57 + 78 {
                var dup = groups
                dup.replaceSubrange((4 + 57 + 39 + 1)..<(4 + 57 + 39 + 5), with: Data(groups[(4 + 57 + 1)..<(4 + 57 + 5)]))
                dup[4 + 57 + 39] = groups[4 + 57]
                var s = secs; s[0] = dup; try recordSBXT(c, "group-duplicate", sbxtRebuild(valid, s))
                var long = groups
                long.replaceSubrange((4 + 57 + 5)..<(4 + 57 + 7), with: BE.u16(33)); long.insert(0, at: 4 + 57 + 7)
                var s2 = secs; s2[0] = long; try recordSBXT(c, "group-privlen", sbxtRebuild(valid, s2))
            }
            // §62.3, as regras novas da 0x07, cada uma bem-formada em tudo menos nela, nos bytes das partes (o grupo tem o contato no byte
            // 4 + 40: count(4) ‖ id 16 ‖ notAfter 8 ‖ usedInviteID 16 ‖ contato 16). O veredito SEGUE vindo do decoder (`recordSBXT`); o
            // `expectBoundary` confere que a classe saiu nesta volta e que o decoder deu o da regra.
            let contactAt = 4 + 16 + 8 + 16
            let invitesPart = sbxtParts(valid).invites
            // R1, a moldura: só a parte dos convites (falta a das sessões) e uma terceira parte inteira depois das duas
            try recordSBXT(c, "frame-one-part", Data(valid.prefix(5 + 4 + invitesPart.count)))
            expectBoundary("frame-one-part", "short")
            try recordSBXT(c, "frame-three-parts", valid + BE.u32(4) + BE.u32(0))
            expectBoundary("frame-three-parts", "trailingData")
            // R2, um grupo pareado (o contato não zerado) na parte dos convites
            if invitesPart.count >= contactAt + 16 {
                var paired = invitesPart
                paired.replaceSubrange(contactAt..<(contactAt + 16), with: Data(repeating: 0x5A, count: 16))
                try recordSBXT(c, "invites-paired", sbxtRebuild(valid, secs, invites: paired))
            }
            expectBoundary("invites-paired", "pairedInInvites")
            // R3, um grupo não pareado (o contato zerado) na parte das sessões
            if groups.count >= contactAt + 16 {
                var unpaired = groups
                unpaired.replaceSubrange(contactAt..<(contactAt + 16), with: Data(count: 16))
                var s = secs; s[0] = unpaired; try recordSBXT(c, "sessions-unpaired", sbxtRebuild(valid, s))
            }
            expectBoundary("sessions-unpaired", "unpairedInSessions")
            // TASK-76 (U3): o registro de pareamento do 0x08 em cada grupo — só o segredo no convite, e o vínculo com o `peerR` no pareado. O veredito SEGUE vindo
            // do decoder (`recordSBXT`); o `expectBoundary` e o `#expect` conferem que a classe saiu nesta volta, que o decoder a aceitou e que contou um registro por grupo.
            var withRecords = w.state
            for i in withRecords.groups.indices {
                let bound = withRecords.groups[i].pairedContact.map {
                    PairingBond(peerInviteID: Data(repeating: 0xA1, count: 16), peerCommitment: Data(repeating: 0xB2, count: 32), contact: $0)
                }
                let secret = try #require(PairingSecret(bytes: Data([UInt8(i)]) + Data(repeating: 0x5C, count: 24)), "R[0] com os 2 bits altos em zero")
                withRecords.groups[i].pairing = PairingRecord(secret: secret, bound: bound, peerR: bound == nil ? nil : Data([0x05, 1, 2, 3, 4, 5, 6, 7, 8]))
            }
            try recordSBXT(c, "pairing-record", codec.encode(withRecords))
            expectBoundary("pairing-record", "ok")
            var counted: Int?
            if case .int(let n)? = c.sbxt.last?.fields?["pairings"] { counted = n }
            #expect(counted == withRecords.groups.count, "pairing-record: um registro por grupo")
            // G4 r29, V2-2: o legado válido (o 0x05 que o decode lê e alarga, §60) e as classes de dois rótulos e duas chaves. O veredito de
            // cada uma SEGUE vindo do decoder (`recordSBXT`); o `expectBoundary` confere que a classe saiu nesta volta, incondicional,
            // e que o decoder deu o veredito da regra isolada — cada inválida é bem-formada em tudo menos nela (o par que o mutante do
            // Go, com a regra tirada, aceitaria).
            let legacy = try legacyWire(of: w.state)
            try recordSBXT(c, "legacy-valid", legacy)
            expectBoundary("legacy-valid", "ok")
            // o legado com a s3 encerrada antes do alargar (§60.2 item 5): o .closed vale no 0x05, e a borda marcada não cresce, então o
            // estado alargado é ponto fixo. O Go que guardasse o maxState do 0x04 no legado o recusaria
            var closedState = w.state
            if let s3 = closedState.sessions.last?.sessionID {
                closedState.table.close(session: s3, now: Date(timeIntervalSince1970: 1_700_000_000))
                try recordSBXT(c, "legacy-closed", try legacyWire(of: closedState))
            }
            expectBoundary("legacy-closed", "ok")
            // §62.3: a posição de INÍCIO sem contato do legado plano (a abertura de um grupo não pareado) é lida, conferida e DESCARTADA ao
            // migrar. O `encodeLegacy` não a produz (o contato da posição é `UUID`), então nasce por remendo de bytes sobre o `legacyWire`: o
            // contato de uma posição de forma 0x03 zerado, no offset do `sbxtPositions`. A escolhida é a BORDA da janela dela (o maior contador de
            // forma 0x03): é a posição que o `widenWindows` recriava, porque descartada a borda a vizinha viva passa a ser a borda e o `widen`
            // preenche tudo acima dela (o Swift contava uma posição a mais que o Go, `positions`); o `widen` agora pula a janela que perdeu uma
            // posição no descarte (`excluding`). A "primeira do fio" só cai na borda em 1 de 11 (a ordem do fio é a do menor rótulo, sorteada).
            // O veredito vem do decoder, e a classe só vale se o descarte aconteceu (uma posição a menos que o `legacy-valid`).
            let legacySecs = sbxtFlatSections(legacy), legacyTable = legacySecs[3]
            let legacyOpenings = sbxtPositions(legacyTable).filter { legacyTable[$0.at + 1 + 40 * $0.n + 32] == 0x03 }
            func openingCounter(_ p: (at: Int, n: Int)) -> UInt32 {
                legacyTable[(p.at + 1 + 40 * p.n + 39)..<(p.at + 1 + 40 * p.n + 43)].reduce(0) { $0 << 8 | UInt32($1) }
            }
            if let opening = legacyOpenings.max(by: { openingCounter($0) < openingCounter($1) }) {
                var t = legacyTable
                t.replaceSubrange((opening.at + 1 + 40 * opening.n + 16)..<(opening.at + 1 + 40 * opening.n + 32), with: Data(count: 16))
                var s = legacySecs; s[3] = t
                var patched = Data(legacy.prefix(5))
                for part in s { patched += BE.u32(UInt32(part.count)) + part }
                try recordSBXT(c, "legacy-opening-sem-contato", patched)
            }
            expectBoundary("legacy-opening-sem-contato", "ok")
            func positionsOf(_ cls: String) -> Int? {
                if case .int(let n)? = c.sbxt.last(where: { $0.class == cls })?.fields?["positions"] { return n }
                return nil
            }
            let kept = try #require(positionsOf("legacy-opening-sem-contato"), "o decoder deu as contagens")
            #expect(kept == (positionsOf("legacy-valid") ?? 0) - 1, "legacy-opening-sem-contato: o decoder descartou a posição de INÍCIO sem contato")
            // uma segunda chave Quantum: as posições Quantum passam a ter dois rótulos (§19.18.4) e o modo, duas chaves
            var twoKeys = w.state
            try twoKeys.registerKey(Data(repeating: 0xF0, count: 32), mode: .quantum, now: Date(timeIntervalSince1970: 1_700_000_000))
            let sibling = try codec.encode(twoKeys)
            try recordSBXT(c, "labels-two", sibling)
            expectBoundary("labels-two", "ok")
            try recordSBXT(c, "keys-two", sibling)
            expectBoundary("keys-two", "ok")
            let siblingSecs = sbxtSections(sibling), siblingTable = siblingSecs[3]
            let twoLabeled = sbxtPositions(siblingTable).filter { $0.n == 2 }
            func label(_ at: Int, _ k: Int) -> Data { Data(siblingTable[(at + 1 + 40 * k)..<(at + 1 + 40 * k + 8)]) }
            // dois rótulos fora da ordem do idChave dentro da posição: as duas entradas (rótulo ‖ idChave) trocadas
            if let p = twoLabeled.first {
                var t = siblingTable
                t.replaceSubrange((p.at + 1)..<(p.at + 81), with: Data(siblingTable[(p.at + 41)..<(p.at + 81)]) + Data(siblingTable[(p.at + 1)..<(p.at + 41)]))
                var s = siblingSecs; s[3] = t; try recordSBXT(c, "labels-order", sbxtRebuild(sibling, s))
            }
            expectBoundary("labels-order", "positionLabels")
            // o mesmo rótulo em duas posições, com o menor de cada uma ainda estritamente crescente (senão a ordem das posições recusa
            // antes): o rótulo da A que não é o menor vira o da B que não é o menor: os dois menores ficam (aMin < bMin < bNotMin), a
            // ordem das posições não muda e a repetição é a única regra violada
            if twoLabeled.count >= 2 {
                let a = twoLabeled[0], b = twoLabeled[1]
                let aNotMin = label(a.at, 0).lexicographicallyPrecedes(label(a.at, 1)) ? 1 : 0
                let bNotMin = label(b.at, 0).lexicographicallyPrecedes(label(b.at, 1)) ? 1 : 0
                var t = siblingTable
                t.replaceSubrange((a.at + 1 + 40 * aNotMin)..<(a.at + 1 + 40 * aNotMin + 8), with: label(b.at, bNotMin))
                var s = siblingSecs; s[3] = t; try recordSBXT(c, "labels-repeat", sbxtRebuild(sibling, s))
            }
            expectBoundary("labels-repeat", "unorderedEntries")
            // duas chaves no mesmo modo fora da ordem estrita: as duas trocadas (count(4) ‖ por modo modo ‖ n(4) ‖ n × 32)
            let keySection = siblingSecs[2]
            var keyAt = 4
            while keyAt + 5 <= keySection.count {
                let n = Int(keySection[keyAt + 1]) << 24 | Int(keySection[keyAt + 2]) << 16 | Int(keySection[keyAt + 3]) << 8 | Int(keySection[keyAt + 4])
                if n == 2 {
                    var k = keySection
                    k.replaceSubrange((keyAt + 5)..<(keyAt + 69), with: Data(keySection[(keyAt + 37)..<(keyAt + 69)]) + Data(keySection[(keyAt + 5)..<(keyAt + 37)]))
                    var s = siblingSecs; s[2] = k; try recordSBXT(c, "keys-order", sbxtRebuild(sibling, s))
                    break
                }
                keyAt += 5 + 32 * n
            }
            expectBoundary("keys-order", "keySetRule")
        }
        for _ in 0..<20 { try recordSBXT(c, "random", seededBytes(Int.random(in: 0...80, using: &rng), &rng)) }
    }
}
