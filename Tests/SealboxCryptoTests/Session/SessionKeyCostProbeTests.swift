import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Sonda dos gates de custo da §19.18.9b (G-custo-registro, G-custo-varredura) e da §60 (G-60-custo). Gated (`TEST_RUNNER_SEALBOX_BENCH=1`),
/// sem log: os números vão como anexo do resultado (`Attachment.record`, lido do xcresult). Mede sobre o estado do `TestFixtures`
/// (3 sessões, uma por modo; 2 grupos de 6 aberturas) e dá o custo POR SESSÃO e POR ABERTURA, para a conta do pior caso
/// realista na mão. O número que vale é o do aparelho (iPhone 17); no simulador é referência.
@Suite("Sonda — o custo do registro de chave e da varredura com N = 3 (§19.18.9b, gated: SEALBOX_BENCH)",
       .enabled(if: ProcessInfo.processInfo.environment["SEALBOX_BENCH"] != nil,
                "sonda de custo: o número que vale é o do aparelho (o roteiro de validação no aparelho, item 1.1); liga com TEST_RUNNER_SEALBOX_BENCH=1"))
struct SessionKeyCostProbeTests {
    private func median(_ xs: [Double]) -> Double { xs.sorted()[xs.count / 2] }

    private func millis(_ body: () throws -> Void) rethrows -> Double {
        let start = DispatchTime.now().uptimeNanoseconds
        try body()
        return Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
    }

    @Test("G-custo-registro e G-custo-varredura — mediana de 50 rodadas sobre o fixture")
    func cost() throws {
        let base = try TestFixtures.makeSessionState().state
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let modes: [CryptoMode] = [.classic, .compact, .quantum]
        // registro: uma chave nova em cada modo, sobre uma cópia do estado (o que a rotação faz)
        var register: [Double] = []
        for i in 0..<50 {
            var s = base
            register.append(try millis {
                for mode in modes { try s.registerKey(Data(repeating: UInt8(0x80 &+ i), count: 32), mode: mode, now: now) }
            })
            s.scrub()
        }
        // varredura com N = 3 em todos os modos: duas chaves a mais por modo, e um wire com o magic que não é de ninguém (o
        // pior caso: nada acerta, a varredura percorre tudo)
        var three = base
        for mode in modes {
            for extra: UInt8 in [0xE1, 0xE2] { try three.registerKey(Data(repeating: extra, count: 32), mode: mode, now: now) }
        }
        #expect(modes.allSatisfy { three.table.keys(of: $0).count == 3 })
        var wire = SessionEnvelopeCodec.magic
        wire.append(Data(repeating: 0x5A, count: 8 + 2 + 64))
        let payload = EncryptedPayload(text: wire.base64URLEncodedString())
        var scan: [Double] = []
        for _ in 0..<50 { scan.append(millis { #expect(SessionCipher.ahead(payload, state: three) == nil) }) }
        three.scrub()
        let openings = base.groups.reduce(0) { $0 + $1.openings.count }
        let report = """
        G-custo-registro: \(String(format: "%.3f", median(register))) ms (mediana de 50) para registrar uma chave nova nos 3 modos \
        sobre \(base.sessions.count) sessões e \(openings) aberturas; por sessão+aberturas do fixture, dividir pelo total.
        G-custo-varredura (N = 3): \(String(format: "%.3f", median(scan))) ms (mediana de 50) sem acerto, sobre \(base.sessions.count) \
        sessões e \(openings) aberturas.
        """
        Attachment.record(report, named: "custo-19-18-9b.txt")
    }

    /// As janelas que a `widenWindows` percorre (§60.2 item 3), contadas pela estrutura do estado: as aberturas de todos os grupos e,
    /// por sessão, o INÍCIO da rodada 0 (quando o outro abriu), a CADEIA e a RODADA da rodada 1 em diante, e o passo que espero.
    private func migratedWindows(_ s: SessionState) -> Int {
        var n = s.groups.reduce(0) { $0 + $1.openings.count }
        for st in s.sessions {
            if let recv = st.recv {
                if recv.chain.round == 0 {
                    if !st.initiatedByMe, st.startOpening != nil { n += 1 }
                } else {
                    n += 1 + (recv.labelKey == nil ? 0 : 1)
                }
            }
            if st.dk != nil { n += 1 }
        }
        return n
    }

    @Test("G-60-custo — a migração por carga: o decode do legado 0x05 do T3 contra o mesmo blob em 0x06, mediana de 50 de cada")
    func migrationCost() throws {
        struct Fixture: Decodable { let blob: String }
        let url = try #require(Bundle.module.url(forResource: "sbxt_v05_legado", withExtension: "json"))
        let legacy = try #require(Data(base64Encoded: try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url)).blob))
        var current = legacy
        current[4] = SessionStateCodec.version06   // o legado plano sem alargar: o 0x06 é o 0x05 com a versão trocada
        #expect(legacy[4] == SessionStateCodec.legacyVersion)
        let codec = SessionStateCodec()
        var widened: [Double] = [], plain: [Double] = []
        for _ in 0..<50 {
            widened.append(try millis { var s = try codec.decode(legacy); s.scrub() })
            plain.append(try millis { var s = try codec.decode(current); s.scrub() })
        }
        var state = try codec.decode(current)
        let windows = migratedWindows(state)
        state.scrub()
        let delta = median(widened) - median(plain)
        let report = """
        G-60-custo: decode do legado 0x05 \(String(format: "%.3f", median(widened))) ms, do mesmo blob em 0x06 \
        \(String(format: "%.3f", median(plain))) ms (medianas de 50); a migração custa \(String(format: "%.3f", delta)) ms sobre \
        \(windows) janelas, \(String(format: "%.4f", delta / Double(max(windows, 1)))) ms por janela alargada.
        """
        Attachment.record(report, named: "custo-60.txt")
    }

    // MARK: - §62: o custo da busca derivada dos rótulos de INÍCIO dos convites não pareados

    private func openingMode(_ k: OpeningPrivateKey) -> CryptoMode {
        switch k {
        case .classic: .classic
        case .compact: .compact
        case .quantum: .quantum
        }
    }

    /// As 6 aberturas de um grupo, como o `privates()` do `makeSessionState`: três modos × séries 1 e 2.
    private func sixOpenings() throws -> [IssuedOpening] {
        [
            IssuedOpening(series: 1, key: .classic(P256.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 2, key: .classic(P256.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 1, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 2, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
            IssuedOpening(series: 1, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
            IssuedOpening(series: 2, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
        ]
    }

    private func f3(_ x: Double) -> String { String(format: "%.3f", x) }

    @Test("G62-custo — a pública das aberturas e a busca derivada (G ∈ {1, 10, 50} × n ∈ {1, 3}), mediana de 20 rodadas")
    func derivedSearchCost() throws {
        let modes: [CryptoMode] = [.classic, .compact, .quantum]
        let miss = Data(repeating: 0xAB, count: 8) // 8 B que nenhum rótulo derivado acerta: o pior caso (nada acha)
        let window = SessionDerivation.openingWindow
        var lines: [String] = []

        // A: a pública, por rodada (6 aberturas de um grupo) e por modo (1.000 chamadas)
        let one = try sixOpenings()
        var rounds: [Double] = []
        for _ in 0..<20 { rounds.append(millis { for o in one { _ = o.key.publicKey.rawRepresentation } }) }
        var perMode: [String] = []
        for mode in modes {
            let o = try #require(one.first { openingMode($0.key) == mode })
            let total = millis { for _ in 0..<1_000 { _ = o.key.publicKey.rawRepresentation } }
            perMode.append("\(mode) \(f3(total / 1_000)) ms")
        }
        lines.append("G62-custo A: 6 aberturas de um grupo \(f3(median(rounds))) ms (mediana de 20); por chamada (1.000 chamadas, total/1.000): \(perMode.joined(separator: ", "))")

        // grupos novos (privadas novas por grupo), até o maior G; os menores usam o prefixo
        let groups = try (0..<50).map { _ in try sixOpenings() }
        for g in [1, 10, 50] {
            for n in [1, 3] {
                var table = SessionLookupTable()
                for mode in modes {
                    for i in 0..<n { table.addKey(Data(repeating: mode.tag &+ UInt8(i << 4), count: 32), mode: mode) }
                }
                #expect(modes.allSatisfy { table.keys(of: $0).count == n })
                var hits = 0
                var runs: [Double] = []
                for _ in 0..<20 {
                    runs.append(millis {
                        for group in groups.prefix(g) {
                            for o in group {
                                let pub = o.key.publicKey.rawRepresentation
                                let keys = table.keys(of: openingMode(o.key))
                                for counter in 0..<window {
                                    for keyID in keys where SessionDerivation.openingLabel(publicKey: pub, counter: counter, keyID: keyID) == miss { hits += 1 }
                                }
                            }
                        }
                    })
                }
                #expect(hits == 0)
                lines.append("G62-custo B G=\(g) n=\(n): \(f3(median(runs))) ms (mediana de 20), \(g * 6 * Int(window) * n) rótulos")
            }
        }

        // C: a pública recalculada a cada contador e chave (como o `startOpening` faz hoje), G = 10, n = 1
        var table = SessionLookupTable()
        for mode in modes { table.addKey(Data(repeating: mode.tag, count: 32), mode: mode) }
        var hits = 0
        var runs: [Double] = []
        for _ in 0..<20 {
            runs.append(millis {
                for group in groups.prefix(10) {
                    for o in group {
                        for counter in 0..<window {
                            for keyID in table.keys(of: openingMode(o.key)) {
                                let pub = o.key.publicKey.rawRepresentation
                                if SessionDerivation.openingLabel(publicKey: pub, counter: counter, keyID: keyID) == miss { hits += 1 }
                            }
                        }
                    }
                }
            })
        }
        #expect(hits == 0)
        lines.append("G62-custo C G=10 n=1 (pública dentro dos laços): \(f3(median(runs))) ms (mediana de 20)")
        Attachment.record(lines.joined(separator: "\n"), named: "custo-62.txt")
    }
}
