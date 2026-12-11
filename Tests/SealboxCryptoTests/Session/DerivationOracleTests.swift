import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O ORÁCULO das derivações de sessão (§19.4, §19.5, §19.16.1), para o confronto com a implementação INDEPENDENTE em Go
/// (`verify/internal/derivation`, escrita a partir do texto da spec). Duas implementações feitas de fontes diferentes
/// concordando é prova de conformidade; uma implementação concordando consigo mesma é só regressão.
///
/// Por que existe (21/09/2026): o `openingLabelKAT` tinha cinco valores calculados por um programa Go externo, hoje perdido;
/// a migração para Keccak os atualizou com valores da própria execução Swift, e o teste deixou de provar conformidade. Em vez
/// de repor os cinco valores, isto repõe a GARANTIA e amplia — todas as derivações, muitos casos, conferidos a cada régua.
///
/// GATED, como o corpus do differential: só roda com o diretório de saída no ambiente (com o prefixo do runner).
///   `env TEST_RUNNER_SEALBOX_DERIVATION_DIR=/caminho xcodebuild test …`
@Suite("Derivação — oráculo para o confronto com o Go (gated: SEALBOX_DERIVATION_DIR)")
struct DerivationOracleTests {
    private static var outputDir: String? { ProcessInfo.processInfo.environment["SEALBOX_DERIVATION_DIR"] }

    /// Gerador determinístico (a mesma semente dá o mesmo corpus, sempre): nenhum caso depende de aleatoriedade do sistema.
    private struct SplitMix64 {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
        mutating func bytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8(truncatingIfNeeded: next()) }) }
    }

    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    @Test("gera o oráculo das derivações — determinístico, semente fixa", .enabled(if: outputDir != nil))
    func geraOraculo() throws {
        let dir = try #require(Self.outputDir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        var rng = SplitMix64(state: 0x5EA1B0)
        var casos: [[String: Any]] = []

        // Os contadores cobrem borda e volume: 0, 1, a borda da janela de 8 de antes da §60 (7 e 8), e valores altos.
        let contadores: [UInt32] = [0, 1, 7, 8, 255, 65_535, 4_294_967_295]

        for i in 0..<40 {
            let ss = rng.bytes(32)
            let sid = SessionDerivation.sessionID(ss: ss)
            let rk = SessionDerivation.root(ss: ss)
            let ck = SessionDerivation.initialChainKey(ss: ss)
            let lk = SessionDerivation.roundLabelKey(rk: rk)
            let pk = rng.bytes([32, 33, 1216][i % 3])   // os três tamanhos de abertura pública (§19.13)
            let ssRodada = rng.bytes(32)
            let contador = contadores[i % contadores.count]
            let rodada = UInt32(i)

            casos.append(["id": "ss-\(i)", "func": "sessionID", "ss": hex(ss), "out": hex(sid)])
            casos.append(["id": "rk-\(i)", "func": "root", "ss": hex(ss), "out": hex(rk)])
            casos.append(["id": "ck-\(i)", "func": "initialChainKey", "ss": hex(ss), "out": hex(ck)])
            casos.append(["id": "lk-\(i)", "func": "roundLabelKey", "rk": hex(rk), "out": hex(lk)])
            casos.append(["id": "next-\(i)", "func": "nextChainKey", "ck": hex(ck), "out": hex(SessionDerivation.nextChainKey(ck: ck))])
            casos.append(["id": "mk-\(i)", "func": "messageKey", "ck": hex(ck), "sid": hex(sid), "round": rodada, "counter": contador,
                          "out": hex(SessionDerivation.messageKey(ck: ck, sessionID: sid, round: rodada, counter: contador))])
            for (nome, aToB) in [("ab", true), ("ba", false)] {
                let passo = SessionDerivation.step(rk: rk, ss: ssRodada, direction: aToB ? .aToB : .bToA)
                casos.append(["id": "step-\(nome)-\(i)", "func": "step", "rk": hex(rk), "ss": hex(ssRodada), "aToB": aToB,
                              "out": hex(passo.rk), "out2": hex(passo.ck)])
            }

            // §19.18: o idChave da chave KEM estática, nos três modos com os tamanhos canônicos do §8 (P-256 comprimida 33 B,
            // X25519 32 B, X-Wing 1216 B), e os três rótulos com ele. Sorteado depois dos de cima: os casos antigos não mudam.
            let modo: CryptoMode = [.classic, .compact, .quantum][i % 3]
            let estatica = rng.bytes([33, 32, 1216][i % 3])
            let idChave = SessionDerivation.keyID(mode: modo, publicKey: estatica)
            casos.append(["id": "kid-\(i)", "func": "keyID", "mode": Int(modo.tag), "pk": hex(estatica), "out": hex(idChave)])
            casos.append(["id": "clk-\(i)", "func": "chainLabelK", "ck": hex(ck), "counter": contador, "keyID": hex(idChave),
                          "out": hex(SessionDerivation.label(ck: ck, counter: contador, form: .chain, keyID: idChave))])
            casos.append(["id": "rlk-\(i)", "func": "roundLabelK", "lk": hex(lk), "counter": contador, "keyID": hex(idChave),
                          "out": hex(SessionDerivation.roundLabel(lk: lk, counter: contador, keyID: idChave))])
            casos.append(["id": "olk-\(i)", "func": "openingLabelK", "pk": hex(pk), "counter": contador, "keyID": hex(idChave),
                          "out": hex(SessionDerivation.openingLabel(publicKey: pk, counter: contador, keyID: idChave))])
        }

        // (Os cinco vetores históricos do rótulo de início SEM chave saíram com a fórmula, §19.18.3: o rótulo agora leva o idChave.)

        let json = try JSONSerialization.data(withJSONObject: casos, options: [.sortedKeys])
        try json.write(to: URL(fileURLWithPath: dir).appendingPathComponent("derivation.json"))
        #expect(casos.count == 40 * 12)
    }
}
