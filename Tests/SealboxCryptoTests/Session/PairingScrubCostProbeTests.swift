import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Sonda do gate G-76-codec, item 3 (TASK-76, spec 76.13): o custo do `SessionState.scrub()` com o `dropGroups`, que roda no `work` de CADA operação de sessão (os 9
/// `defer { work.scrub() }`), com 100 grupos de 6 aberturas e metade com o registro. Gated (`TEST_RUNNER_SEALBOX_BENCH=1`), sem log: o número vai como anexo do
/// resultado (`Attachment.record`). O número que vale é o do aparelho; no simulador é referência. NÃO bloqueia: a spec não fixa limiar (a alternativa (D′) só entra
/// se o número mostrar um cenário que quebre a promessa).
@Suite("Sonda G-76-codec — o custo do SessionState.scrub() com o dropGroups, 100 grupos, metade com registro (gated: SEALBOX_BENCH)",
       .enabled(if: ProcessInfo.processInfo.environment["SEALBOX_BENCH"] != nil,
                "sonda de custo: o número que vale é o do aparelho (o roteiro de validação no aparelho, item 1.1); liga com TEST_RUNNER_SEALBOX_BENCH=1"))
struct PairingScrubCostProbeTests {
    private func median(_ xs: [Double]) -> Double { xs.sorted()[xs.count / 2] }

    private func millis(_ body: () -> Void) -> Double {
        let start = DispatchTime.now().uptimeNanoseconds
        body()
        return Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
    }

    /// 100 grupos de 6 aberturas (as mesmas 6 em todos: a privada não é zerada pelo `scrub`, e gerar 600 chaves custaria o keygen Quantum fora da medida);
    /// `withRegistry` ⇒ os 50 primeiros ganham o registro de 25 B.
    private func groups(withRegistry: Bool) throws -> [IssuedInviteGroup] {
        let openings = try PendingOpening.invite().map(\.opening)
        return try (0..<100).map { i in
            var id = Data(count: 16); id[15] = UInt8(i)
            var g = try IssuedInviteGroup(id: id, notAfter: 1_900_000_000, usedInviteID: Invite.noUsedInviteID, pairedContact: nil, openings: openings)
            if withRegistry && i < 50 {
                var raw = Data(repeating: 0x21, count: 25)
                raw[0] = 0x01
                g.pairing = PairingRecord(secret: PairingSecret(bytes: raw)!)
            }
            return g
        }
    }

    @Test("G-76-codec — mediana de 50: o scrub() único, dividido (o work) e a operação (work + state + loaded)")
    func scrubCost() throws {
        var unique: [Double] = [], shared: [Double] = [], operation: [Double] = [], baseline: [Double] = []
        for _ in 0..<50 {
            // (a) array e Data únicos: o SessionInvitesPart.scrub() e o loaded.scrub() do fim
            var a = SessionState(groups: try groups(withRegistry: true), sessions: [], table: SessionLookupTable())
            unique.append(millis { a.scrub() })
            // (b) dividido com o estado vivo: o work.scrub() de uma das 9 cópias de trabalho
            let live = SessionState(groups: try groups(withRegistry: true), sessions: [], table: SessionLookupTable())
            var work = live
            shared.append(millis { work.scrub() })
            withExtendedLifetime(live) {}
            // (c) o que uma operação de sessão faz: work.scrub(), state.scrub(), loaded.scrub() sobre o mesmo array (SessionService.swift:463-468)
            var loaded = SessionState(groups: try groups(withRegistry: true), sessions: [], table: SessionLookupTable())
            var state = loaded
            var w = state
            operation.append(millis { w.scrub(); state.scrub(); loaded.scrub() })
            // a base: os mesmos 100 grupos SEM registro (o dropGroups só percorre; nenhuma mutação, nenhum copy-on-write)
            var bare = SessionState(groups: try groups(withRegistry: false), sessions: [], table: SessionLookupTable())
            baseline.append(millis { bare.scrub() })
        }
        let report = """
        G-76-codec scrub (100 grupos x 6 aberturas, 50 com registro de 25 B): único \(String(format: "%.4f", median(unique))) ms; \
        dividido \(String(format: "%.4f", median(shared))) ms; operação (3 scrubs) \(String(format: "%.4f", median(operation))) ms; \
        sem nenhum registro \(String(format: "%.4f", median(baseline))) ms (medianas de 50).
        """
        Attachment.record(report, named: "g76-codec-scrub.txt")
        // o corredor de simulador do kit (rodar-u3.zsh, modo BENCH) pede o número num arquivo: o anexo do xcresult não sobrevive à DerivedData apagada
        if let path = ProcessInfo.processInfo.environment["SEALBOX_BENCH_OUT"] { try? report.write(toFile: path, atomically: true, encoding: .utf8) }
    }
}
