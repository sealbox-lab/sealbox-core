import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco C7e — a janela e o tempo pelo cifrador (criptografia.md §19.16.5, §19.16.6, §19.16.8): a recepção anterior que existia sai
/// inteira; o orçamento de `maxSkippedPerRound` por cadeia (F7), na cadeia viva e na fundação; 24 h parado não mata a sessão, e a skipped key vencida
/// devolve o orçamento (F8); o congelamento divide o orçamento; a colisão no passo recebido descarta a sessão (§19.5b-5); e 1.000
/// intercalações aleatórias terminam com a mesma raiz nas duas pontas.
@Suite("SessionCipher — janela, purga e intercalações (C7e, §19.16.5/§19.16.6)")
struct SessionCipherWindowTests {
    /// Uma mensagem em trânsito: o texto esperado, a rodada de quem mandou e as tentativas de entrega.
    private struct InFlight {
        let payload: EncryptedPayload
        let text: String
        let round: UInt32
        var retries = 0
    }

    /// A fila de uma direção, com a trava do cenário 8 do protótipo v3: no máximo um salto sobre a cabeça, para o orçamento de `maxSkippedPerRound`
    /// ficar longe (o F7 tem teste próprio).
    private struct Queue {
        var items: [InFlight] = []
        var headSkips = 0

        mutating func pop(_ rng: inout SplitMix64) -> InFlight? {
            guard !items.isEmpty else { return nil }
            let i = headSkips >= 1 ? 0 : Int.random(in: 0..<items.count, using: &rng)
            headSkips = i == 0 ? 0 : headSkips + 1
            return items.remove(at: i)
        }
    }

    /// Entrega um item da fila: `.notSession` é transitório (volta para o fim da fila, até 32 vezes); abrir com outro texto ou
    /// lançar é falha. Devolve quantas abriram (0 ou 1).
    private func deliver(_ q: inout Queue, to party: inout SessionPair.Party, _ rng: inout SplitMix64) throws -> Int {
        guard var item = q.pop(&rng) else { return 0 }
        switch try party.cipher.open(item.payload, state: &party.state, sender: { _ in nil }) {
        case .notSession:
            item.retries += 1
            try #require(item.retries <= 32, "\(item.text) continuou fora da tabela depois de 32 entregas")
            q.items.append(item)
            return 0
        case .message(let m):
            #expect(m.text.withText { $0 } == item.text)
            return 1
        }
    }

    private func sendRound(_ party: SessionPair.Party) -> UInt32 { party.state.sessions.first?.send?.chain.round ?? 0 }

    @Test("duas épocas atrás — depois da purga, a mensagem da rodada 0 é `.notSession` (cai no regime de época); com a entrada ainda na tabela, `oldRound`, e o estado não muda")
    func purgeTwoEpochsBack() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let old = try p.ana.send("velha", sid)
        for i in 1...4 {
            if i % 2 == 1 {
                let w = try p.bia.send("b\(i)", sid)
                _ = try p.ana.text(w)
            } else {
                let w = try p.ana.send("a\(i)", sid)
                _ = try p.bia.text(w)
            }
        }
        let b = try #require(p.bia.state.sessions.first)
        #expect(b.recv?.chain.round == 4 && b.previousReceiveRound == 2 && !b.skipped.contains { $0.round == 0 })
        #expect(try p.bia.lookup(old) == .miss)
        guard case .notSession = try p.bia.cipher.open(old, state: &p.bia.state, sender: { _ in nil }) else {
            Issue.record("a mensagem de uma época apagada abriu como sessão")
            return
        }
        let label = Data(try #require(Data(base64URLEncoded: old.text)).dropFirst(4).prefix(8))
        let planted = SessionLookupTable.plantedPosition(label: label, keyID: SessionPair.keyID(p.bia, .compact), session: sid,
                                                         contact: p.anaOnBia, form: .opening, mode: .compact, round: 0, counter: 1,
                                                         series: 1)
        p.bia.state.table = p.bia.state.table.planting(planted)
        let before = p.bia.state
        #expect(throws: SessionCipherError.oldRound) { _ = try p.bia.cipher.open(old, state: &p.bia.state, sender: { _ in nil }) }
        #expect(p.bia.state == before)
    }

    @Test("F7 na cadeia viva — com a de contador `maxSkippedPerRound` − 1 lida primeiro (`maxSkippedPerRound` − 1 pendentes), a de contador `maxSkippedPerRound` + 2 estouraria o orçamento (pendentes + 2 > `maxSkippedPerRound`) e é recusada sem mudar o estado; a de contador `maxSkippedPerRound` + 1 (pendentes + 1 = `maxSkippedPerRound`, a fronteira) abre")
    func budgetLiveChain() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let budget = StoredSession.maxSkippedPerRound
        var w: [EncryptedPayload] = []
        for i in 1...(budget + 4) { w.append(try p.ana.send("\(i)", sid)) }
        let last = try p.bia.text(w[budget - 1])
        #expect(last == "\(budget)")
        #expect(p.bia.state.sessions.first?.skipped.count == budget - 1)
        let before = p.bia.state
        #expect(throws: SessionCipherError.outOfOrder) { _ = try p.bia.cipher.open(w[budget + 2], state: &p.bia.state, sender: { _ in nil }) }
        #expect(p.bia.state == before)
        let boundary = try p.bia.text(w[budget + 1])
        #expect(boundary == "\(budget + 2)")
        #expect(p.bia.state.sessions.first?.skipped.map(\.counter) == (1..<budget).map { UInt32($0) } + [UInt32(budget + 1)])
    }

    @Test("F7 na fundação por passo — um acerto de RODADA com contador `maxSkippedPerRound` + 1, posto pela API, é recusado com `outOfOrder` antes de decapsular, e o estado não muda")
    func budgetFoundation() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let step = try p.bia.send("b", sid)
        // a posição do rótulo REAL do passo, reposta com o contador `maxSkippedPerRound` + 1 (o fio fica intacto: a camada de fora autentica o cabeçalho)
        let planted = SessionLookupTable.plantedPosition(label: try p.ana.label(of: step), keyID: SessionPair.keyID(p.ana, .compact),
                                                         session: sid, contact: p.biaOnAna, form: .round, mode: .compact, round: 1,
                                                         counter: UInt32(StoredSession.maxSkippedPerRound + 1), series: 1)
        p.ana.state.table = p.ana.state.table.planting(planted)
        let fabricated = step
        let before = p.ana.state
        #expect(throws: SessionCipherError.outOfOrder) { _ = try p.ana.cipher.open(fabricated, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before)
    }

    @Test("F8 — 24 h sem uso: depois do `expire` das duas pontas, a mensagem da rodada 0 que a Ana mandou e o passo que a Ana espera continuam achados")
    func idleDayKeepsWindow() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.quantum)
        let a = try p.ana.send("a", sid)
        let b = try p.bia.send("b", sid)
        let later = SessionPair.now.addingTimeInterval(24 * 3600 + 1)
        p.ana.state.expire(now: later)
        p.bia.state.expire(now: later)
        let gotA = try p.bia.text(a)
        let gotB = try p.ana.text(b)
        #expect(gotA == "a" && gotB == "b")
    }

    @Test("F8 — a skipped key vence em 24 h e o orçamento volta: a mensagem recusada por `outOfOrder` passa a abrir, e a posição da skipped key vencida cai no regime de época")
    func skippedExpiryRestoresBudget() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let budget = StoredSession.maxSkippedPerRound
        var w: [EncryptedPayload] = []
        for i in 1...(budget + 4) { w.append(try p.ana.send("\(i)", sid)) }
        _ = try p.bia.text(w[budget - 1])
        #expect(throws: SessionCipherError.outOfOrder) { _ = try p.bia.cipher.open(w[budget + 3], state: &p.bia.state, sender: { _ in nil }) }
        p.bia.state.expire(now: SessionPair.now.addingTimeInterval(24 * 3600 + 1))
        #expect(p.bia.state.sessions.first?.skipped.isEmpty == true)
        let beyond = try p.bia.text(w[budget + 3])
        #expect(beyond == "\(budget + 4)")
        guard case .notSession = try p.bia.cipher.open(w[2], state: &p.bia.state, sender: { _ in nil }) else {
            Issue.record("a posição da skipped key vencida continuou achável")
            return
        }
    }

    @Test("colisão plantada no passo recebido (§19.5b-5) — `cannotOpenSession`; a sessão sai do estado, as posições já registradas viram substituídas, a colidida fica, e a mensagem seguinte da sessão dá `earlierSession`")
    func collisionOnReceivedStep() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let step = try p.bia.send("b0", sid)
        let following = try p.bia.send("b1", sid)
        // os rótulos da CADEIA 0, 1 e 2 da época que a Ana vai fundar, recalculados pela dk dela e pelo enc do passo
        let envelope = try p.ana.innerEnvelope(step, as: .round, mode: .classic)
        let ana = try #require(p.ana.state.sessions.first)
        var root = ana.root
        var chain = root.step(sharedSecret: try SessionKEM.decapsulate(try #require(envelope.enc), with: try #require(ana.dk))).chain
        var labels: [Data] = []
        for _ in 0..<3 {
            labels.append(chain.label(form: .chain, keyID: SessionPair.keyID(p.ana, .classic)))
            _ = chain.advance(sessionID: sid)
        }
        let other = Data(repeating: 0x77, count: 16), otherContact = UUID()
        let planted = SessionLookupTable.plantedPosition(label: labels[2], keyID: SessionPair.keyID(p.ana, .classic), session: other,
                                                         contact: otherContact, form: .chain, mode: .classic, round: 0, counter: 0,
                                                         series: 9)
        p.ana.state.table = p.ana.state.table.planting(planted)
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.ana.cipher.open(step, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state.sessions.isEmpty, "a sessão que tentou registrar ficou no estado")
        #expect(p.ana.state.table.find(labels[0]) == .earlierSession(series: 1))
        #expect(p.ana.state.table.find(labels[1]) == .earlierSession(series: 1))
        #expect(p.ana.state.table.find(labels[2]) == .hit(SessionLookupTable.Hit(session: other, contact: otherContact, form: .chain,
                                                                                  mode: .classic, round: 0, counter: 0, series: 9,
                                                                                  keyID: SessionPair.keyID(p.ana, .classic))))
        #expect(throws: SessionCipherError.earlierSession) { _ = try p.ana.cipher.open(following, state: &p.ana.state, sender: { _ in nil }) }
    }

    @Test("o congelamento divide o orçamento — com 5 skipped keys na recepção da rodada 0, só `maxSkippedPerRound` − 5 das `receiveWindow` posições não lidas viram skipped keys; as outras saem da tabela, e a mensagem delas cai no regime de época")
    func freezeBudgetDropsPositions() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        var w: [EncryptedPayload] = []
        for i in 1...(StoredSession.maxSkippedPerRound + 6) { w.append(try p.ana.send("\(i)", sid)) }
        _ = try p.bia.text(w[5])
        let step1 = try p.bia.send("b", sid)
        _ = try p.ana.text(step1)
        let step2 = try p.ana.send("a", sid)
        _ = try p.bia.text(step2)
        let b = try #require(p.bia.state.sessions.first)
        // as não lidas vão do contador 7 até a borda (6 + `receiveWindow`); o orçamento que sobra é `maxSkippedPerRound` − 5
        let kept = min(Int(SessionDerivation.receiveWindow), StoredSession.maxSkippedPerRound - 5)
        let expected: [UInt32] = (1...5).map { UInt32($0) } + (7..<(7 + kept)).map { UInt32($0) }
        #expect(b.skipped.filter { $0.round == 0 }.map(\.counter) == expected)
        let lastKept = try p.bia.text(w[5 + kept])
        #expect(lastKept == "\(6 + kept)")
        guard case .notSession = try p.bia.cipher.open(w[6 + kept], state: &p.bia.state, sender: { _ in nil }) else {
            Issue.record("a posição que não coube no orçamento continuou achável")
            return
        }
    }

    @Test("1.000 intercalações aleatórias nos três modos — envios dos dois lados e entregas fora de ordem, com as travas do cenário 8 do protótipo: cada mensagem abre uma vez, e as raízes batem no fim")
    func thousandInterleavings() throws {
        let modes = [CryptoMode.classic, .compact, .quantum]
        let fresh = try modes.map { _ in try SessionPair.make() }
        var rng = SplitMix64(state: 0x5E55_1000)
        for trial in 0..<1000 {
            var p = fresh[trial % 3]
            let sid = try p.start(modes[trial % 3])
            var ab = Queue(), ba = Queue()
            var sent = 0, opened = 0
            while sent < 24 {
                var action = Int.random(in: 0..<4, using: &rng)
                if action == 0, ab.items.count >= 3 || ab.items.first.map({ sendRound(p.ana) > $0.round + 1 }) == true { action = 2 }
                if action == 1, ba.items.count >= 3 || ba.items.first.map({ sendRound(p.bia) > $0.round + 1 }) == true { action = 3 }
                switch action {
                case 0:
                    sent += 1
                    let t = "a-\(sent)"
                    let w = try p.ana.send(t, sid)
                    ab.items.append(InFlight(payload: w, text: t, round: sendRound(p.ana)))
                case 1:
                    sent += 1
                    let t = "b-\(sent)"
                    let w = try p.bia.send(t, sid)
                    ba.items.append(InFlight(payload: w, text: t, round: sendRound(p.bia)))
                case 2: opened += try deliver(&ab, to: &p.bia, &rng)
                default: opened += try deliver(&ba, to: &p.ana, &rng)
                }
            }
            while !ab.items.isEmpty { opened += try deliver(&ab, to: &p.bia, &rng) }
            while !ba.items.isEmpty { opened += try deliver(&ba, to: &p.ana, &rng) }
            #expect(opened == sent, "tentativa \(trial)")
            let a = try #require(p.ana.state.sessions.first), b = try #require(p.bia.state.sessions.first)
            #expect(a.root.rk == b.root.rk && a.root.round == b.root.round, "tentativa \(trial): as raízes divergiram")
        }
    }

    @Test("envio sem sessão (`noSession`) e texto acima do teto (`plaintextTooLarge`) — nada muda")
    func sendEdges() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let before = p.ana.state
        #expect(throws: SessionCipherError.noSession) { _ = try p.ana.send("x", Data(repeating: 0x01, count: 16)) }
        let big = String(repeating: "a", count: PastedWireLimit.maxPlaintextUTF8Bytes + 1)
        #expect(throws: SessionCipherError.plaintextTooLarge) { _ = try p.ana.send(big, sid) }
        #expect(p.ana.state == before)
    }

    @Test("entrada viva sem sessão no estado (defesa) — `.notSession`, e o estado não muda")
    func liveEntryWithoutSession() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let w = try p.ana.send("a", sid)
        p.bia.state.sessions.removeAll()
        let before = p.bia.state
        guard case .notSession = try p.bia.cipher.open(w, state: &p.bia.state, sender: { _ in nil }) else {
            Issue.record("abriu sem a sessão no estado")
            return
        }
        #expect(p.bia.state == before)
    }
}
