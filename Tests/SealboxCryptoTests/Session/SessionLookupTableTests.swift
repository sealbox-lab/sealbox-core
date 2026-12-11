import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — tabela de busca da sessão 1:1 (criptografia.md §19.4/§19.5b). Registra e acha as
/// `receiveWindow` próximas nos 2 domínios; a seguinte é `.miss`; `consume` remove os 2 rótulos e cobre sem buraco até
/// `counter + receiveWindow` (§19.16.5); o mesmo contador de novo → não está mais (é `.miss`, e o `consume` de um
/// `Hit` velho é rejeitado); `expire(now: +24h+1s, live: [:])` esvazia, e com a recepção viva a janela
/// à frente e a posição com skipped key ficam (§19.16.6); duas sessões do mesmo contato coexistem e
/// `find` distingue; série menor que a última consumida → `.earlierSession`; `register` com rótulo já
/// existente → `throw`; **1.000 rótulos aleatórios de 8 B → todos `.miss`**.
@Suite("SessionLookupTable (D1, §19.4/§19.5b)")
struct SessionLookupTableTests {
    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    /// Um id de sessão de teste por abertura: os 16 primeiros bytes da pública (as públicas destes testes são distintas).
    private func sid(_ publicKey: Data) -> Data { Data(publicKey.prefix(16)) }

    // ===== registra e acha as `receiveWindow` próximas no domínio CADEIA; a primeira fora da janela é .miss; o de RODADA não sai do CK =====

    @Test("register — acha as `receiveWindow` próximas no domínio CADEIA; a primeira fora da janela é .miss; o rótulo de RODADA tirado do CK não está na tabela (§19.16.5)")
    func registerFindsNext8() throws {
        var rng = SplitMix64(state: 0x7401)
        let ss = rand(32, using: &rng)
        let (root, initial) = SessionRoot.begin(sharedSecret: ss)
        var aToB = initial
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        // as `receiveWindow` próximas (contadores 0..<receiveWindow) no domínio CADEIA devem ser achadas; o de RODADA é da LK (registerRoundWindow)
        for counter in UInt32(0)..<SessionDerivation.receiveWindow {
            let label = aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
            let lookup = table.find(label)
            #expect(lookup == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: counter, series: 1, keyID: TestFixtures.sessionKeyID(.quantum))))
            #expect(table.find(aToB.label(form: .round, keyID: TestFixtures.sessionKeyID(.quantum))) == .miss, "o domínio RODADA não sai do CK")
            _ = aToB.advance(sessionID: root.sessionID) // avança o contador
        }
        // a primeira fora da janela (contador `receiveWindow`) é .miss
        let label9 = aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        #expect(table.find(label9) == .miss)
    }

    // ===== consume: marca os 2 rótulos como consumidos e insere counter+`receiveWindow` =====

    @Test("consume — marca os 2 rótulos como consumidos (a duplicata é \"mensagem já lida\") e insere counter+`receiveWindow`")
    func consumeRemovesAndInserts() throws {
        var rng = SplitMix64(state: 0x7402)
        let ss = rand(32, using: &rng)
        let begun = SessionRoot.begin(sharedSecret: ss)
        var root = begun.root
        let aToB = begun.aToB
        let bToA = root.step(sharedSecret: rand(32, using: &rng)).chain
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        try table.register(chain: bToA, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        // consome o contador 0
        let label0 = aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        let hit = table.find(label0)
        #expect(hit == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.quantum))))
        var chain = aToB
        // a cadeia de recepção avança na leitura (§19.5): o `consume` vê o `ck` do contador 1.
        _ = chain.advance(sessionID: root.sessionID)
        if case .hit(let h) = hit {
            table.consume(hit: h, chain: &chain, labelKey: nil, now: Date())
        }
        // os 2 rótulos do contador 0 ficam marcados como consumidos: colado de novo, é "mensagem já lida" (§19.5b-4)
        #expect(table.find(label0) == .alreadyRead)
        // o contador+`receiveWindow` deve estar inserido — o rótulo desse contador usa o ck dele
        var chainEdge = aToB
        for _ in 0..<SessionDerivation.receiveWindow { _ = chainEdge.advance(sessionID: root.sessionID) }
        let labelEdge = chainEdge.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        #expect(table.find(labelEdge) == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: SessionDerivation.receiveWindow, series: 1, keyID: TestFixtures.sessionKeyID(.quantum))))
    }

    // ===== o mesmo contador de novo → já lida =====

    @Test("o mesmo contador de novo → .alreadyRead (a duplicata é \"mensagem já lida\", §19.5b-4)")
    func sameCounterAgain() throws {
        var rng = SplitMix64(state: 0x7403)
        let ss = rand(32, using: &rng)
        let (root, initial) = SessionRoot.begin(sharedSecret: ss)
        var aToB = initial
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        let label0 = aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        let hit = table.find(label0)
        #expect(hit == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.quantum))))
        var chain = aToB
        if case .hit(let h) = hit {
            table.consume(hit: h, chain: &chain, labelKey: nil, now: Date())
        }
        // o mesmo contador de novo → "mensagem já lida"
        #expect(table.find(label0) == .alreadyRead)
    }

    // ===== expire(now: +24h+1s) esvazia =====

    @Test("expire(now: +24h+1s) esvazia")
    func expireEmpties() throws {
        var rng = SplitMix64(state: 0x7404)
        let ss = rand(32, using: &rng)
        let (root, initial) = SessionRoot.begin(sharedSecret: ss)
        var aToB = initial
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        // após 24h+1s, a tabela deve estar vazia
        let label0 = aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        let hitBefore = table.find(label0)
        #expect(hitBefore != .miss)
        table.expire(now: Date().addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(label0) == .miss)
    }

    // ===== duas sessões do mesmo contato coexistem e find distingue =====

    @Test("duas sessões do mesmo contato coexistem e find distingue")
    func twoSessionsCoexist() throws {
        var rng = SplitMix64(state: 0x7405)
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        let ss1 = rand(32, using: &rng)
        let ss2 = rand(32, using: &rng)
        let (root1, chain1) = SessionRoot.begin(sharedSecret: ss1)
        let (root2, chain2) = SessionRoot.begin(sharedSecret: ss2)
        var aToB1 = chain1
        var aToB2 = chain2
        try table.register(chain: aToB1, session: root1.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        try table.register(chain: aToB2, session: root2.sessionID, contact: contact, mode: .quantum, series: 2, now: Date())
        // find distingue pelas sessões
        let label1 = aToB1.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        let label2 = aToB2.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        let hit1 = table.find(label1)
        let hit2 = table.find(label2)
        #expect(hit1 == .hit(.init(session: root1.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.quantum))))
        #expect(hit2 == .hit(.init(session: root2.sessionID, contact: contact, form: .chain, mode: .quantum, round: 0, counter: 0, series: 2, keyID: TestFixtures.sessionKeyID(.quantum))))
    }

    // ===== §19.15: anti-rollback só no início, por (contato, modo) =====

    @Test("anti-rollback só no início, por (contato, modo): consumido o início de série 2, a de série 1 do MESMO modo é .earlierSession; a de série 1 de OUTRO modo é .hit")
    func earlierSession() throws {
        var table = TestFixtures.keyedTable()
        let contact = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let q1 = Data(repeating: 0xA1, count: 33), q2 = Data(repeating: 0xA2, count: 33), c1 = Data(repeating: 0xA3, count: 33)
        table.registerOpening(contact: contact, mode: .quantum, publicKey: q1, series: 1, now: t0)
        table.registerOpening(contact: contact, mode: .quantum, publicKey: q2, series: 2, now: t0)
        table.registerOpening(contact: contact, mode: .classic, publicKey: c1, series: 1, now: t0)
        let lq2 = SessionDerivation.openingLabel(publicKey: q2, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        let consumed = table.acceptStart(label: lq2, publicKey: q2, session: sid(q2), now: t0)
        #expect(consumed)
        let lq1 = SessionDerivation.openingLabel(publicKey: q1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        #expect(table.find(lq1) == .earlierSession(series: 1))
        let lc1 = SessionDerivation.openingLabel(publicKey: c1, counter: 0, keyID: TestFixtures.sessionKeyID(.classic))
        guard case .hit(let h) = table.find(lc1) else {
            Issue.record("a abertura clássica de série 1 não saiu .hit"); return
        }
        #expect(h.mode == .classic && h.series == 1 && h.form == .opening)
        #expect(table.find(lq2) == .alreadyRead, "o início consumido fica marcado: colado de novo, é \"mensagem já lida\"")
        // a aposentada foi MARCADA (não só recusada pela série): expira em 24 h como as entradas de janela
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(lq1) == .miss, "a abertura aposentada não foi marcada: sobrevive para sempre")
        #expect(table.find(lc1) != .miss, "a abertura viva de outro modo expirou")
    }

    @Test("§19.15 — mensagem consumida numa sessão quântica de série 2 não recusa o início clássico de série 1 (a sonda de 14/09)")
    func crossModeStartIsNotEarlier() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: 7, count: 32))
        var recv = chain
        try table.register(chain: recv, session: root.sessionID, contact: ana, mode: .quantum, series: 2, now: now)
        guard case .hit(let h) = table.find(recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))) else { Issue.record("rótulo 0 não achado"); return }
        _ = recv.advance(sessionID: root.sessionID)
        table.consume(hit: h, chain: &recv, labelKey: nil, now: now)
        let classic1 = Data(repeating: 0xB1, count: 33)
        table.registerOpening(contact: ana, mode: .classic, publicKey: classic1, series: 1, now: now)
        #expect(table.find(SessionDerivation.openingLabel(publicKey: classic1, counter: 0, keyID: TestFixtures.sessionKeyID(.classic))) != .earlierSession(series: 1))
    }

    @Test("§19.15 — consumir mensagem de cadeia não sobe a série: a abertura de série 1 do MESMO modo continua .hit")
    func chainConsumeDoesNotRaiseSeries() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: 3, count: 32))
        var recv = chain
        try table.register(chain: recv, session: root.sessionID, contact: ana, mode: .quantum, series: 5, now: now)
        guard case .hit(let h) = table.find(recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))) else { Issue.record("rótulo 0 não achado"); return }
        _ = recv.advance(sessionID: root.sessionID)
        table.consume(hit: h, chain: &recv, labelKey: nil, now: now)
        let q1 = Data(repeating: 0xB2, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: q1, series: 1, now: now)
        guard case .hit(let o) = table.find(SessionDerivation.openingLabel(publicKey: q1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))) else {
            Issue.record("a abertura de série 1 saiu recusada"); return
        }
        #expect(o.form == .opening && o.series == 1)
    }

    @Test("§19.15 — consumir um início (série 2, meu espaço) não marca a cadeia de uma sessão que EU iniciei (série 1, espaço do contato)")
    func chainOfOtherSpaceUnaffectedByStart() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 5, count: 32)).root
        let recv = root.step(sharedSecret: Data(repeating: 6, count: 32)).chain
        try table.register(chain: recv, session: root.sessionID, contact: ana, mode: .quantum, series: 1, now: now)
        let mine2 = Data(repeating: 0xB3, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: mine2, series: 2, now: now)
        let lmine2 = SessionDerivation.openingLabel(publicKey: mine2, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        let consumed2 = table.acceptStart(label: lmine2, publicKey: mine2, session: sid(mine2), now: now)
        #expect(consumed2)
        guard case .hit(let h) = table.find(recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))) else {
            Issue.record("a cadeia da sessão que eu iniciei saiu sessãoAnterior"); return
        }
        #expect(h.series == 1 && h.form == .chain)
    }

    @Test("§19.15 — consumir o início de um contato não toca as aberturas de outro; consume de cadeia com hit de abertura é inerte")
    func acceptStartRemovesOnlyThatOpening() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID(), bia = UUID()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let a1 = Data(repeating: 0xC1, count: 33), b1 = Data(repeating: 0xC2, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: a1, series: 1, now: now)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: b1, series: 1, now: now)
        let la = SessionDerivation.openingLabel(publicKey: a1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum)), lb = SessionDerivation.openingLabel(publicKey: b1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        guard case .hit(let hb) = table.find(lb) else { Issue.record("abertura da Bia não achada"); return }
        var anyChain = SessionRoot.begin(sharedSecret: Data(repeating: 8, count: 32)).aToB
        table.consume(hit: hb, chain: &anyChain, labelKey: nil, now: now)
        #expect(table.find(la) != .miss && table.find(lb) != .miss, "consume de cadeia com hit de abertura apagou aberturas")
        let consumedA = table.acceptStart(label: la, publicKey: a1, session: sid(a1), now: now)
        #expect(consumedA)
        #expect(table.find(la) == .alreadyRead, "o início consumido fica marcado como já lido")
        #expect(table.find(lb) != .miss, "consumir o início da Ana apagou a abertura da Bia")
        let laAgain = la
        let consumedAgain = table.acceptStart(label: laAgain, publicKey: a1, session: sid(a1), now: now)
        #expect(consumedAgain == false, "consumir o mesmo início de novo é inerte")
    }

    @Test("§19.15 — supersede: as entradas da sessão respondem .earlierSession até 24 h depois da MARCA; depois, .miss")
    func supersedeMarksEarlier() throws {
        var table = TestFixtures.keyedTable()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let (root, recv) = SessionRoot.begin(sharedSecret: Data(repeating: 1, count: 32))
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .compact, series: 3, now: t0)
        let label0 = recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        let t1 = t0.addingTimeInterval(3600)
        table.supersede(session: root.sessionID, now: t1)
        #expect(table.find(label0) == .earlierSession(series: 3))
        table.expire(now: t1.addingTimeInterval(24 * 3600), live: [:])
        #expect(table.find(label0) == .earlierSession(series: 3), "as 24 h contam da marca, não do registro")
        table.expire(now: t1.addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(label0) == .miss)
    }

    @Test("§26.1 — close: as entradas VIVAS da sessão respondem .closedSession até 24 h depois da MARCA; depois, .miss; a consumida não muda (não é o supersede)")
    func closeMarksClosedSession() throws {
        var table = TestFixtures.keyedTable()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let (root, recv) = SessionRoot.begin(sharedSecret: Data(repeating: 7, count: 32))
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .compact, series: 3, now: t0)
        let label0 = recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        guard case .hit(let hit) = table.find(label0) else { Issue.record("posição 0 não achada"); return }
        var chain = recv
        _ = chain.advance(sessionID: root.sessionID)
        let label1 = chain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: t0)   // a posição 0 fica "já lida"; a 1 nasce viva
        let t1 = t0.addingTimeInterval(3600)
        table.close(session: root.sessionID, now: t1)
        #expect(table.find(label0) == .alreadyRead, "close reescreveu a posição já consumida — não é o supersede")
        #expect(table.find(label1) == .closedSession, "a posição viva não respondeu sessão encerrada")
        table.expire(now: t1.addingTimeInterval(24 * 3600), live: [:])
        #expect(table.find(label1) == .closedSession, "as 24 h contam da marca, não do registro")
        table.expire(now: t1.addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(label1) == .miss)
    }

    @Test("§19.5b-10 — abertura viva não expira com o TTL de 24 h das janelas; a janela registrada no mesmo instante expira")
    func openingSurvivesSkippedKeyTTL() throws {
        var table = TestFixtures.keyedTable()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let pub = Data(repeating: 0xD1, count: 33)
        table.registerOpening(contact: UUID(), mode: .classic, publicKey: pub, series: 1, now: t0)
        let (root, recv) = SessionRoot.begin(sharedSecret: Data(repeating: 11, count: 32))
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .classic, series: 1, now: t0)
        table.expire(now: t0.addingTimeInterval(25 * 3600), live: [:])
        #expect(table.find(SessionDerivation.openingLabel(publicKey: pub, counter: 0, keyID: TestFixtures.sessionKeyID(.classic))) != .miss, "a abertura expirou pelo TTL das janelas")
        #expect(table.find(recv.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic))) == .miss)
    }

    @Test("§19.15 — parear de novo: resetSeries zera a série consumida do contato nos três modos; a abertura 1 do convite novo volta a ser .hit; outro contato não muda")
    func resetSeriesOnRepair() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID(), bia = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let a2 = Data(repeating: 0xE2, count: 33), b2 = Data(repeating: 0xE3, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: a2, series: 2, now: t0)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: b2, series: 2, now: t0)
        let la2 = SessionDerivation.openingLabel(publicKey: a2, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum)), lb2 = SessionDerivation.openingLabel(publicKey: b2, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        let consumedA2 = table.acceptStart(label: la2, publicKey: a2, session: sid(a2), now: t0)
        #expect(consumedA2)
        let consumedB2 = table.acceptStart(label: lb2, publicKey: b2, session: sid(b2), now: t0)
        #expect(consumedB2)
        table.resetSeries(contact: ana)
        let newA1 = Data(repeating: 0xE4, count: 33), newB1 = Data(repeating: 0xE5, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: newA1, series: 1, now: t0)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: newB1, series: 1, now: t0)
        #expect(table.find(SessionDerivation.openingLabel(publicKey: newA1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))) != .earlierSession(series: 1), "o convite novo da Ana travou")
        #expect(table.find(SessionDerivation.openingLabel(publicKey: newB1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))) == .earlierSession(series: 1), "a série da Bia foi zerada junto")
        #expect(table.consumedSeries[SessionLookupTable.SeriesKey(contact: ana, mode: .quantum)] == nil)
    }

    // ===== register com rótulo já existente → throw =====

    @Test("register com rótulo já existente → throw")
    func registerCollisionThrows() throws {
        var rng = SplitMix64(state: 0x7407)
        let ss = rand(32, using: &rng)
        let (root, initial) = SessionRoot.begin(sharedSecret: ss)
        var aToB = initial
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        // tentar registrar a MESMA cadeia de novo → colisão → throw
        var chain2 = aToB
        do {
            try table.register(chain: chain2, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
            #expect(Bool(false), "deveria ter lançado")
        } catch {
            // esperado
        }
    }

    // ===== 1.000 rótulos aleatórios de 8 B → todos .miss =====

    @Test("1.000 rótulos aleatórios de 8 B → todos .miss")
    func thousandRandomLabelsAllMiss() {
        var rng = SplitMix64(state: 0x7408)
        var table = SessionLookupTable()
        for _ in 0..<1000 {
            let label = rand(8, using: &rng)
            #expect(table.find(label) == .miss)
        }
    }

    // ===== §19.16.5 e §19.16.6 — deslizamento contíguo (F6) e TTL que poupa a recepção viva (F8) =====

    /// Como o receptor (§19.5): acha o rótulo, avança a recepção até `n+1`, consome.
    private func receive(_ n: Int, _ table: inout SessionLookupTable, _ recv: inout SessionChain, _ labels: [Data]) -> Bool {
        guard case .hit(let hit) = table.find(labels[n]) else { return false }
        while recv.counter <= hit.counter { _ = recv.advance(sessionID: recv.sessionID) }
        table.consume(hit: hit, chain: &recv, labelKey: nil, now: Date(timeIntervalSince1970: 1_700_000_000))
        return true
    }

    /// Uma cadeia de recepção registrada no instante 1_700_000_000 e os rótulos de CADEIA das primeiras `3 * receiveWindow` posições dela.
    private func window(_ seed: UInt8) throws -> (table: SessionLookupTable, recv: SessionChain, labels: [Data]) {
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: seed, count: 32))
        var table = TestFixtures.keyedTable()
        try table.register(chain: chain, session: root.sessionID, contact: UUID(), mode: .classic, series: 1,
                           now: Date(timeIntervalSince1970: 1_700_000_000))
        var sender = chain
        var labels: [Data] = []
        for _ in 0..<(3 * Int(SessionDerivation.receiveWindow)) {
            labels.append(sender.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic)))
            _ = sender.advance(sessionID: root.sessionID)
        }
        return (table, chain, labels)
    }

    private func isHit(_ table: SessionLookupTable, _ label: Data) -> Bool {
        if case .hit = table.find(label) { return true }
        return false
    }

    @Test("F6 — consumir o 5 primeiro deixa o 0…4 e o 6…(5 + `receiveWindow`) achável: a janela cobre sem buraco até n + `receiveWindow`")
    func slideCoversGapAfterOutOfOrder() throws {
        let w = try window(0x61)
        var table = w.table, recv = w.recv
        let last = 5 + Int(SessionDerivation.receiveWindow)
        #expect(receive(5, &table, &recv, w.labels))
        let found = (0...last).map { isHit(table, w.labels[$0]) }
        #expect(found == (0...last).map { $0 != 5 }, "achados 0…\(last): \(found)")
        #expect(table.find(w.labels[last + 1]) == .miss, "a \(last + 1) fica fora da janela")
    }

    @Test("F6 — consumir o 0 e pular para o `receiveWindow` deixa o `receiveWindow` + 1…2 × `receiveWindow` achável")
    func slideCoversGapAfterJump() throws {
        let w = try window(0x62)
        var table = w.table, recv = w.recv
        let ahead = Int(SessionDerivation.receiveWindow)
        #expect(receive(0, &table, &recv, w.labels))
        #expect(receive(ahead, &table, &recv, w.labels))
        let found = (ahead + 1...2 * ahead).map { isHit(table, w.labels[$0]) }
        #expect(found.allSatisfy { $0 }, "achados \(ahead + 1)…\(2 * ahead): \(found)")
        #expect(table.find(w.labels[2 * ahead + 1]) == .miss, "a \(2 * ahead + 1) fica fora da janela")
    }

    @Test("F8 — 24 h sem uso: a janela à frente da recepção viva e a posição com skipped key ficam; a pulada sem skipped key sai")
    func expireKeepsLiveWindow() throws {
        let w = try window(0x63)
        var table = w.table, recv = w.recv
        #expect(receive(3, &table, &recv, w.labels))   // pula 0…2
        table.expire(now: Date(timeIntervalSince1970: 1_700_000_000 + 24 * 3600 + 60),
                     live: [.init(session: recv.sessionID, round: recv.round): .init(counter: recv.counter, skipped: [1])])
        #expect(table.find(w.labels[0]) == .miss, "a posição pulada 0, sem skipped key, expirou")
        #expect(isHit(table, w.labels[1]), "a posição 1 vive com a skipped key dela")
        #expect(table.find(w.labels[2]) == .miss, "a posição pulada 2, sem skipped key, expirou")
        for i in 4...11 { #expect(isHit(table, w.labels[i]), "a posição \(i), à frente da recepção viva, continua achável") }
    }

    @Test("F8 — entrada substituída expira 24 h depois da marca mesmo com a sessão em `live`")
    func expireSupersededEvenIfLive() throws {
        let w = try window(0x64)
        var table = w.table
        let marked = Date(timeIntervalSince1970: 1_700_000_000 + 3600)
        table.supersede(session: w.recv.sessionID, now: marked)
        table.expire(now: marked.addingTimeInterval(24 * 3600 + 1),
                     live: [.init(session: w.recv.sessionID, round: w.recv.round): .init(counter: w.recv.counter, skipped: [])])
        #expect(table.find(w.labels[0]) == .miss, "a marca venceu: estar em `live` não segura entrada substituída")
    }

    @Test("C5a — a entrada guarda a rodada da cadeia: a do registro e a das posições deslizadas; a janela do início fica na rodada 0")
    func entriesCarryRound() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x65, count: 32)).root
        var recv = root.step(sharedSecret: Data(repeating: 0x66, count: 32)).chain   // rodada 1
        var table = TestFixtures.keyedTable()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .classic, series: 1, now: now)
        table.registerOpening(contact: UUID(), mode: .classic, publicKey: Data(repeating: 0xD2, count: 33), series: 1, now: now)
        var sender = recv
        for _ in 0..<5 { _ = sender.advance(sessionID: root.sessionID) }
        guard case .hit(let hit) = table.find(sender.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic))) else {
            Issue.record("o contador 5 devia estar na janela"); return
        }
        while recv.counter <= hit.counter { _ = recv.advance(sessionID: root.sessionID) }
        table.consume(hit: hit, chain: &recv, labelKey: nil, now: now)
        let chainEntries = table.allPositions.filter { $0.form == .chain }
        #expect(chainEntries.count == 5 + Int(SessionDerivation.receiveWindow) + 1, "registradas 0…<receiveWindow, deslizadas até 5 + receiveWindow, e a 5 continua na tabela como consumida")
        #expect(chainEntries.filter { $0.state == .consumed }.map(\.counter) == [5], "a posição consumida fica marcada, com a rodada")
        #expect(chainEntries.allSatisfy { $0.round == 1 }, "rodadas: \(Set(chainEntries.map(\.round)))")
        #expect(table.allPositions.filter { $0.form == .opening }.map(\.round) == Array(repeating: 0, count: Int(SessionDerivation.openingWindow)))
    }

    // ===== C5b — a tabela por época (§19.16.5, §19.16.6) =====

    @Test("C5b — a janela de RODADA sai da LK da época, antes de a cadeia existir: acha as `receiveWindow` primeiras com a rodada; a seguinte é .miss")
    func roundWindowFromLabelKey() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x71, count: 32)).root
        let lk = root.nextRoundLabelKey()
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        try table.registerRoundWindow(labelKey: lk, round: 1, session: root.sessionID, contact: contact, mode: .compact,
                                      series: 2, now: Date(timeIntervalSince1970: 1_700_000_000))
        for counter in UInt32(0)..<SessionDerivation.receiveWindow {
            #expect(table.find(SessionDerivation.roundLabel(lk: lk, counter: counter, keyID: TestFixtures.sessionKeyID(.compact)))
                    == .hit(.init(session: root.sessionID, contact: contact, form: .round, mode: .compact, round: 1, counter: counter, series: 2, keyID: TestFixtures.sessionKeyID(.compact))))
        }
        #expect(table.find(SessionDerivation.roundLabel(lk: lk, counter: SessionDerivation.receiveWindow, keyID: TestFixtures.sessionKeyID(.compact))) == .miss)
        let chain = root.step(sharedSecret: Data(repeating: 0x72, count: 32)).chain
        #expect(table.find(chain.label(form: .round, keyID: TestFixtures.sessionKeyID(.compact))) == .miss, "o domínio RODADA não sai do CK da cadeia")
    }

    @Test("C5b — consumir na rodada 3 marca só a posição da rodada 3 e desliza CADEIA pelo CK e RODADA pela LK, com a borda da própria época")
    func consumeIsPerRound() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x73, count: 32)).root
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        func chainLabel(_ start: SessionChain, _ counter: Int) -> Data {
            var c = start
            for _ in 0..<counter { _ = c.advance(sessionID: root.sessionID) }
            return c.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic))
        }
        // rodada 1, a recepção anterior: registrada e deslizada até o 4 + `receiveWindow` (consumida a posição 4)
        let round1 = root.step(sharedSecret: Data(repeating: 0x74, count: 32)).chain
        try table.register(chain: round1, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: now)
        guard case .hit(let old) = table.find(chainLabel(round1, 4)) else { Issue.record("rodada 1, posição 4"); return }
        var previous = round1
        while previous.counter <= old.counter { _ = previous.advance(sessionID: root.sessionID) }
        table.consume(hit: old, chain: &previous, labelKey: nil, now: now)
        // rodada 2, a minha; rodada 3, a do outro: janela de RODADA pela LK, depois a de CADEIA
        _ = root.step(sharedSecret: Data(repeating: 0x75, count: 32))
        let lk3 = root.nextRoundLabelKey()
        try table.registerRoundWindow(labelKey: lk3, round: 3, session: root.sessionID, contact: contact, mode: .classic,
                                      series: 1, now: now)
        var recv = root.step(sharedSecret: Data(repeating: 0x76, count: 32)).chain
        let round3 = recv
        try table.register(chain: recv, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: now)
        guard case .hit(let hit) = table.find(SessionDerivation.roundLabel(lk: lk3, counter: 2, keyID: TestFixtures.sessionKeyID(.classic))) else {
            Issue.record("a posição 2 da rodada 3 devia estar na janela"); return
        }
        #expect(hit.round == 3 && hit.form == .round && hit.counter == 2)
        while recv.counter <= hit.counter { _ = recv.advance(sessionID: root.sessionID) }
        table.consume(hit: hit, chain: &recv, labelKey: lk3, now: now)
        #expect(table.find(SessionDerivation.roundLabel(lk: lk3, counter: 2, keyID: TestFixtures.sessionKeyID(.classic))) == .alreadyRead, "a RODADA da posição 2 ficou consumida")
        #expect(table.find(chainLabel(round3, 2)) == .alreadyRead, "a CADEIA da posição 2 ficou consumida junto")
        #expect(table.find(chainLabel(round1, 2)) != .miss, "a posição 2 da rodada 1 é outra posição: fica")
        let edge = 2 + SessionDerivation.receiveWindow
        #expect(table.find(SessionDerivation.roundLabel(lk: lk3, counter: edge, keyID: TestFixtures.sessionKeyID(.classic))) != .miss, "RODADA deslizada pela LK até o 2 + receiveWindow")
        #expect(table.find(chainLabel(round3, Int(edge))) != .miss, "CADEIA deslizada pelo CK até o 2 + receiveWindow")
        #expect(table.find(SessionDerivation.roundLabel(lk: lk3, counter: edge + 1, keyID: TestFixtures.sessionKeyID(.classic))) == .miss)
    }

    @Test("C5b — removeRound tira só a época pedida; removePosition tira só os rótulos da posição")
    func removeRoundAndPosition() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x77, count: 32)).root
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        let round1 = root.step(sharedSecret: Data(repeating: 0x78, count: 32))
        try table.register(chain: round1.chain, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: now)
        try table.registerRoundWindow(labelKey: round1.labelKey, round: 1, session: root.sessionID, contact: contact,
                                      mode: .classic, series: 1, now: now)
        _ = root.step(sharedSecret: Data(repeating: 0x79, count: 32))
        let round3 = root.step(sharedSecret: Data(repeating: 0x7A, count: 32))
        try table.register(chain: round3.chain, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: now)
        let other = SessionRoot.begin(sharedSecret: Data(repeating: 0x7B, count: 32))
        try table.register(chain: other.aToB, session: other.root.sessionID, contact: contact, mode: .classic, series: 2, now: now)
        // quatro janelas de `receiveWindow` posições: CADEIA e RODADA da rodada 1, CADEIA da rodada 3, CADEIA da outra sessão
        let window = Int(SessionDerivation.receiveWindow)
        #expect(table.allPositions.count == 4 * window)
        table.removePosition(session: root.sessionID, round: 3, counter: 4)
        #expect(table.allPositions.count == 4 * window - 1, "só a CADEIA da posição 4 da rodada 3 sai")
        table.removeRound(session: root.sessionID, round: 1)
        #expect(table.allPositions.filter { $0.session == root.sessionID }.allSatisfy { $0.round == 3 })
        #expect(table.allPositions.count == 2 * window - 1, "sobram as `receiveWindow` − 1 da rodada 3 e as `receiveWindow` da outra sessão")
    }

    @Test("C5b — expire por época: a janela do passo esperado não expira; da recepção anterior só fica a posição com skipped key")
    func expireByRound() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x7C, count: 32)).root
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        let round1 = root.step(sharedSecret: Data(repeating: 0x7D, count: 32)).chain
        try table.register(chain: round1, session: root.sessionID, contact: contact, mode: .compact, series: 1, now: t0)
        _ = root.step(sharedSecret: Data(repeating: 0x7E, count: 32))
        let lk3 = root.nextRoundLabelKey()
        try table.registerRoundWindow(labelKey: lk3, round: 3, session: root.sessionID, contact: contact, mode: .compact,
                                      series: 1, now: t0)
        func round1Label(_ counter: Int) -> Data {
            var c = round1
            for _ in 0..<counter { _ = c.advance(sessionID: root.sessionID) }
            return c.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        }
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 60),
                     live: [.init(session: root.sessionID, round: 1): .init(counter: .max, skipped: [6]),
                            .init(session: root.sessionID, round: 3): .init(counter: 0, skipped: [])])
        #expect(table.find(round1Label(6)) != .miss, "a posição 6 da recepção anterior vive com a skipped key")
        #expect(table.find(round1Label(5)) == .miss, "a posição 5 da recepção anterior, sem skipped key, expirou")
        for counter in UInt32(0)..<8 {
            #expect(table.find(SessionDerivation.roundLabel(lk: lk3, counter: counter, keyID: TestFixtures.sessionKeyID(.compact))) != .miss, "a janela do passo esperado fica (\(counter))")
        }
    }

    @Test("C5c — a posição consumida expira 24 h depois do consumo, mesmo com a época em live; antes disso é \"mensagem já lida\"")
    func consumedExpiresFromConsumption() throws {
        let begun = SessionRoot.begin(sharedSecret: Data(repeating: 0x81, count: 32))
        let sid = begun.root.sessionID
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        var table = TestFixtures.keyedTable()
        try table.register(chain: begun.aToB, session: sid, contact: UUID(), mode: .classic, series: 1, now: t0)
        let label0 = begun.aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic))
        guard case .hit(let hit) = table.find(label0) else { Issue.record("posição 0 não achada"); return }
        var chain = begun.aToB
        _ = chain.advance(sessionID: sid)
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: t0)
        let live: [SessionLookupTable.SessionRound: SessionLookupTable.LiveReceive] =
            [.init(session: sid, round: 0): .init(counter: 1, skipped: [])]
        table.expire(now: t0.addingTimeInterval(23 * 3600), live: live)
        #expect(table.find(label0) == .alreadyRead, "23 h depois do consumo, a duplicata ainda é \"mensagem já lida\"")
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 60), live: live)
        #expect(table.find(label0) == .miss, "24 h depois do consumo, a marca expirou")
        #expect(table.find(chain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.classic))) != .miss, "a janela à frente da recepção viva não expira")
    }

    @Test("C5c — substituir a sessão não reescreve a posição consumida: ela continua \"mensagem já lida\", e as vivas viram sessão anterior")
    func supersedeKeepsConsumed() throws {
        let begun = SessionRoot.begin(sharedSecret: Data(repeating: 0x82, count: 32))
        let sid = begun.root.sessionID
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var table = TestFixtures.keyedTable()
        try table.register(chain: begun.aToB, session: sid, contact: UUID(), mode: .compact, series: 2, now: now)
        let label0 = begun.aToB.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        guard case .hit(let hit) = table.find(label0) else { Issue.record("posição 0 não achada"); return }
        var chain = begun.aToB
        _ = chain.advance(sessionID: sid)
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: now)
        table.supersede(session: sid, now: now)
        #expect(table.find(label0) == .alreadyRead, "a substituição reescreveu a posição consumida")
        #expect(table.find(chain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))) == .earlierSession(series: 2), "a posição viva virou sessão anterior")
    }

    @Test("C5c — a skipped key usada da recepção anterior marca a posição como já lida sem deslizar; a purga da época leva a marca junto")
    func markConsumedWithoutSlideAndPurge() throws {
        let begun = SessionRoot.begin(sharedSecret: Data(repeating: 0x83, count: 32))
        let sid = begun.root.sessionID
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var table = TestFixtures.keyedTable()
        try table.register(chain: begun.aToB, session: sid, contact: UUID(), mode: .quantum, series: 1, now: now)
        func label(_ counter: Int) -> Data {
            var c = begun.aToB
            for _ in 0..<counter { _ = c.advance(sessionID: sid) }
            return c.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        }
        table.markConsumed(session: sid, round: 0, counter: 3, now: now)
        #expect(table.find(label(3)) == .alreadyRead, "a posição lida pela skipped key não ficou marcada")
        #expect(table.find(label(3 + Int(SessionDerivation.receiveWindow))) == .miss, "marcar a posição não desliza a janela")
        table.removeRound(session: sid, round: 0)
        #expect(table.find(label(3)) == .miss, "a purga da época deixou a marca para trás")
    }

    @Test("C7e — consume com a cadeia de outra época marca a posição e não insere nada: a guarda protege a tabela de um chamador que passe a cadeia errada")
    func consumeWithOtherEpochChain() throws {
        var rng = SplitMix64(state: 0xC7E1)
        let sid = rand(16, using: &rng), contact = UUID(), lk = rand(32, using: &rng)
        var table = TestFixtures.keyedTable()
        try table.registerRoundWindow(labelKey: lk, round: 1, session: sid, contact: contact, mode: .compact, series: 1, now: Date())
        let before = table.allPositions.count
        var other = SessionChain(direction: .aToB, round: 2, ck: rand(32, using: &rng), counter: 1, sessionID: sid)
        let hit = SessionLookupTable.Hit(session: sid, contact: contact, form: .round, mode: .compact, round: 1, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.compact))
        table.consume(hit: hit, chain: &other, labelKey: lk, now: Date())
        #expect(table.find(SessionDerivation.roundLabel(lk: lk, counter: 0, keyID: TestFixtures.sessionKeyID(.compact))) == .alreadyRead)
        #expect(table.allPositions.count == before, "a cadeia de outra época inseriu posições na janela")
    }

    // ===== D2.3a1: abertura de grupo não pareado — sem posição na tabela, achada pela busca derivada do estado (§19.5b-6, §19.14, §62) =====

    /// O rótulo do contador 0 da abertura, com a chave de teste do modo.
    private func label0(_ p: PendingOpening) -> Data {
        SessionDerivation.openingLabel(publicKey: p.publicKeyBytes, counter: 0, keyID: TestFixtures.sessionKeyID(p.opening.key.publicKey.mode))
    }

    @Test("abertura sem contato — a busca do estado sai .unpairedOpening(modo, série), sem anti-rollback; a abertura viva COM contato e série menor que a consumida sai .earlierSession")
    func unpairedOpeningFind() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let ana = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let a2 = try PendingOpening.make(mode: .compact, series: 2), a1 = try PendingOpening.make(mode: .compact, series: 1)
        let u1 = try PendingOpening.make(mode: .compact, series: 1)
        state.table.registerOpening(contact: ana, mode: .compact, publicKey: a2.publicKeyBytes, series: 2, now: t0)
        let consumed = state.table.acceptStart(label: label0(a2), publicKey: a2.publicKeyBytes, session: sid(a2.publicKeyBytes), now: t0)
        #expect(consumed)
        // registradas DEPOIS do consumo: vivas, então a de contato cai pela comparação da série, não pela marca
        state.table.registerOpening(contact: ana, mode: .compact, publicKey: a1.publicKeyBytes, series: 1, now: t0)
        try state.addInviteGroup(id: Data(repeating: 0xC1, count: 16), notAfter: 1_800_000_000, usedInviteID: Invite.noUsedInviteID,
                                 openings: [u1], pairedWith: nil, now: t0)
        #expect(state.lookup(label0(a1)) == .earlierSession(series: 1))
        #expect(state.lookup(label0(u1)) == .unpairedOpening(mode: .compact, series: 1, counter: 0, keyID: TestFixtures.sessionKeyID(.compact)))
    }

    @Test("abertura sem contato — acceptStart devolve false e não mexe em nada: nem na tabela, nem na série consumida; a busca do estado segue achando as aberturas sem contato")
    func unpairedOpeningNotConsumed() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let ana = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let a1 = try PendingOpening.make(mode: .quantum, series: 1)
        let u1 = try PendingOpening.make(mode: .quantum, series: 1), u3 = try PendingOpening.make(mode: .quantum, series: 3)
        state.table.registerOpening(contact: ana, mode: .quantum, publicKey: a1.publicKeyBytes, series: 1, now: t0)
        try state.addInviteGroup(id: Data(repeating: 0xE1, count: 16), notAfter: 1_800_000_000, usedInviteID: Invite.noUsedInviteID,
                                 openings: [u1, u3], pairedWith: nil, now: t0)
        let before = state
        let consumed = state.table.acceptStart(label: label0(u3), publicKey: u3.publicKeyBytes, session: sid(u3.publicKeyBytes), now: t0)
        #expect(!consumed)
        #expect(state == before, "a recusa mexeu no estado")
        #expect(state.table.consumedSeries.isEmpty)
        #expect(state.lookup(label0(u3)) == .unpairedOpening(mode: .quantum, series: 3, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum)))
        #expect(state.lookup(label0(u1)) == .unpairedOpening(mode: .quantum, series: 1, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum)))
    }

    @Test("acceptStart aposenta só as aberturas do MESMO contato: consumido o início de série 2 de um contato, a de série 1 de outro contato no mesmo modo segue viva, e a sem contato segue .unpairedOpening")
    func acceptStartRetiresOnlySameContact() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let ana = UUID(), bia = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let a2 = try PendingOpening.make(mode: .classic, series: 2), b1 = try PendingOpening.make(mode: .classic, series: 1)
        let u1 = try PendingOpening.make(mode: .classic, series: 1)
        state.table.registerOpening(contact: ana, mode: .classic, publicKey: a2.publicKeyBytes, series: 2, now: t0)
        state.table.registerOpening(contact: bia, mode: .classic, publicKey: b1.publicKeyBytes, series: 1, now: t0)
        try state.addInviteGroup(id: Data(repeating: 0xF0, count: 16), notAfter: 1_800_000_000, usedInviteID: Invite.noUsedInviteID,
                                 openings: [u1], pairedWith: nil, now: t0)
        let consumed = state.table.acceptStart(label: label0(a2), publicKey: a2.publicKeyBytes, session: sid(a2.publicKeyBytes), now: t0)
        #expect(consumed)
        #expect(state.lookup(label0(b1)) == .hit(.init(session: Data(count: 16), contact: bia, form: .opening,
                                                       mode: .classic, round: 0, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.classic))),
                "a abertura de outro contato foi aposentada")
        #expect(state.lookup(label0(u1)) == .unpairedOpening(mode: .classic, series: 1, counter: 0, keyID: TestFixtures.sessionKeyID(.classic)),
                "a abertura sem contato foi aposentada")
    }

    // ===== o que a mutação por operadores achou sem teste (25/09): a borda, o localizador, a colisão no attach, a contagem =====

    /// Uma sessão de teste na rodada 0 com a janela de CADEIA registrada a partir do contador `from`.
    private func session(_ table: inout SessionLookupTable, seed: UInt64, from: Int, contact: UUID) throws -> (sid: Data, chain: SessionChain) {
        var rng = SplitMix64(state: seed)
        let (root, initial) = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        var chain = initial
        for _ in 0..<from { _ = chain.advance(sessionID: root.sessionID) }
        try table.register(chain: chain, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: Date())
        return (root.sessionID, chain)
    }

    @Test("consume — a borda da janela é a da PRÓPRIA sessão: com outra sessão na mesma rodada e contadores mais à frente, o consumo do contador 0 ainda insere o `receiveWindow`")
    func consumeBorderIsPerSession() throws {
        var table = TestFixtures.keyedTable()
        let contact = UUID()
        let a = try session(&table, seed: 0x7501, from: 0, contact: contact)
        _ = try session(&table, seed: 0x7502, from: 50, contact: contact)   // a outra: posições 50…57
        let k = TestFixtures.sessionKeyID(.quantum)
        guard case .hit(let h) = table.find(a.chain.label(form: .chain, keyID: k)) else { Issue.record("sem acerto"); return }
        var recv = a.chain
        _ = recv.advance(sessionID: a.sid)
        table.consume(hit: h, chain: &recv, labelKey: nil, now: Date())
        var edge = a.chain
        for _ in 0..<SessionDerivation.receiveWindow { _ = edge.advance(sessionID: a.sid) }
        #expect(table.find(edge.label(form: .chain, keyID: k)) == .hit(.init(session: a.sid, contact: contact, form: .chain,
                                                                               mode: .quantum, round: 0, counter: SessionDerivation.receiveWindow, series: 1, keyID: k)))
    }

    @Test("maxCounter e counters — só a sessão, a rodada (e a forma) pedidas: outra sessão, outra rodada e outra forma não entram")
    func maxCounterAndCountersFilterAll() throws {
        var table = TestFixtures.keyedTable()
        let contact = UUID()
        let a = try session(&table, seed: 0x7503, from: 0, contact: contact)
        let b = try session(&table, seed: 0x7504, from: 50, contact: contact)
        // uma janela de RODADA da sessão a, na rodada 1, contadores 0…receiveWindow − 1
        try table.registerRoundWindow(labelKey: Data(repeating: 0x42, count: 32), round: 1, session: a.sid, contact: contact,
                                      mode: .quantum, series: 1, now: Date())
        let last = SessionDerivation.receiveWindow - 1
        #expect(table.maxCounter(session: a.sid, round: 0) == last)
        #expect(table.maxCounter(session: b.sid, round: 0) == 50 + last)
        #expect(table.maxCounter(session: a.sid, round: 1) == last)
        #expect(table.maxCounter(session: a.sid, round: 2) == nil)
        #expect(table.counters(session: a.sid, round: 0, form: .chain) == Array(0...last))
        #expect(table.counters(session: a.sid, round: 0, form: .round).isEmpty, "a forma entrou")
        #expect(table.counters(session: a.sid, round: 1, form: .round) == Array(0...last))
        #expect(table.counters(session: b.sid, round: 0, form: .chain) == Array(50...50 + last))
    }

    @Test("attach — o rótulo novo que já é de OUTRA posição é colisão (§19.5b-5), e nada muda; o da própria posição, de outra chave, entra")
    func attachCollisionWithAnotherPosition() throws {
        var table = TestFixtures.keyedTable()
        let other = Data(repeating: 0xE1, count: 32)
        table.addKey(other, mode: .quantum)
        let k = TestFixtures.sessionKeyID(.quantum), contact = UUID(), sid = Data(repeating: 0x33, count: 16)
        let x = Data(repeating: 0x0A, count: 8), y = Data(repeating: 0x0B, count: 8)
        for (c, l) in [(UInt32(0), x), (1, y)] {
            try table.createPosition(session: sid, contact: contact, form: .chain, mode: .quantum, round: 0, counter: c, series: 1,
                                     now: Date(), labels: [.init(label: l, keyID: k)])
        }
        let before = table
        #expect(throws: SessionLookupTable.TableError.labelCollision) {
            try table.attach(.init(label: y, keyID: other), toPositionOf: x)
        }
        #expect(table == before)
        let z = Data(repeating: 0x0C, count: 8)
        try table.attach(.init(label: z, keyID: other), toPositionOf: x)
        guard case .hit(let h) = table.find(z) else { Issue.record("o rótulo novo não acerta"); return }
        #expect(h.counter == 0 && h.keyID == other)
    }

    @Test("liveSessions — conta só as sessões com posição VIVA na chave: a sessão cujas posições na chave estão todas consumidas ou substituídas conta zero")
    func liveSessionsCountsOnlyLive() throws {
        var table = TestFixtures.keyedTable()
        let contact = UUID(), now = Date()
        let a = try session(&table, seed: 0x7505, from: 0, contact: contact)
        let b = try session(&table, seed: 0x7506, from: 0, contact: contact)
        let k = TestFixtures.sessionKeyID(.quantum)
        #expect(table.liveSessions(keyID: k) == 2)
        for c in UInt32(0)..<SessionDerivation.receiveWindow { table.markConsumed(session: a.sid, round: 0, counter: c, now: now) }
        #expect(table.liveSessions(keyID: k) == 1, "a sessão só com posições consumidas contou")
        table.supersede(session: b.sid, now: now)
        #expect(table.liveSessions(keyID: k) == 0, "a sessão substituída contou")
        #expect(table.liveSessions(keyID: Data(repeating: 0xEE, count: 32)) == 0)
    }

    @Test("§19.18.5 — removeKey do modo CLASSIC não toca o rótulo da MESMA chave na posição do modo COMPACT: a purga é do modo")
    func removeKeyIsPerMode() throws {
        var rng = SplitMix64(state: 0x7409)
        let ss = rand(32, using: &rng)
        let begun = SessionRoot.begin(sharedSecret: ss)
        var root = begun.root
        let classicChain = begun.aToB
        let compactChain = root.step(sharedSecret: rand(32, using: &rng)).chain
        let kCompartilhada = rand(32, using: &rng)
        let contact = UUID()
        var table = TestFixtures.keyedTable()
        // a MESMA chave registrada nos dois modos (o conjunto do §19.18.4 é por modo; addKey não impede)
        table.addKey(kCompartilhada, mode: .classic)
        table.addKey(kCompartilhada, mode: .compact)
        try table.register(chain: classicChain, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: Date())
        try table.register(chain: compactChain, session: root.sessionID, contact: contact, mode: .compact, series: 1, now: Date())
        // a purga do CLASSIC tira a chave do conjunto CLASSIC e os rótulos dela das posições CLASSIC — e só essas
        table.removeKey(kCompartilhada, mode: .classic)
        let labelClassicK = classicChain.label(form: .chain, keyID: kCompartilhada)
        let labelCompactK = compactChain.label(form: .chain, keyID: kCompartilhada)
        let labelCompactOutra = compactChain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact))
        #expect(table.find(labelClassicK) == .miss, "o rótulo do CLASSIC da chave sai")
        // o passo renasce a cadeia na rodada 1 (§19.16.1): as posições do compact saem da cadeia do passo
        #expect(table.find(labelCompactK) == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .compact, round: 1, counter: 0, series: 1, keyID: kCompartilhada)),
                 "o rótulo do COMPACT da MESMA chave fica")
        #expect(table.find(labelCompactOutra) == .hit(.init(session: root.sessionID, contact: contact, form: .chain, mode: .compact, round: 1, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.compact))),
                 "a posição do COMPACT continua inteira pela outra chave")
    }

    @Test("F2-03 — consume no topo do UInt32 (hit.counter = UInt32.max - 5): desliza até UInt32.max sem wrap-around nem overflow")
    func consumeClampsTargetAtUInt32Max() throws {
        var rng = SplitMix64(state: 0x7410)
        let sessionID = rand(16, using: &rng)
        let contact = UUID()
        let keyID = TestFixtures.sessionKeyID(.compact)
        let labelKey = rand(32, using: &rng)
        let start: UInt32 = UInt32.max - 5
        let ckStart = rand(32, using: &rng)
        let ckNext = SessionDerivation.nextChainKey(ck: ckStart)
        let now = Date()

        var table = TestFixtures.keyedTable()
        let startChainLabel = SessionDerivation.label(ck: ckStart, counter: start, form: .chain, keyID: keyID)
        let startRoundLabel = SessionDerivation.roundLabel(lk: labelKey, counter: start, keyID: keyID)
        try table.createPosition(session: sessionID, contact: contact, form: .chain, mode: .compact, round: 1, counter: start,
                                 series: 1, now: now, labels: [.init(label: startChainLabel, keyID: keyID)])
        try table.createPosition(session: sessionID, contact: contact, form: .round, mode: .compact, round: 1, counter: start,
                                 series: 1, now: now, labels: [.init(label: startRoundLabel, keyID: keyID)])

        guard case .hit(let hit) = table.find(startChainLabel) else {
            Issue.record("posição UInt32.max - 5 não entrou na tabela")
            return
        }
        var chain = SessionChain(direction: .bToA, round: 1, ck: ckNext, counter: start + 1, sessionID: sessionID)
        table.consume(hit: hit, chain: &chain, labelKey: labelKey, now: now)

        #expect(table.find(startChainLabel) == .alreadyRead)
        #expect(table.find(startRoundLabel) == .alreadyRead)

        // Deve cobrir exatamente (start + 1)...UInt32.max nos dois domínios (.chain e .round), sem wrap-around para 0.
        var ck = ckNext
        for c in (start + 1)...UInt32.max {
            let chainLabel = SessionDerivation.label(ck: ck, counter: c, form: .chain, keyID: keyID)
            let roundLabel = SessionDerivation.roundLabel(lk: labelKey, counter: c, keyID: keyID)
            #expect(table.find(chainLabel) == .hit(.init(session: sessionID, contact: contact, form: .chain, mode: .compact, round: 1, counter: c, series: 1, keyID: keyID)),
                    "contador \(c) ausente em .chain")
            #expect(table.find(roundLabel) == .hit(.init(session: sessionID, contact: contact, form: .round, mode: .compact, round: 1, counter: c, series: 1, keyID: keyID)),
                    "contador \(c) ausente em .round")
            if c < UInt32.max { ck = SessionDerivation.nextChainKey(ck: ck) }
        }
        // 6 posições em .chain (start...UInt32.max) + 6 posições em .round = 12 posições no total.
        #expect(table.allPositions.count == 12, "o deslizamento criou posições fora de (start + 1)...UInt32.max")
        for c in UInt32(0)..<SessionDerivation.receiveWindow {
            let wrapped = SessionDerivation.roundLabel(lk: labelKey, counter: c, keyID: keyID)
            #expect(table.find(wrapped) == .miss, "contador \(c) nasceu de wrap-around")
        }
    }
}
