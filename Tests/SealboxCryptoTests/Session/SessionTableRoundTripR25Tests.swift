import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// G4 r25 K1b-3 — o `encode` do `SessionStateCodec` confere só grupos e sessões (`SessionState.validate`: "A tabela não entra"), e
/// nenhum teste afirmava que a TABELA, depois de cada passo das intercalações, sobrevive a `decode(encode(s)) == s`. Aqui as
/// sequências de passos de `SessionLookupTableTests`, `SessionLookupTableStartWindowTests` e `EnvelopeTableScenarioTests` (as que
/// dirigem a tabela) são refeitas com o `RoundTrippedTable`, que, a CADA passo que muda a tabela, grava o estado pelo codec, lê de
/// volta e exige o estado igual. Datas inteiras em segundos (o codec grava `registeredAt` em segundos, `visitTable`): nunca `Date()`.
///
/// Fora de propósito: `acceptRefusesCollision` (a posição plantada com `init(positions:)` tem o rótulo da chave do COMPACT num modo
/// QUÂNTICO — estado que nenhuma operação da tabela produz, e que o decode recusa por `positionLabels`; não é intercalação).
struct RoundTrippedTable {
    private(set) var table: SessionLookupTable
    private(set) var steps = 0

    init(_ table: SessionLookupTable = TestFixtures.keyedTable()) {
        self.table = table
        check("início")
    }

    /// O passo: o estado com a tabela de agora passa pelo codec e tem de voltar igual.
    private mutating func check(_ step: String) {
        steps += 1
        let state = SessionState(groups: [], sessions: [], table: table)
        let codec = SessionStateCodec()
        do {
            var blob = try codec.encode(state)
            defer { blob.secureScrub() }
            let back = try codec.decode(blob)
            #expect(back == state, "passo \(steps) (\(step)): decode(encode(s)) != s")
        } catch {
            Issue.record("passo \(steps) (\(step)): o codec recusou o estado que a tabela produziu: \(error)")
        }
    }

    // MARK: leitura (sem passo)
    func find(_ label: Data) -> SessionLookupTable.Lookup { table.find(label) }
    var allPositions: [SessionLookupTable.Position] { table.allPositions }
    var consumedSeries: [SessionLookupTable.SeriesKey: UInt32] { table.consumedSeries }

    // MARK: mutação (um passo cada)
    mutating func register(chain: SessionChain, session: Data, contact: UUID, mode: CryptoMode, series: UInt32, now: Date) throws {
        try table.register(chain: chain, session: session, contact: contact, mode: mode, series: series, now: now)
        check("register")
    }
    mutating func registerRoundWindow(labelKey: Data, round: UInt32, session: Data, contact: UUID, mode: CryptoMode,
                                      series: UInt32, now: Date) throws {
        try table.registerRoundWindow(labelKey: labelKey, round: round, session: session, contact: contact, mode: mode,
                                      series: series, now: now)
        check("registerRoundWindow")
    }
    mutating func registerOpening(contact: UUID, mode: CryptoMode, publicKey: Data, series: UInt32, now: Date) {
        table.registerOpening(contact: contact, mode: mode, publicKey: publicKey, series: series, now: now)
        check("registerOpening")
    }
    mutating func consume(hit: SessionLookupTable.Hit, chain: inout SessionChain, labelKey: Data?, now: Date) {
        table.consume(hit: hit, chain: &chain, labelKey: labelKey, now: now)
        check("consume")
    }
    mutating func consumeStartPosition(hit: SessionLookupTable.Hit, openingPublic: Data, now: Date) {
        table.consumeStartPosition(hit: hit, openingPublic: openingPublic, now: now)
        check("consumeStartPosition")
    }
    @discardableResult
    mutating func acceptStart(label: Data, publicKey: Data, session: Data, now: Date) -> Bool {
        let accepted = table.acceptStart(label: label, publicKey: publicKey, session: session, now: now)
        check("acceptStart(\(accepted))")
        return accepted
    }
    mutating func supersede(session: Data, now: Date) { table.supersede(session: session, now: now); check("supersede") }
    mutating func close(session: Data, now: Date) { table.close(session: session, now: now); check("close") }
    mutating func expire(now: Date, live: [SessionLookupTable.SessionRound: SessionLookupTable.LiveReceive]) {
        table.expire(now: now, live: live)
        check("expire")
    }
    mutating func markConsumed(session: Data, round: UInt32, counter: UInt32, now: Date) {
        table.markConsumed(session: session, round: round, counter: counter, now: now)
        check("markConsumed")
    }
    mutating func removePosition(session: Data, round: UInt32, counter: UInt32) {
        table.removePosition(session: session, round: round, counter: counter)
        check("removePosition")
    }
    mutating func removeRound(session: Data, round: UInt32) { table.removeRound(session: session, round: round); check("removeRound") }
    mutating func removeOpening(publicKey: Data, mode: CryptoMode) {
        table.removeOpening(publicKey: publicKey, mode: mode)
        check("removeOpening")
    }
    mutating func resetSeries(contact: UUID) { table.resetSeries(contact: contact); check("resetSeries") }
    mutating func addKey(_ keyID: Data, mode: CryptoMode) { table.addKey(keyID, mode: mode); check("addKey") }
    mutating func createPosition(session: Data, contact: UUID, form: SessionForm, mode: CryptoMode, round: UInt32, counter: UInt32,
                                 series: UInt32, now: Date, labels: [SessionLookupTable.KeyedLabel]) throws {
        try table.createPosition(session: session, contact: contact, form: form, mode: mode, round: round, counter: counter,
                                 series: series, now: now, labels: labels)
        check("createPosition")
    }
    mutating func attach(_ label: SessionLookupTable.KeyedLabel, toPositionOf existing: Data) throws {
        try table.attach(label, toPositionOf: existing)
        check("attach")
    }
    mutating func removeKey(_ keyID: Data, mode: CryptoMode) { table.removeKey(keyID, mode: mode); check("removeKey") }
}

/// O estado inteiro (grupos, sessões e tabela) volta igual do codec — o passo das intercalações de `EnvelopeTableScenarioTests`.
private func roundTrips(_ state: SessionState, _ step: String) {
    let codec = SessionStateCodec()
    do {
        var blob = try codec.encode(state)
        defer { blob.secureScrub() }
        let back = try codec.decode(blob)
        #expect(back == state, "\(step): decode(encode(s)) != s")
    } catch {
        Issue.record("\(step): o codec recusou o estado: \(error)")
    }
}

@Suite("SessionState — a tabela volta igual do codec a cada passo das intercalações (G4 r25 K1b-3)")
struct SessionTableRoundTripR25Tests {
    private let t0 = Date(timeIntervalSince1970: 1_700_000_000)
    private let k = TestFixtures.sessionKeyID

    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }
    private func sid(_ publicKey: Data) -> Data { Data(publicKey.prefix(16)) }
    private func openLabel(_ pk: Data, _ counter: UInt32, _ mode: CryptoMode) -> Data {
        SessionDerivation.openingLabel(publicKey: pk, counter: counter, keyID: TestFixtures.sessionKeyID(mode))
    }

    // MARK: SessionLookupTableTests

    @Test("register, consume e a duplicata (registerFindsNext8, consumeRemovesAndInserts, sameCounterAgain)")
    func registerConsume() throws {
        var rng = SplitMix64(state: 0x7402)
        let begun = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        var root = begun.root
        let aToB = begun.aToB
        let bToA = root.step(sharedSecret: rand(32, using: &rng)).chain
        let contact = UUID()
        var table = RoundTrippedTable()
        try table.register(chain: aToB, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: t0)
        try table.register(chain: bToA, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: t0)
        let label0 = aToB.label(form: .chain, keyID: k(.quantum))
        guard case .hit(let h) = table.find(label0) else { Issue.record("rótulo 0 não achado"); return }
        var chain = aToB
        _ = chain.advance(sessionID: root.sessionID)
        table.consume(hit: h, chain: &chain, labelKey: nil, now: t0)
        #expect(table.find(label0) == .alreadyRead)
        table.consume(hit: h, chain: &chain, labelKey: nil, now: t0)   // a duplicata: o consume de um Hit velho
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(label0) == .miss)
    }

    @Test("duas sessões do mesmo contato, o anti-rollback e o acceptStart por (contato, modo) (twoSessionsCoexist, earlierSession, crossModeStartIsNotEarlier, chainConsumeDoesNotRaiseSeries, chainOfOtherSpaceUnaffectedByStart, acceptStartRemovesOnlyThatOpening)")
    func startsAndSeries() throws {
        var rng = SplitMix64(state: 0x7405)
        let contact = UUID(), ana = UUID(), bia = UUID()
        var table = RoundTrippedTable()
        let (root1, chain1) = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        let (root2, chain2) = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        try table.register(chain: chain1, session: root1.sessionID, contact: contact, mode: .quantum, series: 1, now: t0)
        try table.register(chain: chain2, session: root2.sessionID, contact: contact, mode: .quantum, series: 2, now: t0)

        let q1 = Data(repeating: 0xA1, count: 33), q2 = Data(repeating: 0xA2, count: 33), c1 = Data(repeating: 0xA3, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: q1, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: q2, series: 2, now: t0)
        table.registerOpening(contact: ana, mode: .classic, publicKey: c1, series: 1, now: t0)
        let accepted1 = table.acceptStart(label: openLabel(q2, 0, .quantum), publicKey: q2, session: sid(q2), now: t0)
        #expect(accepted1)
        #expect(table.find(openLabel(q1, 0, .quantum)) == .earlierSession(series: 1))
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 1), live: [:])
        #expect(table.find(openLabel(q1, 0, .quantum)) == .miss)

        // a mensagem de cadeia consumida não sobe a série, e a abertura de outro contato segue
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: 3, count: 32))
        var recv = chain
        try table.register(chain: recv, session: root.sessionID, contact: bia, mode: .quantum, series: 5, now: t0)
        guard case .hit(let h) = table.find(recv.label(form: .chain, keyID: k(.quantum))) else { Issue.record("rótulo 0 não achado"); return }
        _ = recv.advance(sessionID: root.sessionID)
        table.consume(hit: h, chain: &recv, labelKey: nil, now: t0)
        let b1 = Data(repeating: 0xC2, count: 33)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: b1, series: 1, now: t0)
        guard case .hit(let hb) = table.find(openLabel(b1, 0, .quantum)) else { Issue.record("abertura da Bia não achada"); return }
        var anyChain = SessionRoot.begin(sharedSecret: Data(repeating: 8, count: 32)).aToB
        table.consume(hit: hb, chain: &anyChain, labelKey: nil, now: t0)   // consume de cadeia com hit de abertura: inerte
        let accepted2 = table.acceptStart(label: openLabel(b1, 0, .quantum), publicKey: b1, session: sid(b1), now: t0)
        #expect(accepted2)
        let accepted3 = table.acceptStart(label: openLabel(b1, 0, .quantum), publicKey: b1, session: sid(b1), now: t0)
        #expect(!accepted3, "de novo é inerte")
    }

    @Test("supersede, close e a abertura que não expira (supersedeMarksEarlier, closeMarksClosedSession, openingSurvivesSkippedKeyTTL)")
    func supersedeClose() throws {
        let (root, recv) = SessionRoot.begin(sharedSecret: Data(repeating: 1, count: 32))
        var table = RoundTrippedTable()
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .compact, series: 3, now: t0)
        let t1 = t0.addingTimeInterval(3600)
        table.supersede(session: root.sessionID, now: t1)
        table.expire(now: t1.addingTimeInterval(24 * 3600), live: [:])
        table.expire(now: t1.addingTimeInterval(24 * 3600 + 1), live: [:])

        let (root2, recv2) = SessionRoot.begin(sharedSecret: Data(repeating: 7, count: 32))
        try table.register(chain: recv2, session: root2.sessionID, contact: UUID(), mode: .compact, series: 3, now: t0)
        guard case .hit(let hit) = table.find(recv2.label(form: .chain, keyID: k(.compact))) else { Issue.record("posição 0 não achada"); return }
        var chain = recv2
        _ = chain.advance(sessionID: root2.sessionID)
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: t0)
        table.close(session: root2.sessionID, now: t1)
        table.expire(now: t1.addingTimeInterval(24 * 3600), live: [:])
        table.expire(now: t1.addingTimeInterval(24 * 3600 + 1), live: [:])

        let pub = Data(repeating: 0xD1, count: 33)
        table.registerOpening(contact: UUID(), mode: .classic, publicKey: pub, series: 1, now: t1)
        let (root3, recv3) = SessionRoot.begin(sharedSecret: Data(repeating: 11, count: 32))
        try table.register(chain: recv3, session: root3.sessionID, contact: UUID(), mode: .classic, series: 1, now: t1)
        table.expire(now: t1.addingTimeInterval(25 * 3600), live: [:])
    }

    @Test("parear de novo: resetSeries (resetSeriesOnRepair)")
    func resetSeriesOnRepair() {
        var table = RoundTrippedTable()
        let ana = UUID(), bia = UUID()
        let a2 = Data(repeating: 0xE2, count: 33), b2 = Data(repeating: 0xE3, count: 33)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: a2, series: 2, now: t0)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: b2, series: 2, now: t0)
        let accepted4 = table.acceptStart(label: openLabel(a2, 0, .quantum), publicKey: a2, session: sid(a2), now: t0)
        #expect(accepted4)
        let accepted5 = table.acceptStart(label: openLabel(b2, 0, .quantum), publicKey: b2, session: sid(b2), now: t0)
        #expect(accepted5)
        table.resetSeries(contact: ana)
        #expect(table.consumedSeries[SessionLookupTable.SeriesKey(contact: ana, mode: .quantum)] == nil)
        table.registerOpening(contact: ana, mode: .quantum, publicKey: Data(repeating: 0xE4, count: 33), series: 1, now: t0)
        table.registerOpening(contact: bia, mode: .quantum, publicKey: Data(repeating: 0xE5, count: 33), series: 1, now: t0)
    }

    /// Como o receptor (§19.5): acha o rótulo, avança a recepção até `n+1`, consome.
    private func receive(_ n: Int, _ table: inout RoundTrippedTable, _ recv: inout SessionChain, _ labels: [Data]) -> Bool {
        guard case .hit(let hit) = table.find(labels[n]) else { return false }
        while recv.counter <= hit.counter { _ = recv.advance(sessionID: recv.sessionID) }
        table.consume(hit: hit, chain: &recv, labelKey: nil, now: t0)
        return true
    }

    private func window(_ seed: UInt8) throws -> (table: RoundTrippedTable, recv: SessionChain, labels: [Data]) {
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: seed, count: 32))
        var table = RoundTrippedTable()
        try table.register(chain: chain, session: root.sessionID, contact: UUID(), mode: .classic, series: 1, now: t0)
        var sender = chain
        var labels: [Data] = []
        for _ in 0..<24 {
            labels.append(sender.label(form: .chain, keyID: k(.classic)))
            _ = sender.advance(sessionID: root.sessionID)
        }
        return (table, chain, labels)
    }

    @Test("o deslizamento fora de ordem, o salto e a expiração da janela (slideCoversGapAfterOutOfOrder, slideCoversGapAfterJump, expireKeepsLiveWindow, expireSupersededEvenIfLive)")
    func slideAndExpire() throws {
        let a = try window(0x61)
        var ta = a.table, ra = a.recv
        #expect(receive(5, &ta, &ra, a.labels))

        let b = try window(0x62)
        var tb = b.table, rb = b.recv
        #expect(receive(0, &tb, &rb, b.labels))
        #expect(receive(8, &tb, &rb, b.labels))

        let c = try window(0x63)
        var tc = c.table, rc = c.recv
        #expect(receive(3, &tc, &rc, c.labels))
        tc.expire(now: Date(timeIntervalSince1970: 1_700_000_000 + 24 * 3600 + 60),
                  live: [.init(session: rc.sessionID, round: rc.round): .init(counter: rc.counter, skipped: [1])])

        let d = try window(0x64)
        var td = d.table
        let marked = Date(timeIntervalSince1970: 1_700_000_000 + 3600)
        td.supersede(session: d.recv.sessionID, now: marked)
        td.expire(now: marked.addingTimeInterval(24 * 3600 + 1),
                  live: [.init(session: d.recv.sessionID, round: d.recv.round): .init(counter: d.recv.counter, skipped: [])])
    }

    @Test("a rodada da cadeia e a janela de RODADA pela LK (entriesCarryRound, roundWindowFromLabelKey, consumeIsPerRound)")
    func rounds() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x65, count: 32)).root
        var recv = root.step(sharedSecret: Data(repeating: 0x66, count: 32)).chain   // rodada 1
        var table = RoundTrippedTable()
        try table.register(chain: recv, session: root.sessionID, contact: UUID(), mode: .classic, series: 1, now: t0)
        table.registerOpening(contact: UUID(), mode: .classic, publicKey: Data(repeating: 0xD2, count: 33), series: 1, now: t0)
        var sender = recv
        for _ in 0..<5 { _ = sender.advance(sessionID: root.sessionID) }
        guard case .hit(let hit) = table.find(sender.label(form: .chain, keyID: k(.classic))) else { Issue.record("o contador 5 devia estar na janela"); return }
        while recv.counter <= hit.counter { _ = recv.advance(sessionID: root.sessionID) }
        table.consume(hit: hit, chain: &recv, labelKey: nil, now: t0)

        // consumir na rodada 3: CADEIA pelo CK e RODADA pela LK, com a borda da própria época
        var root3 = SessionRoot.begin(sharedSecret: Data(repeating: 0x73, count: 32)).root
        let contact = UUID()
        var t3 = RoundTrippedTable()
        let round1 = root3.step(sharedSecret: Data(repeating: 0x74, count: 32)).chain
        try t3.register(chain: round1, session: root3.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        var previous = round1
        var c4 = round1
        for _ in 0..<4 { _ = c4.advance(sessionID: root3.sessionID) }
        guard case .hit(let old) = t3.find(c4.label(form: .chain, keyID: k(.classic))) else { Issue.record("rodada 1, posição 4"); return }
        while previous.counter <= old.counter { _ = previous.advance(sessionID: root3.sessionID) }
        t3.consume(hit: old, chain: &previous, labelKey: nil, now: t0)
        _ = root3.step(sharedSecret: Data(repeating: 0x75, count: 32))
        let lk3 = root3.nextRoundLabelKey()
        try t3.registerRoundWindow(labelKey: lk3, round: 3, session: root3.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        var recv3 = root3.step(sharedSecret: Data(repeating: 0x76, count: 32)).chain
        try t3.register(chain: recv3, session: root3.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        guard case .hit(let h3) = t3.find(SessionDerivation.roundLabel(lk: lk3, counter: 2, keyID: k(.classic))) else {
            Issue.record("a posição 2 da rodada 3 devia estar na janela"); return
        }
        while recv3.counter <= h3.counter { _ = recv3.advance(sessionID: root3.sessionID) }
        t3.consume(hit: h3, chain: &recv3, labelKey: lk3, now: t0)

        // a janela de RODADA antes de a cadeia existir
        var root2 = SessionRoot.begin(sharedSecret: Data(repeating: 0x71, count: 32)).root
        let lk = root2.nextRoundLabelKey()
        var t2 = RoundTrippedTable()
        try t2.registerRoundWindow(labelKey: lk, round: 1, session: root2.sessionID, contact: UUID(), mode: .compact, series: 2, now: t0)
    }

    @Test("removeRound, removePosition e a expiração por época (removeRoundAndPosition, expireByRound, consumedExpiresFromConsumption, supersedeKeepsConsumed, markConsumedWithoutSlideAndPurge)")
    func removalsAndExpiry() throws {
        var root = SessionRoot.begin(sharedSecret: Data(repeating: 0x77, count: 32)).root
        let contact = UUID()
        var table = RoundTrippedTable()
        let round1 = root.step(sharedSecret: Data(repeating: 0x78, count: 32))
        try table.register(chain: round1.chain, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        try table.registerRoundWindow(labelKey: round1.labelKey, round: 1, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        _ = root.step(sharedSecret: Data(repeating: 0x79, count: 32))
        let round3 = root.step(sharedSecret: Data(repeating: 0x7A, count: 32))
        try table.register(chain: round3.chain, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        let other = SessionRoot.begin(sharedSecret: Data(repeating: 0x7B, count: 32))
        try table.register(chain: other.aToB, session: other.root.sessionID, contact: contact, mode: .classic, series: 2, now: t0)
        table.removePosition(session: root.sessionID, round: 3, counter: 4)
        table.removeRound(session: root.sessionID, round: 1)
        // a recepção anterior com skipped key e a janela do passo esperado
        table.expire(now: t0.addingTimeInterval(24 * 3600 + 60),
                     live: [.init(session: root.sessionID, round: 1): .init(counter: .max, skipped: [6]),
                            .init(session: root.sessionID, round: 3): .init(counter: 0, skipped: [])])

        // a posição consumida expira 24 h depois do consumo; substituir não a reescreve; a skipped key usada marca sem deslizar
        let begun = SessionRoot.begin(sharedSecret: Data(repeating: 0x81, count: 32))
        let s = begun.root.sessionID
        var t2 = RoundTrippedTable()
        try t2.register(chain: begun.aToB, session: s, contact: UUID(), mode: .classic, series: 1, now: t0)
        guard case .hit(let hit) = t2.find(begun.aToB.label(form: .chain, keyID: k(.classic))) else { Issue.record("posição 0 não achada"); return }
        var chain = begun.aToB
        _ = chain.advance(sessionID: s)
        t2.consume(hit: hit, chain: &chain, labelKey: nil, now: t0)
        let live: [SessionLookupTable.SessionRound: SessionLookupTable.LiveReceive] = [.init(session: s, round: 0): .init(counter: 1, skipped: [])]
        t2.expire(now: t0.addingTimeInterval(23 * 3600), live: live)
        t2.supersede(session: s, now: t0.addingTimeInterval(23 * 3600))
        t2.expire(now: t0.addingTimeInterval(24 * 3600 + 60), live: live)
        t2.markConsumed(session: s, round: 0, counter: 3, now: t0)
        t2.removeRound(session: s, round: 0)
    }

    @Test("consume com a cadeia de outra época (consumeWithOtherEpochChain)")
    func consumeWithOtherEpochChain() throws {
        var rng = SplitMix64(state: 0xC7E1)
        let session = rand(16, using: &rng), contact = UUID(), lk = rand(32, using: &rng)
        var table = RoundTrippedTable()
        try table.registerRoundWindow(labelKey: lk, round: 1, session: session, contact: contact, mode: .compact, series: 1, now: t0)
        var other = SessionChain(direction: .aToB, round: 2, ck: rand(32, using: &rng), counter: 1, sessionID: session)
        let hit = SessionLookupTable.Hit(session: session, contact: contact, form: .round, mode: .compact, round: 1, counter: 0, series: 1, keyID: k(.compact))
        table.consume(hit: hit, chain: &other, labelKey: lk, now: t0)
    }

    @Test("o acceptStart com contato (o que sobrou das aberturas sem contato no nível da tabela; o resto está no SessionState.lookup, §62)")
    func acceptStartWithContact() {
        var table = RoundTrippedTable()
        let ana = UUID(), bia = UUID()
        let a2 = Data(repeating: 0xB2, count: 33), a1 = Data(repeating: 0xB1, count: 33)
        table.registerOpening(contact: ana, mode: .compact, publicKey: a2, series: 2, now: t0)
        let accepted6 = table.acceptStart(label: openLabel(a2, 0, .compact), publicKey: a2, session: sid(a2), now: t0)
        #expect(accepted6)
        table.registerOpening(contact: ana, mode: .compact, publicKey: a1, series: 1, now: t0)

        var t3 = RoundTrippedTable()
        let f2 = Data(repeating: 0xF2, count: 33), f1 = Data(repeating: 0xF1, count: 33)
        t3.registerOpening(contact: ana, mode: .classic, publicKey: f2, series: 2, now: t0)
        t3.registerOpening(contact: bia, mode: .classic, publicKey: f1, series: 1, now: t0)
        let accepted8 = t3.acceptStart(label: openLabel(f2, 0, .classic), publicKey: f2, session: sid(f2), now: t0)
        #expect(accepted8)
    }

    private func session(_ table: inout RoundTrippedTable, seed: UInt64, from: Int, contact: UUID) throws -> (sid: Data, chain: SessionChain) {
        var rng = SplitMix64(state: seed)
        let (root, initial) = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        var chain = initial
        for _ in 0..<from { _ = chain.advance(sessionID: root.sessionID) }
        try table.register(chain: chain, session: root.sessionID, contact: contact, mode: .quantum, series: 1, now: t0)
        return (root.sessionID, chain)
    }

    @Test("a borda por sessão, attach, createPosition, liveSessions e removeKey por modo (consumeBorderIsPerSession, maxCounterAndCountersFilterAll, attachCollisionWithAnotherPosition, liveSessionsCountsOnlyLive, removeKeyIsPerMode)")
    func keysAndBorders() throws {
        var table = RoundTrippedTable()
        let contact = UUID()
        let a = try session(&table, seed: 0x7501, from: 0, contact: contact)
        _ = try session(&table, seed: 0x7502, from: 50, contact: contact)
        guard case .hit(let h) = table.find(a.chain.label(form: .chain, keyID: k(.quantum))) else { Issue.record("sem acerto"); return }
        var recv = a.chain
        _ = recv.advance(sessionID: a.sid)
        table.consume(hit: h, chain: &recv, labelKey: nil, now: t0)
        try table.registerRoundWindow(labelKey: Data(repeating: 0x42, count: 32), round: 1, session: a.sid, contact: contact,
                                      mode: .quantum, series: 1, now: t0)
        for c in UInt32(1)..<8 { table.markConsumed(session: a.sid, round: 0, counter: c, now: t0) }
        table.supersede(session: a.sid, now: t0)

        // attach e createPosition
        var t2 = RoundTrippedTable()
        let other = Data(repeating: 0xE1, count: 32)
        t2.addKey(other, mode: .quantum)
        let key = k(.quantum), s = Data(repeating: 0x33, count: 16)
        let x = Data(repeating: 0x0A, count: 8), y = Data(repeating: 0x0B, count: 8)
        for (c, l) in [(UInt32(0), x), (1, y)] {
            try t2.createPosition(session: s, contact: contact, form: .chain, mode: .quantum, round: 0, counter: c, series: 1,
                                  now: t0, labels: [.init(label: l, keyID: key)])
        }
        #expect(throws: SessionLookupTable.TableError.labelCollision) { try t2.attach(.init(label: y, keyID: other), toPositionOf: x) }
        try t2.attach(.init(label: Data(repeating: 0x0C, count: 8), keyID: other), toPositionOf: x)
        t2.removeKey(other, mode: .quantum)

        // a MESMA chave nos dois modos; a purga do CLASSIC deixa a do COMPACT
        var rng = SplitMix64(state: 0x7409)
        let begun = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        var root = begun.root
        let compactChain = root.step(sharedSecret: rand(32, using: &rng)).chain
        let shared = rand(32, using: &rng)
        var t3 = RoundTrippedTable()
        t3.addKey(shared, mode: .classic)
        t3.addKey(shared, mode: .compact)
        try t3.register(chain: begun.aToB, session: root.sessionID, contact: contact, mode: .classic, series: 1, now: t0)
        try t3.register(chain: compactChain, session: root.sessionID, contact: contact, mode: .compact, series: 1, now: t0)
        t3.removeKey(shared, mode: .classic)
    }

    // MARK: SessionLookupTableStartWindowTests

    @Test("a janela do início: registerOpening, acceptStart no 3, nas bordas, a janela inteira aposentada e as recusas (registerWindow, acceptAtThree, acceptAtEdges, acceptRetiresWholeWindow, acceptRefusals)")
    func startWindow() throws {
        let session = Data(repeating: 0x5E, count: 16)
        func label(_ pk: Data, _ c: UInt32, _ mode: CryptoMode = .compact) -> Data { openLabel(pk, c, mode) }
        var table = RoundTrippedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xB1, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 2, now: t0)
        table.registerOpening(contact: UUID(), mode: .compact, publicKey: pk, series: 9, now: t0.addingTimeInterval(60))   // de novo: não reescreve
        let accepted9 = table.acceptStart(label: label(pk, 3), publicKey: pk, session: session, now: t0.addingTimeInterval(3600))
        #expect(accepted9)
        let older = Data(repeating: 0xB2, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: older, series: 1, now: t0.addingTimeInterval(3600))

        for c in [UInt32(0), 7] {
            var edge = RoundTrippedTable()
            edge.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
            let accepted10 = edge.acceptStart(label: label(pk, c), publicKey: pk, session: session, now: t0)
            #expect(accepted10)
        }

        var whole = RoundTrippedTable()
        let s1 = Data(repeating: 0xB4, count: 32), s2 = Data(repeating: 0xB5, count: 32)
        whole.registerOpening(contact: ana, mode: .compact, publicKey: s1, series: 1, now: t0)
        whole.registerOpening(contact: ana, mode: .compact, publicKey: s2, series: 2, now: t0)
        let accepted11 = whole.acceptStart(label: label(s2, 5), publicKey: s2, session: session, now: t0)
        #expect(accepted11)

        var refusals = RoundTrippedTable()
        let rpk = Data(repeating: 0xB6, count: 32)
        refusals.registerOpening(contact: ana, mode: .compact, publicKey: rpk, series: 1, now: t0)
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: 9, count: 32))
        try refusals.register(chain: chain, session: root.sessionID, contact: ana, mode: .compact, series: 1, now: t0)
        let accepted12 = refusals.acceptStart(label: Data(repeating: 0, count: 8), publicKey: rpk, session: session, now: t0)
        #expect(!accepted12)
        let accepted13 = refusals.acceptStart(label: label(rpk, 0), publicKey: rpk, session: SessionLookupTable.noSession, now: t0)
        #expect(!accepted13)
        let accepted15 = refusals.acceptStart(label: chain.label(form: .chain, keyID: k(.compact)), publicKey: rpk, session: session, now: t0)
        #expect(!accepted15)
        let accepted16 = refusals.acceptStart(label: label(rpk, 2), publicKey: rpk, session: session, now: t0)
        #expect(accepted16)
        let accepted17 = refusals.acceptStart(label: label(rpk, 2), publicKey: rpk, session: session, now: t0)
        #expect(!accepted17, "posição já lida")
        let accepted18 = refusals.acceptStart(label: label(rpk, 4), publicKey: rpk, session: Data(repeating: 0x60, count: 16), now: t0)
        #expect(!accepted18)
    }

    @Test("consumeStartPosition, a sessão zerada que nunca é alvo e as operações de sessão sobre o início (consumePosition, zeroedSessionIsNeverATarget, sessionOperationsReachStartPositions)")
    func startPositions() throws {
        let session = Data(repeating: 0x5E, count: 16)
        func label(_ pk: Data, _ c: UInt32) -> Data { openLabel(pk, c, .compact) }
        var table = RoundTrippedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xB8, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        guard case .hit(let unused) = table.find(label(pk, 1)) else { Issue.record("posição 1 fora da janela"); return }
        table.consumeStartPosition(hit: unused, openingPublic: pk, now: t0)   // inerte: sessão zerada
        let accepted19 = table.acceptStart(label: label(pk, 0), publicKey: pk, session: session, now: t0)
        #expect(accepted19)
        guard case .hit(let five) = table.find(label(pk, 5)) else { Issue.record("posição 5 fora da janela"); return }
        table.consumeStartPosition(hit: five, openingPublic: pk, now: t0)
        guard case .hit(let two) = table.find(label(pk, 2)) else { Issue.record("posição 2 fora da janela"); return }
        table.consumeStartPosition(hit: two, openingPublic: pk, now: t0)
        try table.registerRoundWindow(labelKey: Data(repeating: 1, count: 32), round: 1, session: session, contact: ana, mode: .compact, series: 1, now: t0)
        guard case .hit(let round) = table.find(SessionDerivation.roundLabel(lk: Data(repeating: 1, count: 32), counter: 0, keyID: k(.compact))) else {
            Issue.record("rodada 1 fora da tabela"); return
        }
        table.consumeStartPosition(hit: round, openingPublic: pk, now: t0)

        var zero = RoundTrippedTable()
        let zpk = Data(repeating: 0xB9, count: 32)
        zero.registerOpening(contact: UUID(), mode: .compact, publicKey: zpk, series: 1, now: t0)
        zero.markConsumed(session: SessionLookupTable.noSession, round: 0, counter: 0, now: t0)
        zero.removePosition(session: SessionLookupTable.noSession, round: 0, counter: 0)
        zero.removeRound(session: SessionLookupTable.noSession, round: 0)
        zero.supersede(session: SessionLookupTable.noSession, now: t0)

        let sup = Data(repeating: 0xBA, count: 32), unusedKey = Data(repeating: 0xBB, count: 32)
        var ops = RoundTrippedTable()
        ops.registerOpening(contact: ana, mode: .compact, publicKey: sup, series: 1, now: t0)
        ops.registerOpening(contact: ana, mode: .compact, publicKey: unusedKey, series: 1, now: t0)
        let accepted20 = ops.acceptStart(label: label(sup, 0), publicKey: sup, session: session, now: t0)
        #expect(accepted20)
        ops.supersede(session: session, now: t0)
        ops.removePosition(session: session, round: 0, counter: 4)
        ops.removeRound(session: session, round: 0)
    }

    @Test("removeOpening, o registro com contato (o que o pairGroup faz na tabela, no lugar do antigo pairOpenings) e a expiração das posições de início (removeAndCollide, pairWholeWindow, expireStartPositions)")
    func removePairExpire() {
        let session = Data(repeating: 0x5E, count: 16)
        func label(_ pk: Data, _ c: UInt32) -> Data { openLabel(pk, c, .compact) }
        var table = RoundTrippedTable()
        let ana = UUID(), bia = UUID()
        let pk = Data(repeating: 0xBC, count: 32), used = Data(repeating: 0xBD, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .compact, publicKey: used, series: 2, now: t0)
        let accepted21 = table.acceptStart(label: label(used, 1), publicKey: used, session: session, now: t0)
        #expect(accepted21)
        table.removeOpening(publicKey: pk, mode: .compact)
        table.removeOpening(publicKey: used, mode: .compact)

        var pair = RoundTrippedTable()
        let p1 = Data(repeating: 0xBF, count: 32), hers = Data(repeating: 0xC0, count: 32)
        pair.registerOpening(contact: bia, mode: .compact, publicKey: hers, series: 1, now: t0)
        pair.registerOpening(contact: ana, mode: .compact, publicKey: p1, series: 1, now: t0)

        var exp = RoundTrippedTable()
        let unused = Data(repeating: 0xC1, count: 32), e = Data(repeating: 0xC2, count: 32)
        exp.registerOpening(contact: ana, mode: .compact, publicKey: unused, series: 1, now: t0)
        exp.registerOpening(contact: ana, mode: .compact, publicKey: e, series: 1, now: t0)
        let accepted22 = exp.acceptStart(label: label(e, 3), publicKey: e, session: session, now: t0)
        #expect(accepted22)
        exp.expire(now: t0.addingTimeInterval(24 * 3600 + 1), live: [.init(session: session, round: 0): .init(counter: 4, skipped: [1])])
        exp.expire(now: t0.addingTimeInterval(24 * 3600 + 1), live: [:])
    }

    // MARK: EnvelopeTableScenarioTests (o estado inteiro, grupos e sessões incluídos)

    @Test("(c) a posição consumida por um rótulo, com duas chaves: a CADEIA (c1) e o aceite do primeiro início (c2)")
    func envelopeC() throws {
        let keyID2 = Data(repeating: 0xC2, count: 32)
        var rng = SplitMix64(state: 0x19180C1)
        let (root, aToB0) = SessionRoot.begin(sharedSecret: rand(32, using: &rng))
        let contact = UUID()
        var table = RoundTrippedTable()
        table.addKey(keyID2, mode: .compact)
        try table.register(chain: aToB0, session: root.sessionID, contact: contact, mode: .compact, series: 1, now: SessionPair.now)
        guard case .hit(let hit) = table.find(aToB0.label(form: .chain, keyID: k(.compact))) else { Issue.record("esperava .hit na chave 1"); return }
        var chain = aToB0
        _ = chain.advance(sessionID: root.sessionID)
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: SessionPair.now)

        var t2 = RoundTrippedTable()
        t2.addKey(keyID2, mode: .compact)
        let publicKey = Data(repeating: 0x09, count: 32)
        t2.registerOpening(contact: contact, mode: .compact, publicKey: publicKey, series: 1, now: SessionPair.now)
        let accepted = t2.acceptStart(label: SessionDerivation.openingLabel(publicKey: publicKey, counter: 0, keyID: k(.compact)),
                                      publicKey: publicKey, session: Data(repeating: 0xAA, count: 16), now: SessionPair.now)
        #expect(accepted)
    }

    @Test("(i2, i3, i5) entre a fase A e a C a sessão é substituída, a posição some, o prazo a encerra: o estado da Bia volta igual do codec em cada passo")
    func envelopeBetweenAAndC() throws {
        for scenario in ["supersede", "removePosition", "close"] {
            var p = try SessionPair.make()
            let sid = try p.start(.compact)
            roundTrips(p.bia.state, "\(scenario): depois do início")
            let msg = try p.ana.send("olá", sid)
            guard case .found(let found) = SessionCipher.locate(msg, state: p.bia.state) else { Issue.record("esperava .found"); return }
            guard case .hit(let hit) = found.lookup else { Issue.record("esperava .hit"); return }
            var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))
            switch scenario {
            case "supersede": p.bia.state.table.supersede(session: sid, now: SessionPair.now)
            case "removePosition": p.bia.state.table.removePosition(session: sid, round: hit.round, counter: hit.counter)
            default: p.bia.state.table.close(session: sid, now: SessionPair.now)
            }
            roundTrips(p.bia.state, "\(scenario): depois da mutação entre A e C")
            _ = try? p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver())
            roundTrips(p.bia.state, "\(scenario): depois do receive")
        }
    }

    @Test("(i4) o grupo é pareado entre a fase A e a C: o estado volta igual do codec antes, depois do pareamento e depois do receive")
    func envelopeI4() throws {
        var p = try SessionPair.make()
        p.bia.state.groups[0].pairedContact = nil
        p.bia.state.table = SessionPair.keyedTable(p.bia)
        roundTrips(p.bia.state, "i4: grupo sem par")
        let payload = try p.ana.cipher.start(SessionPair.body("sem par"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        guard case .found(let found) = SessionCipher.locate(payload, state: p.bia.state) else { Issue.record("esperava .found"); return }
        var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))
        #expect(try p.bia.state.pairGroup(inviteID: p.bia.state.groups[0].id, contact: p.anaOnBia, now: SessionPair.now) == .paired)
        roundTrips(p.bia.state, "i4: depois do pareamento")
        guard case .message = try p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver()) else { Issue.record("esperava .message"); return }
        roundTrips(p.bia.state, "i4: depois do receive")
        roundTrips(p.ana.state, "i4: o estado da Ana")
    }

    @Test("(q) registerKey: o estado de sessão volta igual do codec antes e depois de cada passo (a consumida, a recepção anterior, o início, a chave nova)")
    func envelopeQ() throws {
        var (state, contactA, _) = try TestFixtures.makeSessionState()
        roundTrips(state, "q: o estado de partida")
        let s1 = try #require(state.sessions.first { $0.mode == .quantum && $0.initiatedByMe })
        state.table.markConsumed(session: s1.sessionID, round: 1, counter: 0, now: SessionPair.now)
        roundTrips(state, "q: markConsumed")
        try state.table.registerRoundWindow(labelKey: Data(repeating: 0x51, count: 32), round: 0, session: s1.sessionID, contact: contactA,
                                            mode: .quantum, series: s1.series, now: SessionPair.now)
        roundTrips(state, "q: a recepção anterior")
        let openingPub = try #require(state.groups.first?.openings.first { $0.key.publicKey.mode == .quantum && $0.series == 1 })
            .key.publicKey.rawRepresentation
        state.table.registerOpening(contact: contactA, mode: .quantum, publicKey: openingPub, series: 1, now: SessionPair.now)
        roundTrips(state, "q: o início")
        try state.registerKey(Data(repeating: 0x71, count: 32), mode: .quantum, now: SessionPair.now)
        roundTrips(state, "q: registerKey")
    }
}
