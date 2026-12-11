import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("SessionState — ciclo (§19.14): expiração, consumo, duas sessões, reserva, zeragem")
struct SessionStateTests {
    private let t0: UInt64 = 1_700_000_000
    private let oneDay: UInt64 = 86_400
    private func date(_ s: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(s)) }

    /// O rótulo do contador 0 da janela de início de uma abertura (§19.17.3), e um id de sessão de teste por abertura.
    private func label0(_ p: PendingOpening) -> Data {
        SessionDerivation.openingLabel(publicKey: p.publicKeyBytes, counter: 0, keyID: TestFixtures.sessionKeyID(p.opening.key.publicKey.mode))
    }
    private func sid(_ publicKey: Data) -> Data { Data(SHA256.hash(data: publicKey).prefix(16)) }

    @Test("expire — grupo vencido SEM parear some; o pareado fica mesmo vencido")
    func expireUnpairedGroup() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        #expect(w.state.groups.count == 2)
        w.state.expire(now: date(t0 + 31 * 86_400))
        #expect(w.state.groups.count == 1)
        #expect(w.state.groups[0].pairedContact == w.contactA)
    }

    @Test("expire — skipped key com mais de 24 h some; com menos fica")
    func expireSkipped() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        #expect(w.state.sessions[0].skipped.count == 1)
        w.state.expire(now: date(t0 + 24 * 3600))
        #expect(w.state.sessions[0].skipped.count == 1)
        w.state.expire(now: date(t0 + 24 * 3600 + 1))
        #expect(w.state.sessions[0].skipped.count == 0)
    }

    @Test("consumeOpening — devolve a privada e remove SÓ (modo, série); a série 2 do mesmo modo fica; repetir dá nil")
    func consumeRemovesOnlyOne() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let id = w.state.groups[0].id
        let before = w.state.unusedOpenings(for: w.contactA)
        #expect(before[0x03] == 2)
        let key = w.state.consumeOpening(inviteID: id, mode: 0x03, series: 1)
        #expect(key != nil && key?.modeTag == 0x03)
        #expect(w.state.unusedOpenings(for: w.contactA)[0x03] == 1)
        #expect(w.state.unusedOpenings(for: w.contactA)[0x01] == 2)
        #expect(w.state.consumeOpening(inviteID: id, mode: 0x03, series: 1) == nil)
    }

    @Test("upsertSession — por (contato, modo) uma por lado: início novo do mesmo lado substitui e marca a anterior; o outro lado e os outros modos coexistem")
    func newStartSameSideReplacesAndCrossingCoexists() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let old = w.state.sessions[0]   // (A, quântico, iniciada por mim, série 1): o fixture registrou a recepção dela
        let oldLabel = try #require(old.recv).chain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.quantum))
        #expect(w.state.table.find(oldLabel) != .miss)
        func fresh(_ contact: UUID, _ mode: CryptoMode, byMe: Bool, series: UInt32) throws -> StoredSession {
            let begun = SessionRoot.begin(sharedSecret: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
            var root = begun.root
            let step = root.step(sharedSecret: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
            // quem iniciou envia na rodada 0 e recebe o passo da 1; o outro, ao contrário. Os dois envios estão reconhecidos:
            // sobra a `ekDevida`, do tamanho do modo.
            let send = byMe ? StoredSession.Send(chain: begun.aToB, acknowledged: true)
                            : StoredSession.Send(chain: step.chain, acknowledged: true)
            let recv = byMe ? StoredSession.Receive(chain: step.chain, labelKey: step.labelKey)
                            : StoredSession.Receive(chain: begun.aToB, labelKey: nil)
            // quem recebeu ainda está na rodada 0 da recepção: guarda a abertura pública de que a janela de início desliza (§19.17.3)
            return try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: byMe,
                                     sessionID: root.sessionID, root: root, send: send, recv: recv, previousReceiveRound: nil,
                                     dk: nil, ekOwed: Data(count: SessionEnvelopeCodec.sizes(mode: mode).ek), pending: nil,
                                     startPending: nil,
                                     startOpening: byMe ? nil : Data(count: StoredSession.openingPublicSize(mode: mode)),
                                     lastAccepted: t0, lastSent: t0, skipped: [])
        }
        w.state.upsertSession(try fresh(w.contactA, .quantum, byMe: true, series: 5), now: date(t0))
        #expect(w.state.table.find(oldLabel) == .earlierSession(series: 1), "as entradas da substituída respondem sessãoAnterior")
        w.state.upsertSession(try fresh(w.contactA, .classic, byMe: true, series: 1), now: date(t0))
        w.state.upsertSession(try fresh(w.contactA, .quantum, byMe: false, series: 1), now: date(t0))
        let mine = w.state.sessions.filter { $0.contact == w.contactA }
            .map { "\($0.mode)-\($0.initiatedByMe)-\($0.series)" }.sorted()
        #expect(mine == ["classic-false-2", "classic-true-1", "quantum-false-1", "quantum-true-5"])
        #expect(w.state.sessions.filter { $0.contact == w.contactB }.count == 1)
        // gravar de novo a MESMA sessão (atualização da cadeia) não marca a própria tabela como anterior
        let live = try #require(w.state.sessions.first(where: { $0.contact == w.contactA && $0.mode == .classic && !$0.initiatedByMe }))
        // a rodada 0 só tem posições de INÍCIO (§19.17.3): a próxima da recepção dela é a do contador 1
        let liveLabel = SessionDerivation.openingLabel(publicKey: try #require(live.startOpening), counter: 1,
                                                        keyID: TestFixtures.sessionKeyID(.classic))
        #expect(w.state.table.find(liveLabel) != .miss)
        w.state.upsertSession(live, now: date(t0))
        guard case .hit = w.state.table.find(liveLabel) else {
            Issue.record("upsertSession da MESMA sessão marcou a própria tabela como sessãoAnterior"); return
        }
        #expect(w.state.sessions.filter { $0.contact == w.contactB }.count == 1)
    }

    @Test("retireOpenings — tira do grupo pareado só as do modo pedido com série menor; os outros modos ficam")
    func retireOpeningsRemovesOnlyLowerSameMode() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        w.state.retireOpenings(contact: w.contactA, mode: 0x03, below: 2)
        let reserve = w.state.unusedOpenings(for: w.contactA)
        #expect(reserve[0x03] == 1)
        #expect(reserve[0x01] == 2 && reserve[0x02] == 2)
        #expect(w.state.groups[0].openings.contains { $0.key.modeTag == 0x03 && $0.series == 2 })
    }

    @Test("expire — o grupo vencido sem parear sai e a busca derivada deixa de achar as aberturas dele (sem posição a retirar, §62); as do grupo pareado continuam achadas depois de 31 dias")
    func expireDropsUnpairedGroupFromTheDerivedSearch() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        func labels(_ o: IssuedOpening) -> [Data] {
            let keyID = TestFixtures.sessionKeyID(o.key.publicKey.mode)
            return (0..<SessionDerivation.openingWindow).map {
                SessionDerivation.openingLabel(publicKey: o.key.publicKey.rawRepresentation, counter: $0, keyID: keyID)
            }
        }
        let paired = w.state.groups[0], unpaired = w.state.groups[1]
        for o in paired.openings {   // o grupo não pareado não tem posição: a busca derivada o acha
            let mode: CryptoMode = o.key.modeTag == 0x01 ? .classic : (o.key.modeTag == 0x02 ? .compact : .quantum)
            w.state.table.registerOpening(contact: w.contactA, mode: mode, publicKey: o.key.publicKey.rawRepresentation,
                                          series: o.series, now: date(t0))
        }
        #expect(unpaired.openings.allSatisfy { labels($0).allSatisfy { w.state.lookup($0) != .miss } }, "o controle: antes de vencer a busca derivada acha")
        w.state.expire(now: date(t0 + 31 * 86_400))
        // a janela INTEIRA de cada abertura (§19.17.3): as `openingWindow` posições do grupo vencido saem, as do pareado ficam
        #expect(unpaired.openings.allSatisfy { labels($0).allSatisfy { w.state.lookup($0) == .miss } })
        #expect(paired.openings.allSatisfy { labels($0).allSatisfy { w.state.table.find($0) != .miss } })
    }

    @Test("StoredSession.init — `maxSkippedPerRound` skipped keys numa rodada e `maxSkipped` na sessão são aceitas; uma a mais em cada teto → .tooManySkipped")
    func tooManySkippedInit() throws {
        let w = try TestFixtures.makeSessionState(now: t0)
        let s: StoredSession = w.state.sessions[0]
        let r: StoredSession.Receive = try #require(s.recv)
        let b = UInt32(StoredSession.maxSkippedPerRound)
        // a s1 na recepção da rodada 3, no contador `b` (as puladas dela vão até `b` − 1), com a rodada 1 como a anterior
        func build(_ counts: [(round: UInt32, count: UInt32)]) throws -> StoredSession {
            let recv = StoredSession.Receive(chain: SessionChain(direction: r.chain.direction, round: 3, ck: r.chain.ck,
                                                                 counter: b, sessionID: r.chain.sessionID), labelKey: r.labelKey)
            let skipped: [SkippedKey] = counts.flatMap { entry -> [SkippedKey] in
                (0..<entry.count).map { SkippedKey(round: entry.round, counter: $0, mk: Data(count: 32), registeredAt: t0) }
            }
            return try StoredSession(contact: s.contact, series: s.series, mode: s.mode, initiatedByMe: s.initiatedByMe,
                                     sessionID: s.sessionID, root: SessionRoot(rk: s.root.rk, sessionID: s.root.sessionID, round: 3),
                                     send: s.send, recv: recv, previousReceiveRound: 1, dk: s.dk, ekOwed: s.ekOwed, pending: s.pending,
                                     startPending: s.startPending, startOpening: s.startOpening, lastAccepted: t0, lastSent: t0, skipped: skipped)
        }
        #expect(try build([(round: 1, count: b)]).skipped.count == StoredSession.maxSkippedPerRound)
        #expect(throws: SessionStateError.tooManySkipped) { try build([(round: 1, count: b + 1)]) }   // abaixo do teto da sessão: só a regra por rodada recusa
        #expect(try build([(round: 1, count: b), (round: 3, count: b)]).skipped.count == StoredSession.maxSkipped)
        // nenhuma rodada passa do teto dela; sem o da sessão, a chave da rodada 2 daria `skippedRound`
        #expect(throws: SessionStateError.tooManySkipped) { try build([(round: 1, count: b), (round: 2, count: 1), (round: 3, count: b)]) }
    }

    @Test("scrub — zera a MEMÓRIA FÍSICA do rk da 1ª sessão (ponteiro capturado antes, endereço estável, buffer vivo) e solta os grupos")
    func scrubZerosPhysicalState() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let addr = w.state.sessions[0].root.rk.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        let p = UnsafeRawPointer(bitPattern: addr)!
        #expect((0..<32).contains { p.load(fromByteOffset: $0, as: UInt8.self) != 0 })
        w.state.scrub()
        let after = w.state.sessions[0].root.rk.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(after == addr, "scrub trocou o buffer em vez de zerar in-place")
        #expect((0..<32).allSatisfy { p.load(fromByteOffset: $0, as: UInt8.self) == 0 }, "rk não zerado in-place")
        let send = try #require(w.state.sessions[0].send), recv = try #require(w.state.sessions[0].recv)
        let pending = try #require(w.state.sessions[1].pending)
        #expect(send.chain.ck.allSatisfy { $0 == 0 }, "ck de envio não zerado")
        #expect(recv.chain.ck.allSatisfy { $0 == 0 }, "ck de recepção não zerado")
        #expect(recv.labelKey?.allSatisfy { $0 == 0 } == true, "LK da recepção não zerada")
        #expect(pending.labelKey.allSatisfy { $0 == 0 }, "LK do passo pendente não zerada")
        #expect(w.state.sessions[1].dk == nil, "dk do passo não solto")
        #expect(w.state.sessions[0].skipped.allSatisfy { $0.mk.allSatisfy { $0 == 0 } }, "skipped key não zerada")
        // §19.17.5: a assinatura do início pendente (s3) é zerada com o resto
        #expect(try #require(w.state.sessions[2].startPending).signature.allSatisfy { $0 == 0 }, "assinatura do início pendente não zerada")
        #expect(w.state.groups.isEmpty)
        withExtendedLifetime(w) {}
    }

    @Test("F8 — 24 h depois, a próxima mensagem de cada sessão viva continua achável")
    func expireKeepsLiveReceiveWindows() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // a próxima posição de cada recepção viva: na rodada 0, a de INÍCIO pela abertura pública da sessão (§19.17.3); depois, a de CADEIA
        let next: [Data] = try w.state.sessions.compactMap { s in
            guard let recv = s.recv else { return nil }
            let keyID = TestFixtures.sessionKeyID(s.mode)
            guard recv.chain.round == 0 else { return recv.chain.label(form: .chain, keyID: keyID) }
            return SessionDerivation.openingLabel(publicKey: try #require(s.startOpening), counter: recv.chain.counter, keyID: keyID)
        }
        #expect(next.count == 2)
        w.state.expire(now: date(t0 + 24 * 3600 + 60))
        for (i, label) in next.enumerated() {
            #expect(w.state.table.find(label) != .miss, "a sessão \(i) deixou de achar a próxima mensagem")
        }
    }

    @Test("F8 — a entrada da posição pulada vive o TTL da skipped key dela, contado do registro da skipped key")
    func expireSkippedEntryFollowsSkippedKey() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // s1: recepção na rodada 1, contador 5; a tabela tem os contadores 0…`receiveWindow` − 1 dela, registrados em t0
        let sid = w.state.sessions[0].sessionID
        let chainEntries = w.state.table.allPositions.filter { $0.session == sid && $0.form == .chain }
        func label(_ counter: UInt32) throws -> Data { try #require(chainEntries.first(where: { $0.counter == counter })).smallestLabel }
        let l2 = try label(2), l3 = try label(3), l5 = try label(5)
        w.state.sessions[0].skipped = [SkippedKey(round: 1, counter: 2, mk: Data(count: 32), registeredAt: t0),
                                       SkippedKey(round: 1, counter: 3, mk: Data(count: 32), registeredAt: t0 + 23 * 3600)]
        w.state.expire(now: date(t0 + 24 * 3600 + 60))
        #expect(w.state.sessions[0].skipped.map(\.counter) == [3])
        #expect(w.state.table.find(l3) != .miss, "a skipped key do 3 vale até t0+47h: a entrada dela fica")
        #expect(w.state.table.find(l2) == .miss, "a skipped key do 2 venceu: a entrada sai junto")
        #expect(w.state.table.find(l5) != .miss, "a janela à frente da recepção viva fica")
    }

    @Test("C5b — SessionState.expire poupa a janela de RODADA do passo que cada sessão com dk espera (s2: rodada 2; s3: rodada 1)")
    func expireKeepsExpectedStepWindows() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let expected = w.state.sessions.filter { $0.dk != nil }
            .map { SessionDerivation.roundLabel(lk: $0.root.nextRoundLabelKey(), counter: 0, keyID: TestFixtures.sessionKeyID($0.mode)) }
        #expect(expected.count == 2)
        w.state.expire(now: date(t0 + 24 * 3600 + 60))
        for (i, label) in expected.enumerated() {
            #expect(w.state.table.find(label) != .miss, "a janela do passo esperado \(i) expirou")
        }
    }

    @Test("C5b — SessionState.expire trata a recepção anterior como época sem janela à frente: só a posição com skipped key fica")
    func expirePreviousReceiveKeepsOnlySkipped() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // s1: recepção na rodada 1, contador 5, skipped key (1, 3); a tabela tem os contadores 0…`receiveWindow` − 1 dela
        let sid = w.state.sessions[0].sessionID
        let chainEntries = w.state.table.allPositions.filter { $0.session == sid && $0.form == .chain }
        func label(_ counter: UInt32) throws -> Data { try #require(chainEntries.first(where: { $0.counter == counter })).smallestLabel }
        let l3 = try label(3), l5 = try label(5)
        // a rodada 1 vira a recepção anterior (estado montado à mão, sem o init: aqui só importa o que o expire lê)
        w.state.sessions[0].previousReceiveRound = 1
        w.state.sessions[0].recv = nil
        w.state.expire(now: date(t0 + 60))
        #expect(w.state.table.find(l3) != .miss, "a posição 3 tem skipped key: fica")
        #expect(w.state.table.find(l5) == .miss, "a recepção anterior não tem janela à frente: a posição 5 sai")
    }

    @Test("C5c — SessionState.expire repassa à tabela TODAS as skipped keys vivas da época: as duas posições puladas continuam achadas")
    func expireKeepsEverySkippedKeyEntry() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        // s1: recepção na rodada 1, contador 5; a tabela tem os contadores 0…`receiveWindow` − 1 dela, registrados em t0
        let sid = w.state.sessions[0].sessionID
        let chainEntries = w.state.table.allPositions.filter { $0.session == sid && $0.form == .chain }
        func label(_ counter: UInt32) throws -> Data { try #require(chainEntries.first(where: { $0.counter == counter })).smallestLabel }
        let l2 = try label(2), l3 = try label(3)
        w.state.sessions[0].skipped = [SkippedKey(round: 1, counter: 2, mk: Data(count: 32), registeredAt: t0 + 3600),
                                       SkippedKey(round: 1, counter: 3, mk: Data(count: 32), registeredAt: t0 + 3600)]
        w.state.expire(now: date(t0 + 2 * 3600))
        #expect(w.state.sessions[0].skipped.map(\.counter) == [2, 3])
        #expect(w.state.table.find(l2) != .miss, "a skipped key do 2 está viva: a entrada dela fica")
        #expect(w.state.table.find(l3) != .miss, "a skipped key do 3 está viva: a entrada dela fica")
    }

    // ===== D2.3a2: as operações da fachada — cruzamento, reposição, convite, pareamento e remoção (§19.7, §19.12–§19.15) =====

    /// Uma sessão recém-aberta, válida para o `StoredSession.init`: quem iniciou tem o envio da rodada 0 e a `dk`; quem recebeu, a
    /// recepção da rodada 0 e a `ek_devida` — o que o `start` e o `receiveStart` do cifrador gravam.
    /// `acknowledgedByPeer` (só com `mine`): o outro já deu o passo 1 na minha sessão — envio reconhecido, recepção da rodada 1
    /// com a `LK` dela, `ek_devida` no lugar da `dk`: o que o `receiveStep` do cifrador grava. É a sessão COMPROVADA de quem iniciou.
    private func fresh(_ contact: UUID, _ mode: CryptoMode, series: UInt32, mine: Bool,
                       acknowledgedByPeer: Bool = false) throws -> StoredSession {
        let begun = SessionRoot.begin(sharedSecret: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let dk = try SessionKEM.generateRatchetKey(mode: mode)
        if mine, acknowledgedByPeer {
            var root = begun.root
            let step = root.step(sharedSecret: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
            return try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: true, sessionID: root.sessionID,
                                     root: root, send: .init(chain: begun.aToB, acknowledged: true),
                                     recv: .init(chain: step.chain, labelKey: step.labelKey), previousReceiveRound: nil,
                                     dk: nil, ekOwed: SessionKEM.envelopeBytes(of: dk), pending: nil,
                                     startPending: nil, startOpening: nil, lastAccepted: t0, lastSent: t0, skipped: [])
        }
        // §19.17.5 e §19.17.3: quem iniciou e ainda não foi reconhecido guarda o início pendente e a abertura pública; quem recebeu,
        // na rodada 0, só a abertura pública
        let sizes = SessionEnvelopeCodec.sizes(mode: mode)
        let opening = Data(count: StoredSession.openingPublicSize(mode: mode))
        let start = StoredSession.StartPending(enc: Data(count: sizes.enc), ekInitial: SessionKEM.envelopeBytes(of: dk),
                                               signature: Data(count: sizes.sig), signedBodyHash: nil)
        return try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: mine, sessionID: begun.root.sessionID,
                                 root: begun.root, send: mine ? .init(chain: begun.aToB, acknowledged: false) : nil,
                                 recv: mine ? nil : .init(chain: begun.aToB, labelKey: nil), previousReceiveRound: nil,
                                 dk: mine ? dk : nil, ekOwed: mine ? nil : SessionKEM.envelopeBytes(of: dk), pending: nil,
                                 startPending: mine ? start : nil, startOpening: opening, lastAccepted: t0, lastSent: t0, skipped: [])
    }

    @Test("sendableSession — sem sessão é nil; uma só vale de qualquer lado; de duas, a de série maior; no empate, a iniciada pela raiz menor; outro contato e outro modo não contam")
    func sendableSessionCrossing() throws {
        let a = UUID(), b = UUID()
        var s = SessionState()
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == nil)
        let mine3 = try fresh(a, .compact, series: 3, mine: true)
        s.upsertSession(mine3, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: false) == mine3.sessionID)
        let theirs5 = try fresh(a, .compact, series: 5, mine: false)
        s.upsertSession(theirs5, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == theirs5.sessionID, "a série maior não venceu")
        s.upsertSession(try fresh(b, .compact, series: 9, mine: true), now: date(t0))
        s.upsertSession(try fresh(a, .quantum, series: 9, mine: true), now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == theirs5.sessionID, "outro contato ou outro modo contou")
        // §19.17.6 — a sessão COMPROVADA: a que o outro demonstrou ter (iniciada por ele, ou a minha em que já recebi passo dele).
        // A minha recém-iniciada ainda não é comprovada: NÃO vence a dele, nem com a minha raiz menor, nem com série maior.
        let mine5 = try fresh(a, .compact, series: 5, mine: true)
        s.upsertSession(mine5, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == theirs5.sessionID, "a minha não comprovada venceu a dele no empate")
        let mine7 = try fresh(a, .compact, series: 7, mine: true)
        s.upsertSession(mine7, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == theirs5.sessionID, "a minha não comprovada venceu pela série")
        // as duas comprovadas (ele reconheceu a minha): volta a regra de sempre — série maior; no empate, a raiz menor
        let proven7 = try fresh(a, .compact, series: 7, mine: true, acknowledgedByPeer: true)
        s.upsertSession(proven7, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: false) == proven7.sessionID, "entre comprovadas, a série maior não venceu")
        let proven5 = try fresh(a, .compact, series: 5, mine: true, acknowledgedByPeer: true)
        s.upsertSession(proven5, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: true) == proven5.sessionID, "no empate entre comprovadas, a minha raiz é a menor")
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: false) == theirs5.sessionID, "no empate entre comprovadas, a raiz dele é a menor")
    }

    @Test("sendableSession — só com sessões NÃO comprovadas vale a regra de sempre entre todas (§19.17.6)")
    func sendableSessionNoneProven() throws {
        let a = UUID()
        var s = SessionState()
        let mine3 = try fresh(a, .compact, series: 3, mine: true)
        s.upsertSession(mine3, now: date(t0))
        #expect(s.sendableSession(contact: a, mode: .compact, myRootPrecedes: false) == mine3.sessionID)
    }

    @Test("pendingStartOpening (SPEC-172) — a abertura a que o meu INÍCIO pendente foi selado; nil para a sessão do contato, para a minha já reconhecida e para o id que não existe")
    func pendingStartOpeningOnlyForMyPendingStart() throws {
        let a = UUID()
        var s = SessionState()
        let pending = try fresh(a, .compact, series: 1, mine: true)
        let theirs = try fresh(a, .quantum, series: 1, mine: false)
        let proven = try fresh(a, .classic, series: 1, mine: true, acknowledgedByPeer: true)
        for session in [pending, theirs, proven] { s.upsertSession(session, now: date(t0)) }
        let sealedTo = try #require(pending.startOpening)
        #expect(sealedTo.count == StoredSession.openingPublicSize(mode: .compact))
        #expect(s.pendingStartOpening(session: pending.sessionID) == sealedTo, "o INÍCIO pendente é meu: devolve a abertura a que foi selado")
        #expect(theirs.startOpening != nil, "a premissa: a sessão do contato também guarda a abertura (a rodada 0 dela)")
        #expect(s.pendingStartOpening(session: theirs.sessionID) == nil, "a sessão do contato não é INÍCIO pendente meu")
        #expect(proven.startOpening == nil, "a premissa: a minha reconhecida já não guarda a abertura")
        #expect(s.pendingStartOpening(session: proven.sessionID) == nil, "a minha reconhecida não é INÍCIO pendente")
        #expect(s.pendingStartOpening(session: Data(count: 16)) == nil, "o id que não existe")
    }

    @Test("repositionSeries — sem convite meu (marca d'água abaixo de 2) não repõe; com duas no modo não repõe; abaixo, a série sai da maior entre a marca d'água e o grupo; sem grupo, da marca d'água; outro modo não conta; no teto, nil")
    func repositionSeriesRule() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = w.contactA, b = w.contactB
        #expect(w.state.repositionSeries(contact: a, mode: .quantum, issuedHighWater: 2) == nil, "com a reserva de duas, repôs")
        _ = w.state.consumeOpening(inviteID: w.state.groups[0].id, mode: 0x03, series: 1)
        #expect(w.state.repositionSeries(contact: a, mode: .quantum, issuedHighWater: 1) == nil, "repôs sem convite meu")
        #expect(w.state.repositionSeries(contact: a, mode: .quantum, issuedHighWater: 2) == 3)
        #expect(w.state.repositionSeries(contact: a, mode: .quantum, issuedHighWater: 7) == 8)
        #expect(w.state.repositionSeries(contact: a, mode: .classic, issuedHighWater: 7) == nil, "o consumo de outro modo contou")
        try w.state.addReposition(try PendingOpening.make(mode: .quantum, series: 12), contact: a, now: date(t0))
        _ = w.state.consumeOpening(inviteID: w.state.groups[0].id, mode: 0x03, series: 2)
        #expect(w.state.repositionSeries(contact: a, mode: .quantum, issuedHighWater: 7) == 13, "a maior do grupo não contou")
        #expect(w.state.repositionSeries(contact: b, mode: .compact, issuedHighWater: 5) == 6)
        #expect(w.state.repositionSeries(contact: b, mode: .compact, issuedHighWater: 0) == nil)
        #expect(w.state.repositionSeries(contact: b, mode: .compact, issuedHighWater: .max) == nil)
    }

    @Test("PendingOpening — em cada modo, a pública do convite (de que saem os rótulos da janela de início), a série e a reposição (série BE ‖ pública); o convite são seis, na ordem fixa da §19.13, todas diferentes")
    func pendingOpenings() throws {
        for (mode, size) in [(CryptoMode.classic, 33), (.compact, 32), (.quantum, 1216)] {
            let p = try PendingOpening.make(mode: mode, series: 7)
            let pub = p.opening.key.publicKey.rawRepresentation
            #expect(pub.count == size)
            #expect(p.opening.series == 7)
            #expect(p.inviteOpening == InviteOpening(key: p.opening.key.publicKey, series: 7))
            #expect(p.inviteOpening.key.mode == mode)
            #expect(p.reposted == Data([0x00, 0x00, 0x00, 0x07]) + pub)
            #expect(p.publicKeyBytes == pub)
        }
        let six = try PendingOpening.invite()
        #expect(six.map(\.opening.key.modeTag) == [0x01, 0x01, 0x02, 0x02, 0x03, 0x03])
        #expect(six.map(\.opening.series) == [1, 2, 1, 2, 1, 2])
        #expect(Set(six.map { label0($0) }).count == 6)
    }

    @Test("addInviteGroup — sem contato: o grupo entra com id, validade, convite respondido e as seis, sem posição na tabela, e cada rótulo derivado pelo lookup sai .unpairedOpening; rótulo já ocupado na tabela das sessões ou id inválido recusam sem mudar nada")
    func addInviteGroupUnpaired() throws {
        var s = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let six = try PendingOpening.invite()
        let id = Data(repeating: 0x5A, count: 16), used = Data(repeating: 0x5B, count: 16)
        try s.addInviteGroup(id: id, notAfter: t0 + 30 * 86_400, usedInviteID: used, openings: six, pairedWith: nil, now: date(t0))
        #expect(s.groups.count == 1)
        #expect(s.groups[0].id == id && s.groups[0].notAfter == t0 + 30 * 86_400 && s.groups[0].usedInviteID == used)
        #expect(s.groups[0].pairedContact == nil && s.groups[0].openings == six.map(\.opening))
        for p in six {
            #expect(s.lookup(label0(p)) == .unpairedOpening(mode: p.opening.key.publicKey.mode, series: p.opening.series, counter: 0, keyID: TestFixtures.sessionKeyID(p.opening.key.publicKey.mode)))
        }
        #expect(s.table.allPositions.isEmpty, "o grupo não pareado não deixa posição na tabela (§62): a busca deriva a janela de cada abertura")
        // o rótulo ocupado é o da TABELA das sessões (a conferência `collides` fica, §62): a mesma abertura em dois convites não pareados passa
        // aqui, e a busca a dá como `.miss` (a colisão não escolhe um grupo, `lookupCollisionIsMiss`)
        s.table.registerOpening(contact: UUID(), mode: six[0].opening.key.publicKey.mode, publicKey: six[0].publicKeyBytes, series: 9, now: date(t0))
        let before = s
        #expect(throws: SessionLookupTable.TableError.labelCollision) {
            try s.addInviteGroup(id: Data(repeating: 0x5C, count: 16), notAfter: t0, usedInviteID: used, openings: [six[0]], pairedWith: nil,
                                 now: date(t0))
        }
        #expect(s == before, "a recusa por rótulo mudou o estado")
        let others = try PendingOpening.invite()
        #expect(throws: SessionStateError.badIDLength) {
            try s.addInviteGroup(id: Data(count: 15), notAfter: t0, usedInviteID: used, openings: others, pairedWith: nil, now: date(t0))
        }
        #expect(s == before, "a recusa por id mudou o estado")
    }

    @Test("pairGroup — o contato entra no grupo e nas entradas; os grupos anteriores DELE saem com os rótulos vivos; a consumida fica já lida e a aposentada, anterior; a série consumida dele zera e a de outro contato fica; inexistente e já pareado não mudam nada; addInviteGroup pareado faz o mesmo")
    func pairGroupReplacesOldEpoch() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = w.contactA, b = w.contactB
        let old = w.state.groups[0], unpaired = w.state.groups[1]
        for o in old.openings {   // o grupo pareado de a tem posições na tabela; o não pareado não tem (§62)
            w.state.table.registerOpening(contact: a, mode: o.key.publicKey.mode, publicKey: o.key.publicKey.rawRepresentation,
                                          series: o.series, now: date(t0))
        }
        // um início da época velha de a (o que o receiveStart faz) e um de b
        let q1 = SessionDerivation.openingLabel(publicKey: old.openings[4].key.publicKey.rawRepresentation, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        let q2 = SessionDerivation.openingLabel(publicKey: old.openings[5].key.publicKey.rawRepresentation, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))
        _ = w.state.consumeOpening(inviteID: old.id, mode: 0x03, series: 2)
        w.state.retireOpenings(contact: a, mode: 0x03, below: 2)
        let consumedA = w.state.table.acceptStart(label: q2, publicKey: old.openings[5].key.publicKey.rawRepresentation, session: sid(old.openings[5].key.publicKey.rawRepresentation), now: date(t0))
        let kb = try PendingOpening.make(mode: .compact, series: 4)
        try w.state.addReposition(kb, contact: b, now: date(t0))
        let consumedB = w.state.table.acceptStart(label: label0(kb), publicKey: kb.publicKeyBytes, session: sid(kb.publicKeyBytes), now: date(t0))
        #expect(consumedA && consumedB)
        let six = try PendingOpening.invite()
        let newID = Data(repeating: 0x6E, count: 16)
        try w.state.addInviteGroup(id: newID, notAfter: t0 + 30 * 86_400, usedInviteID: Invite.noUsedInviteID, openings: six,
                                   pairedWith: nil, now: date(t0))
        let before = w.state
        #expect(try w.state.pairGroup(inviteID: Data(repeating: 0x01, count: 16), contact: a, now: date(t0)) == .notFound)
        #expect(try w.state.pairGroup(inviteID: old.id, contact: b, now: date(t0)) == .alreadyPaired(with: a))
        #expect(w.state == before, "grupo inexistente ou já pareado mudou o estado")
        #expect(try w.state.pairGroup(inviteID: newID, contact: a, now: date(t0)) == .paired)
        #expect(w.state.groups.first { $0.id == newID }?.pairedContact == a)
        #expect(!w.state.groups.contains { $0.id == old.id }, "o grupo da época velha de a ficou")
        #expect(w.state.groups.contains { $0.id == unpaired.id && $0.pairedContact == nil }, "o grupo não pareado saiu")
        #expect(w.state.groups.contains { $0.pairedContact == b }, "o grupo de b saiu")
        for p in six {
            #expect(w.state.table.find(label0(p)) == .hit(.init(session: Data(count: 16), contact: a, form: .opening,
                                                              mode: p.opening.key.publicKey.mode, round: 0, counter: 0,
                                                              series: p.opening.series, keyID: TestFixtures.sessionKeyID(p.opening.key.publicKey.mode))))
        }
        for o in old.openings.prefix(4) {
            #expect(w.state.table.find(SessionDerivation.openingLabel(publicKey: o.key.publicKey.rawRepresentation, counter: 0,
                                                                       keyID: TestFixtures.sessionKeyID(o.key.publicKey.mode))) == .miss,
                    "um rótulo vivo da época velha ficou")
        }
        #expect(w.state.table.find(q2) == .alreadyRead, "a consumida perdeu o já lida")
        #expect(w.state.table.find(q1) == .earlierSession(series: 1), "a aposentada perdeu a marca")
        #expect(w.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: a, mode: .quantum)] == nil, "a série de a não zerou")
        #expect(w.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: b, mode: .compact)] == 4, "a série de b zerou")
        for o in unpaired.openings {
            #expect(w.state.lookup(SessionDerivation.openingLabel(publicKey: o.key.publicKey.rawRepresentation, counter: 0, keyID: TestFixtures.sessionKeyID(o.key.publicKey.mode)))
                    == .unpairedOpening(mode: o.key.publicKey.mode, series: o.series, counter: 0, keyID: TestFixtures.sessionKeyID(o.key.publicKey.mode)))
        }
        // pareado já na emissão: o mesmo efeito do pairGroup
        let again = try PendingOpening.invite()
        let paired2 = Data(repeating: 0x7E, count: 16)
        try w.state.addInviteGroup(id: paired2, notAfter: t0, usedInviteID: newID, openings: again, pairedWith: a, now: date(t0))
        #expect(w.state.groups.filter { $0.pairedContact == a }.map(\.id) == [paired2])
        #expect(w.state.table.find(label0(six[0])) == .miss)
        #expect(w.state.table.find(label0(again[0])) == .hit(.init(session: Data(count: 16), contact: a, form: .opening, mode: .classic,
                                                                round: 0, counter: 0, series: 1, keyID: TestFixtures.sessionKeyID(.classic))))
    }

    @Test("addReposition sem grupo pareado e sem entropia para o id do grupo novo: lança o erro único, e o estado não muda (G4 r23, KC1)")
    func addRepositionWithoutEntropy() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let before = w.state
        let kb = try PendingOpening.make(mode: .compact, series: 4)
        #expect(throws: SecureRandomError.entropyUnavailable) {
            try w.state.addReposition(kb, contact: w.contactB, now: date(t0), random: .failing)
        }
        #expect(w.state == before, "a falha mudou o estado")
    }

    @Test("addReposition — com grupo pareado a privada entra nele e o rótulo sai do contato; série repetida no modo recusa; a mesma série em outro modo entra; sem grupo, cria um pareado, sem convite; rótulo repetido recusa; recusa não muda nada")
    func addRepositionRule() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = w.contactA, b = w.contactB
        let q3 = try PendingOpening.make(mode: .quantum, series: 3)
        try w.state.addReposition(q3, contact: a, now: date(t0))
        #expect(w.state.groups[0].openings.count == 7 && w.state.groups[0].openings.last == q3.opening)
        #expect(w.state.table.find(label0(q3)) == .hit(.init(session: Data(count: 16), contact: a, form: .opening, mode: .quantum,
                                                            round: 0, counter: 0, series: 3, keyID: TestFixtures.sessionKeyID(.quantum))))
        let before = w.state
        let again = try PendingOpening.make(mode: .quantum, series: 3)
        #expect(throws: SessionStateError.duplicateOpening) { try w.state.addReposition(again, contact: a, now: date(t0)) }
        #expect(throws: SessionLookupTable.TableError.labelCollision) { try w.state.addReposition(q3, contact: b, now: date(t0)) }
        #expect(w.state == before, "uma recusa mudou o estado")
        let c3 = try PendingOpening.make(mode: .classic, series: 3)
        try w.state.addReposition(c3, contact: a, now: date(t0))
        #expect(w.state.groups[0].openings.count == 8)
        let groups = w.state.groups.count
        let k5 = try PendingOpening.make(mode: .compact, series: 5)
        try w.state.addReposition(k5, contact: b, now: date(t0))
        #expect(w.state.groups.count == groups + 1)
        let created = try #require(w.state.groups.first { $0.pairedContact == b })
        #expect(created.pairedContact == b && created.id.count == 16 && created.notAfter == 0
                && created.usedInviteID == Invite.noUsedInviteID && created.openings == [k5.opening])
        #expect(w.state.table.find(label0(k5)) == .hit(.init(session: Data(count: 16), contact: b, form: .opening, mode: .compact,
                                                            round: 0, counter: 0, series: 5, keyID: TestFixtures.sessionKeyID(.compact))))
        #expect(w.state.unusedOpenings(for: b)[0x02] == 1)
    }

    @Test("purge — as sessões do contato saem com o CK zerado no buffer em que morava; os grupos pareados com ele, as entradas dele e a série consumida dele saem; o outro contato e o grupo não pareado ficam")
    func purgeContact() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = w.contactA, b = w.contactB
        let qa = try PendingOpening.make(mode: .quantum, series: 3)
        try w.state.addReposition(qa, contact: a, now: date(t0))
        let kb = try PendingOpening.make(mode: .compact, series: 3)
        try w.state.addReposition(kb, contact: b, now: date(t0))
        let consumedA = w.state.table.acceptStart(label: label0(qa), publicKey: qa.publicKeyBytes, session: sid(qa.publicKeyBytes), now: date(t0))
        let consumedB = w.state.table.acceptStart(label: label0(kb), publicKey: kb.publicKeyBytes, session: sid(kb.publicKeyBytes), now: date(t0))
        #expect(consumedA && consumedB)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        let index = try #require(w.state.sessions.firstIndex { $0.contact == a && $0.send != nil })
        let chain = try #require(w.state.sessions[index].send?.chain)
        chain.ck.withUnsafeBytes { buffer.copyMemory(from: $0) }
        w.state.sessions[index].send?.chain = SessionChain(direction: chain.direction, round: chain.round,
                                                           ck: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                                                           counter: chain.counter, sessionID: chain.sessionID)
        #expect(buffer.contains { $0 != 0 })
        let sessionsB = w.state.sessions.filter { $0.contact == b }
        let entriesB = w.state.table.allPositions.filter { $0.contact == b }
        w.state.purge(contact: a)
        #expect(buffer.allSatisfy { $0 == 0 }, "o CK da sessão apagada sobreviveu no buffer em que morava")
        #expect(w.state.sessions == sessionsB)
        #expect(!w.state.groups.contains { $0.pairedContact == a })
        #expect(w.state.groups.contains { $0.pairedContact == nil }, "o grupo não pareado saiu")
        #expect(w.state.groups.contains { $0.pairedContact == b }, "o grupo de b saiu")
        #expect(w.state.table.allPositions == entriesB, "sobrou entrada de a, ou saiu entrada de b")
        #expect(w.state.table.consumedSeries.keys.allSatisfy { $0.contact != a })
        #expect(w.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: b, mode: .compact)] == 3)
    }

    @Test("hasSession — por (contato, modo, lado): a s1 é minha no quântico e a s2 é do contato no clássico; o outro lado, o outro modo e o outro contato, não")
    func hasSessionBySide() throws {
        let w = try TestFixtures.makeSessionState()
        #expect(w.state.hasSession(contact: w.contactA, mode: .quantum, initiatedByMe: true))
        #expect(!w.state.hasSession(contact: w.contactA, mode: .quantum, initiatedByMe: false))
        #expect(w.state.hasSession(contact: w.contactA, mode: .classic, initiatedByMe: false))
        #expect(!w.state.hasSession(contact: w.contactA, mode: .classic, initiatedByMe: true))
        #expect(!w.state.hasSession(contact: w.contactB, mode: .quantum, initiatedByMe: true))
        #expect(!w.state.hasSession(contact: w.contactA, mode: .compact, initiatedByMe: true))
    }

    @Test("pairGroup — registra a janela de cada abertura do grupo COM o contato; a posição de CADEIA e as aberturas de outro grupo pareado não mudam (a garantia do antigo pairOpenings, §62)")
    func pairGroupLeavesOtherPositions() throws {
        var w = try TestFixtures.makeSessionState(now: t0)
        let a = w.contactA, b = w.contactB
        let owned = try PendingOpening.make(mode: .compact, series: 3)
        try w.state.addReposition(owned, contact: a, now: date(t0))
        let loose = try PendingOpening.make(mode: .compact, series: 4)
        let looseID = Data(repeating: 0x4C, count: 16)
        try w.state.addInviteGroup(id: looseID, notAfter: t0 + 30 * 86_400, usedInviteID: Invite.noUsedInviteID, openings: [loose],
                                   pairedWith: nil, now: date(t0))
        let chainLabel = try #require(w.state.table.allPositions.first { $0.form == .chain }).smallestLabel
        let chainBefore = w.state.table.find(chainLabel)
        let ownedBefore = w.state.table.find(label0(owned))
        let keyID = TestFixtures.sessionKeyID(.compact)
        #expect(w.state.lookup(label0(loose)) == .unpairedOpening(mode: .compact, series: 4, counter: 0, keyID: keyID))
        #expect(try w.state.pairGroup(inviteID: looseID, contact: b, now: date(t0)) == .paired)
        for counter in 0..<SessionDerivation.openingWindow {
            let label = SessionDerivation.openingLabel(publicKey: loose.publicKeyBytes, counter: counter, keyID: keyID)
            #expect(w.state.table.find(label) == .hit(.init(session: Data(count: 16), contact: b, form: .opening, mode: .compact,
                                                           round: 0, counter: counter, series: 4, keyID: keyID)),
                    "a janela inteira da abertura ganha o contato: contador \(counter)")
        }
        #expect(w.state.table.find(label0(owned)) == ownedBefore, "a abertura de outro grupo pareado mudou")
        #expect(w.state.table.find(label0(owned)) == .hit(.init(session: Data(count: 16), contact: a, form: .opening, mode: .compact,
                                                              round: 0, counter: 0, series: 3, keyID: keyID)))
        #expect(w.state.table.find(chainLabel) == chainBefore, "a entrada de CADEIA mudou")
    }

    // ===== o que a mutação por operadores achou sem teste (25/09): a janela do passo esperado e a garantia de emissão =====

    @Test("registerKey — a janela do passo que espero (§19.16.5) ganha o rótulo da chave nova SÓ na sessão que tem dk; a sessão sem dk não ganha janela de RODADA na rodada seguinte")
    func registerKeyExpectedStepOnlyWithDK() throws {
        var w = try TestFixtures.makeSessionState()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let withDK = try #require(w.state.sessions.first { $0.dk != nil })
        let without = try #require(w.state.sessions.first { $0.dk == nil && $0.recv?.chain.round != $0.root.round &+ 1 },
                                   "o fixture não tem sessão sem dk fora da rodada seguinte")
        let new = Data(repeating: 0xF7, count: 32)
        for mode in [withDK.mode, without.mode] where !w.state.table.keys(of: mode).contains(new) {
            try w.state.registerKey(new, mode: mode, now: now)
        }
        let expected = w.state.table.allPositions.filter {
            $0.session == withDK.sessionID && $0.round == withDK.root.round &+ 1 && $0.form == .round
        }
        #expect(expected.count == Int(SessionDerivation.receiveWindow) && expected.allSatisfy { $0.label(for: new) != nil }, "a janela do passo esperado sem o rótulo novo")
        #expect(!w.state.table.allPositions.contains {
            $0.session == without.sessionID && $0.round == without.root.round &+ 1 && $0.form == .round && $0.label(for: new) != nil
        }, "a sessão sem dk ganhou janela do passo seguinte")
        w.state.scrub()
    }

    @Test("§60 (T2, a janela que o registerKey cria) — as sessões sem posição na tabela ganham a chave nova, e cada janela nasce com `receiveWindow` posições: a CADEIA e a RODADA da recepção (s1), o INÍCIO da rodada 0 e o passo que espera (s2), e o passo que espera (s3)")
    func registerKeyCreatesTheCanonicalWindow() throws {
        var w = try TestFixtures.makeSessionState()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let s1 = try #require(w.state.sessions.first { $0.mode == .quantum }), r1 = try #require(s1.recv)
        let s2 = try #require(w.state.sessions.first { $0.mode == .classic }), r2 = try #require(s2.recv)
        let s3 = try #require(w.state.sessions.first { $0.mode == .compact })
        // a tabela sem chave nem posição: a chave nova não tem a que se anexar, e cada janela nasce canônica
        var state = SessionState(groups: [], sessions: w.state.sessions, table: SessionLookupTable())
        let new = Data(repeating: 0xF7, count: 32)
        for mode in [CryptoMode.classic, .compact, .quantum] { try state.registerKey(new, mode: mode, now: now) }
        func ahead(_ from: UInt32) -> [UInt32] { Array(from..<(from &+ SessionDerivation.receiveWindow)) }
        func counters(_ s: StoredSession, _ round: UInt32, _ form: SessionForm) -> [UInt32] {
            state.table.counters(session: s.sessionID, round: round, form: form)
        }
        #expect(counters(s1, r1.chain.round, .chain) == ahead(r1.chain.counter), "a CADEIA da recepção da s1")
        #expect(counters(s1, r1.chain.round, .round) == ahead(r1.chain.counter), "a RODADA da recepção da s1")
        #expect(counters(s2, 0, .opening) == ahead(r2.chain.counter), "o INÍCIO da rodada 0 da s2")
        #expect(counters(s2, s2.root.round &+ 1, .round) == ahead(0), "o passo que a s2 espera")
        #expect(counters(s3, s3.root.round &+ 1, .round) == ahead(0), "o passo que a s3 espera")
        #expect(state.table.allPositions.count == 5 * Int(SessionDerivation.receiveWindow)
                && state.table.allPositions.allSatisfy { $0.label(for: new) != nil }, "cada posição criada leva o rótulo da chave nova")
        state.scrub()
        w.state.scrub()
    }

    /// As sessões do fixture com as recepções da s1 (quântico, rodada ≥ 1) e da s2 (clássico, rodada 0) no contador `counter`, numa tabela
    /// sem chave nem posição (o molde do `registerKeyCreatesTheCanonicalWindow`).
    private func highCounterState(_ base: [StoredSession], counter: UInt32) throws -> SessionState {
        var sessions = base
        for mode in [CryptoMode.quantum, .classic] {
            let i = try #require(sessions.firstIndex { $0.mode == mode })
            let c = try #require(sessions[i].recv).chain
            sessions[i].recv?.chain = SessionChain(direction: c.direction, round: c.round, ck: c.ck, counter: counter, sessionID: c.sessionID)
        }
        return SessionState(groups: [], sessions: sessions, table: SessionLookupTable())
    }

    @Test("M3-01 — o contador alto no registerKey (a guarda do widenWindows, §60.2 item 3): com as recepções da s1 e da s2 no UInt32.max − 8 o processo não cai e as janelas delas ficam como estão (o passo esperado nasce); no UInt32.max − 9 a CADEIA e a RODADA da s1 e o INÍCIO da s2 vão até UInt32.max")
    func registerKeyGuardsTheHighCounter() throws {
        var w = try TestFixtures.makeSessionState()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let s1 = try #require(w.state.sessions.first { $0.mode == .quantum }), r1 = try #require(s1.recv)
        let s2 = try #require(w.state.sessions.first { $0.mode == .classic }), r2 = try #require(s2.recv)
        #expect(r1.chain.round >= 1 && r1.labelKey != nil && r2.chain.round == 0 && !s2.initiatedByMe && s2.startOpening != nil && s2.dk != nil,
                "o fixture mudou: a s1 tem de ter recepção de rodada ≥ 1 com LK, e a s2 a rodada 0 que o outro abriu, com o passo esperado")
        let new = Data(repeating: 0xF7, count: 32)
        // a guarda: o UInt32.max − 8 é o primeiro contador em que from + 9 passa de 2³² − 1
        var guarda = try highCounterState(w.state.sessions, counter: UInt32.max - 8)
        for mode in [CryptoMode.classic, .compact, .quantum] { try guarda.registerKey(new, mode: mode, now: now) }
        #expect(guarda.table.counters(session: s1.sessionID, round: r1.chain.round, form: .chain).isEmpty, "a CADEIA da s1 no contador alto ganhou posição")
        #expect(guarda.table.counters(session: s1.sessionID, round: r1.chain.round, form: .round).isEmpty, "a RODADA da s1 no contador alto ganhou posição")
        #expect(guarda.table.counters(session: s2.sessionID, round: 0, form: .opening).isEmpty, "o INÍCIO da s2 no contador alto ganhou posição")
        #expect(guarda.table.counters(session: s2.sessionID, round: s2.root.round &+ 1, form: .round) == Array(0...(SessionDerivation.receiveWindow - 1)),
                "o passo que a s2 espera não nasceu: a guarda saiu da função")
        guarda.scrub()
        // a fronteira: no UInt32.max − 9 a janela inteira cabe, e vai até UInt32.max
        var fronteira = try highCounterState(w.state.sessions, counter: UInt32.max - 9)
        for mode in [CryptoMode.classic, .compact, .quantum] { try fronteira.registerKey(new, mode: mode, now: now) }
        let top = Array((UInt32.max - 9)...UInt32.max)
        #expect(fronteira.table.counters(session: s1.sessionID, round: r1.chain.round, form: .chain) == top, "a CADEIA da s1 na fronteira")
        #expect(fronteira.table.counters(session: s1.sessionID, round: r1.chain.round, form: .round) == top, "a RODADA da s1 na fronteira")
        #expect(fronteira.table.counters(session: s2.sessionID, round: 0, form: .opening) == top, "o INÍCIO da s2 na fronteira")
        fronteira.scrub()
        w.state.scrub()
    }

    @Test("M3-01 (a mesma classe) — a varredura (`SessionCipher.ahead`) com as recepções acima de 2³² − 256 não cai: a recepção cuja janela de varredura não cabe num UInt32 não é varrida, e o blob alheio segue sem conversa (nil)")
    func aheadGuardsTheHighCounter() throws {
        var w = try TestFixtures.makeSessionState()
        var state = try highCounterState(w.state.sessions, counter: UInt32.max - 100)
        let alien = EncryptedPayload(text: (Data("SBX1".utf8) + Data(repeating: 0x5A, count: 200)).base64URLEncodedString())
        #expect(SessionCipher.ahead(alien, state: state) == nil)
        state.scrub()
        w.state.scrub()
    }

    @Test("garantirEmissao — cada chave KEM do bundle tem de estar viva, a do mesmo modo e o mesmo idChave: uma viva do modo com outro idChave não basta (emissionKeyNotLive, e nada muda)")
    func emissionRequiresTheBundleKeyItself() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let bundle = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        func viva(_ mode: CryptoMode, id: Data? = nil) -> ChaveViva {
            let pub = bundle.kemPublicKey(mode: mode).rawRepresentation
            return ChaveViva(modo: mode, publica: pub, idChave: id ?? SessionDerivation.keyID(mode: mode, publicKey: pub), introduzidaEm: 1)
        }
        let before = state
        let wrong = [viva(.classic), viva(.compact), viva(.quantum, id: Data(repeating: 0xAB, count: 32))]
        #expect(throws: SessionStateError.emissionKeyNotLive) {
            _ = try state.garantirEmissao(meuBundle: bundle, chavesVivas: wrong, now: Date())
        }
        #expect(state == before)
        _ = try state.garantirEmissao(meuBundle: bundle, chavesVivas: [viva(.classic), viva(.compact), viva(.quantum)], now: Date())
        #expect(state.table.keys(of: .quantum).contains(viva(.quantum).idChave))
    }

    @Test("garantirEmissao — uma viva com o MESMO idChave mas de OUTRO modo não vale para o modo pedido (emissionKeyNotLive) (36-T0122)")
    func emissionRequiresModeToMatchItsIdChave() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let bundle = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        func viva(_ mode: CryptoMode, id: Data? = nil) -> ChaveViva {
            let pub = bundle.kemPublicKey(mode: mode).rawRepresentation
            return ChaveViva(modo: mode, publica: pub, idChave: id ?? SessionDerivation.keyID(mode: mode, publicKey: pub), introduzidaEm: 1)
        }
        let before = state
        let idC  = SessionDerivation.keyID(mode: .classic, publicKey: bundle.kemPublicKey(mode: .classic).rawRepresentation)
        let idCp = SessionDerivation.keyID(mode: .compact, publicKey: bundle.kemPublicKey(mode: .compact).rawRepresentation)
        let idCq = SessionDerivation.keyID(mode: .quantum, publicKey: bundle.kemPublicKey(mode: .quantum).rawRepresentation)
        let wrong = [
            viva(.quantum, id: idC),  // idChave de .classic, mas no modo .quantum
            viva(.classic, id: idCp),  // idChave de .compact, mas no modo .classic
            viva(.classic, id: idCq),  // idChave de .quantum, mas no modo .classic
        ]
        // Cada viva carrega o idChave de OUTRO modo: nenhuma casa (modo, idChave) com o pedido, então lança.
        // Um filtro que ignora `modo` acharia os três idChave e não lançaria (36-T0122).
        #expect(throws: SessionStateError.emissionKeyNotLive) {
            _ = try state.garantirEmissao(meuBundle: bundle, chavesVivas: wrong, now: Date())
        }
        #expect(state == before)   // nada foi registrado antes do lance que falhou
    }

    // ===== AT6-08 (TASK-35): o teto de chaves por modo — a contagem de rótulos da posição é `n(1)` no SBXT (§19.18.12) =====

    /// `n` ids de chave de 32 B distintos entre si e do id do fixture (o SHA-256 de um prefixo próprio e do índice).
    private func manyKeyIDs(_ n: Int) -> [Data] {
        (0..<n).map { Data(SHA256.hash(data: Data("AT6-08".utf8) + Data([UInt8(($0 >> 8) & 0xFF), UInt8($0 & 0xFF)]))) }
    }

    @Test("registerKey (AT6-08) — com uma sessão viva no modo, a 255.ª chave registra e o estado grava; a 256.ª é keySetRule, nada muda e o estado segue gravando (antes, o UInt8(labels.count) do codec derrubava o processo)")
    func registerKeyRefusesThe256thKeyOfAMode() throws {
        var (state, _, _) = try TestFixtures.makeSessionState()
        defer { state.scrub() }
        #expect(state.sessions.contains { $0.mode == .quantum }, "o fixture tem de ter sessão viva no modo")
        #expect(state.table.keys(of: .quantum) == [TestFixtures.sessionKeyID(.quantum)])
        let extra = manyKeyIDs(255)
        for k in extra.prefix(254) { try state.registerKey(k, mode: .quantum, now: date(t0)) }
        try #require(state.table.keys(of: .quantum).count == 255)
        #expect(state.table.allPositions.contains { $0.mode == .quantum && $0.labels.count == 255 },
                "a sessão viva tem de ter posição com um rótulo por chave do modo")
        let codec = SessionStateCodec()
        var blob = try codec.encode(state)
        blob.secureScrub()

        let before = state
        #expect(throws: SessionStateError.keySetRule) { try state.registerKey(extra[254], mode: .quantum, now: date(t0)) }
        #expect(state == before, "a recusa não deixa nada pela metade")
        // sem a recusa, a 256.ª entra e o encode abaixo derrubaria o processo: o `require` para o teste antes dele
        try #require(state.table.keys(of: .quantum).count == 255)
        #expect(state.table.allPositions.allSatisfy { $0.labels.count <= 255 })
        blob = try codec.encode(state)
        blob.secureScrub()
        // a já registrada segue sem efeito, mesmo no teto; outro modo não é afetado
        try state.registerKey(extra[0], mode: .quantum, now: date(t0))
        try state.registerKey(extra[254], mode: .compact, now: date(t0))
        #expect(state.table.keys(of: .compact).count == 2)
    }

    @Test("reconcileKeys (AT6-08) — 256 vivas num modo: keySetRule e tudo ou nada (o estado não muda); com a purga de uma no mesmo acerto, as 255 restantes registram")
    func reconcileRefusesMoreThan255LiveKeysOfAMode() throws {
        var (state, _, _) = try TestFixtures.makeSessionState()
        defer { state.scrub() }
        func vivas(_ ids: [Data]) -> [ChaveViva] {
            ids.map { ChaveViva(modo: .quantum, publica: Data(repeating: 0x01, count: 1216), idChave: $0, introduzidaEm: 1) }
            + [CryptoMode.classic, .compact].map {
                ChaveViva(modo: $0, publica: Data(repeating: 0x01, count: 32), idChave: TestFixtures.sessionKeyID($0), introduzidaEm: 1)
            }
        }
        let fixture = TestFixtures.sessionKeyID(.quantum)
        let extra = manyKeyIDs(255)
        let before = state
        #expect(throws: SessionStateError.keySetRule) { try state.reconcileKeys(vivas: vivas([fixture] + extra), now: date(t0)) }
        #expect(state == before)
        // a do fixture saiu do chaveiro: o acerto a tira antes de registrar as novas, e as 255 cabem
        try state.reconcileKeys(vivas: vivas(extra), now: date(t0))
        #expect(state.table.keys(of: .quantum).count == 255)
        #expect(!state.table.keys(of: .quantum).contains(fixture))
        var blob = try SessionStateCodec().encode(state)
        blob.secureScrub()
    }

    // ===== §62: a busca derivada dos rótulos de INÍCIO e o pareamento atômico (62.4) =====

    @Test("lookup (Q4b, §62) — com DUAS chaves registradas no modo (ids fixos: a do fixture e 32 × 0xF0), o rótulo derivado de CADA uma, em contador da janela que não é o 0, acha a abertura do grupo não pareado com o idChave dela; fora da janela, miss")
    func lookupWithTwoKeysOfTheMode() throws {
        var table = TestFixtures.keyedTable()
        let second = Data(repeating: 0xF0, count: 32)
        for mode in [CryptoMode.classic, .compact, .quantum] { table.addKey(second, mode: mode) }
        var s = SessionState(groups: [], sessions: [], table: table)
        let six = try PendingOpening.invite()
        try s.addInviteGroup(id: Data(repeating: 0x5A, count: 16), notAfter: t0 + 30 * 86_400, usedInviteID: Data(repeating: 0x5B, count: 16),
                             openings: six, pairedWith: nil, now: date(t0))
        #expect(s.table.allPositions.isEmpty, "o convite não pareado não deixa posição na tabela")
        for p in six {
            let mode = p.opening.key.publicKey.mode
            let keys = s.table.keys(of: mode)
            #expect(keys == [TestFixtures.sessionKeyID(mode), second], "a ordem do keys(of:) é a do id: a segunda chave não é a primeira")
            for keyID in keys {
                for counter in [0, 3, SessionDerivation.openingWindow - 1] as [UInt32] {
                    let label = SessionDerivation.openingLabel(publicKey: p.publicKeyBytes, counter: counter, keyID: keyID)
                    #expect(s.lookup(label) == .unpairedOpening(mode: mode, series: p.opening.series, counter: counter, keyID: keyID),
                            "modo \(mode) série \(p.opening.series) contador \(counter): o rótulo derivado não achou a abertura")
                }
                let outside = SessionDerivation.openingLabel(publicKey: p.publicKeyBytes, counter: SessionDerivation.openingWindow, keyID: keyID)
                #expect(s.lookup(outside) == .miss, "o contador fora da janela achou")
            }
        }
    }

    @Test("lookup (Q5, §62) — duas aberturas não pareadas que derivam o MESMO rótulo (a mesma pública em dois grupos) não escolhem uma: miss; com uma só, acha")
    func lookupCollisionIsMiss() throws {
        let p = try PendingOpening.make(mode: .compact, series: 1)
        func group(_ byte: UInt8) throws -> IssuedInviteGroup {
            try IssuedInviteGroup(id: Data(repeating: byte, count: 16), notAfter: t0 + 30 * 86_400, usedInviteID: Invite.noUsedInviteID,
                                  pairedContact: nil, openings: [p.opening])
        }
        let one = SessionState(groups: [try group(0x01)], sessions: [], table: TestFixtures.keyedTable())
        let two = SessionState(groups: [try group(0x01), try group(0x02)], sessions: [], table: TestFixtures.keyedTable())
        let keyID = TestFixtures.sessionKeyID(.compact)
        #expect(one.lookup(label0(p)) == .unpairedOpening(mode: .compact, series: 1, counter: 0, keyID: keyID))
        #expect(two.lookup(label0(p)) == .miss, "a colisão escolheu um grupo")
    }

    @Test("pairGroup (Q5, §62) — o rótulo de uma janela do grupo já ocupado na tabela lança labelCollision ANTES de qualquer mutação: o estado fica == ao de antes (inclusive o grupo anterior do contato, que sairia); sem a ocupação, o mesmo pareamento passa e o anterior sai")
    func pairGroupCollisionIsAtomic() throws {
        func build(occupied: Bool) throws -> (state: SessionState, contact: UUID, newID: Data) {
            var s = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
            let c = UUID()
            try s.addReposition(try PendingOpening.make(mode: .compact, series: 7), contact: c, now: date(t0))   // o grupo anterior de c
            let six = try PendingOpening.invite()
            let newID = Data(repeating: 0x6E, count: 16)
            try s.addInviteGroup(id: newID, notAfter: t0 + 30 * 86_400, usedInviteID: Invite.noUsedInviteID, openings: six,
                                 pairedWith: nil, now: date(t0))
            if occupied {
                // outro contato ocupa a janela de uma das seis, depois do convite (o guard do addInviteGroup não a viu)
                s.table.registerOpening(contact: UUID(), mode: six[3].opening.key.publicKey.mode, publicKey: six[3].publicKeyBytes,
                                        series: 9, now: date(t0))
            }
            return (s, c, newID)
        }
        var blocked = try build(occupied: true)
        let before = blocked.state
        #expect(throws: SessionLookupTable.TableError.labelCollision) {
            _ = try blocked.state.pairGroup(inviteID: blocked.newID, contact: blocked.contact, now: date(t0))
        }
        #expect(blocked.state == before, "a colisão mudou o estado antes de recusar")
        var free = try build(occupied: false)
        #expect(try free.state.pairGroup(inviteID: free.newID, contact: free.contact, now: date(t0)) == .paired)
        #expect(free.state.groups.filter { $0.pairedContact == free.contact }.map(\.id) == [free.newID], "o grupo anterior do contato ficou")
    }

    // ===== §62.5: o expire da parte dos convites (Q9) =====

    /// Um estado de um grupo NÃO pareado de `notAfter` dado e a parte dos convites LIDA dele (`decodeInvites(encode(s))`): o `dirty`
    /// nasce desligado — nunca pelo `addInvite`, que o liga e deixaria o caso vacuamente verde.
    private func stateAndInvitesPart(notAfter: UInt64) throws -> (state: SessionState, part: SessionInvitesPart) {
        var s = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        try s.addInviteGroup(id: Data(repeating: 0x71, count: 16), notAfter: notAfter, usedInviteID: Invite.noUsedInviteID,
                             openings: try PendingOpening.invite(), pairedWith: nil, now: date(t0))
        let codec = SessionStateCodec()
        return (s, try codec.decodeInvites(codec.encode(s)))
    }

    @Test("Q9 (§62.5) — o grampo grava: a parte lida de um convite emitido com o relógio adiantado (notAfter = t0 + 40 dias) sai do expire com o dirty LIGADO e o notAfter grampeado, sem tirar o grupo; a de um convite dentro da janela sai desligada; o vencido sai e liga")
    func invitesPartExpireClampMarksDirty() throws {
        var ahead = try stateAndInvitesPart(notAfter: t0 + 40 * oneDay).part
        #expect(!ahead.dirty, "a parte lida nasce com o dirty desligado")
        var clamped = try #require(ahead.groups.first)
        let emitted = clamped.notAfter
        clamped.clampExpiry(now: t0, validity: PreparedInvite.validity)   // o esperado sai da regra do grampo, nunca digitado
        #expect(clamped.notAfter < emitted, "o convite do teste não passa da validade: o caso seria vazio")
        ahead.expire(now: date(t0))
        #expect(ahead.dirty, "o grampo baixou o notAfter e a parte não ficou marcada: o convite não seria regravado")
        #expect(ahead.groups.count == 1 && ahead.groups[0].notAfter == clamped.notAfter, "o grampo não saiu com o notAfter da regra, ou tirou o grupo")
        // OUTRA parte, do mesmo jeito (a de cima já sairia ligada): o convite dentro da janela não muda nada
        var inside = try stateAndInvitesPart(notAfter: t0 + 10 * oneDay).part
        inside.expire(now: date(t0))
        #expect(!inside.dirty && inside.groups.count == 1, "o convite dentro da janela marcou a parte, ou saiu")
        var expired = try stateAndInvitesPart(notAfter: t0 + 10 * oneDay).part
        expired.expire(now: date(t0 + 11 * oneDay))
        #expect(expired.dirty && expired.groups.isEmpty, "o convite vencido não saiu, ou saiu sem marcar a parte")
    }

    @Test("expire da parte dos convites (§62.5) — é a MESMA regra do SessionState.expire para os grupos não pareados: vencido, grampeado e dentro da janela dão os mesmos grupos no estado e na parte")
    func invitesPartExpireIsTheStatesRule() throws {
        for (notAfter, now) in [(t0 - oneDay, t0), (t0 + 40 * oneDay, t0), (t0 + 10 * oneDay, t0), (t0 + 10 * oneDay, t0 + 11 * oneDay)] {
            var made = try stateAndInvitesPart(notAfter: notAfter)
            made.state.expire(now: date(now))
            made.part.expire(now: date(now))
            #expect(made.part.groups == made.state.groups, "notAfter \(notAfter), agora \(now): a parte e o estado divergem")
        }
    }

    /// TASK-119 (a classe do M2l): o `sessions` e o `table` omitidos valem o padrão do `init` designado. Prova que o estado montado só com os grupos é
    /// o estado vazio da fachada (`SessionState()`, que passa `[]` e `SessionLookupTable()` de forma explícita): nenhuma sessão e a tabela sem posição,
    /// sem chave registrada e sem série consumida. NÃO prova nada da produção, que não omite os dois em nenhum lugar.
    @Test("TASK-119 — os padrões de produção do sessions e do table: o estado montado só com os grupos (nenhum) é o estado vazio")
    func productionSessionsAndTableDefaultsAreTheEmptyState() {
        #expect(SessionState(groups: []) == SessionState(), "o estado só com os grupos não nasceu vazio: o padrão do sessions ou do table não é o vazio")
    }
}
