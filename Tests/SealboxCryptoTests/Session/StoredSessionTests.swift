import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco C5a — as invariantes do estado por época (§19.16.2; recusas da §19.16.7). Cada teste parte de uma sessão válida do
/// fixture e viola UMA regra; o `init` recusa com o erro exato. O codec passa pelo mesmo `init` (`SessionStateCodecTests`).
@Suite("StoredSession — invariantes do estado por época (§19.16.2, §19.16.7)")
struct StoredSessionTests {
    /// Cópia editável de todos os campos de uma sessão, para violar uma regra de cada vez.
    private struct Parts {
        var contact: UUID
        var series: UInt32
        var mode: CryptoMode
        var initiatedByMe: Bool
        var sessionID: Data
        var root: SessionRoot
        var send: StoredSession.Send?
        var recv: StoredSession.Receive?
        var previousReceiveRound: UInt32?
        var dk: OpeningPrivateKey?
        var ekOwed: Data?
        var pending: StoredSession.Pending?
        var startPending: StoredSession.StartPending?
        var startOpening: Data?
        var lastAccepted: UInt64
        var lastSent: UInt64
        var skipped: [SkippedKey]

        init(_ s: StoredSession) {
            contact = s.contact; series = s.series; mode = s.mode; initiatedByMe = s.initiatedByMe
            sessionID = s.sessionID; root = s.root; send = s.send; recv = s.recv
            previousReceiveRound = s.previousReceiveRound; dk = s.dk; ekOwed = s.ekOwed; pending = s.pending
            startPending = s.startPending; startOpening = s.startOpening
            lastAccepted = s.lastAccepted; lastSent = s.lastSent; skipped = s.skipped
        }

        func build() throws -> StoredSession {
            try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: initiatedByMe, sessionID: sessionID,
                              root: root, send: send, recv: recv, previousReceiveRound: previousReceiveRound, dk: dk,
                              ekOwed: ekOwed, pending: pending, startPending: startPending, startOpening: startOpening,
                              lastAccepted: lastAccepted, lastSent: lastSent, skipped: skipped)
        }
    }

    /// s1 (recebeu o passo da rodada 1), s2 (deu o passo da rodada 1, pendente) e s3 (só a rodada 0), do fixture.
    private func sessions() throws -> (s1: Parts, s2: Parts, s3: Parts) {
        let w = try TestFixtures.makeSessionState()
        return (Parts(w.state.sessions[0]), Parts(w.state.sessions[1]), Parts(w.state.sessions[2]))
    }

    /// s1 duas épocas adiante: dei o passo da rodada 2 (reconhecido) e recebi o da 3; a recepção da rodada 1 é a anterior,
    /// e a skipped key (1, 3) de s1 fica nela.
    private func roundThree(_ s1: Parts) -> Parts {
        var p = s1
        var root = p.root
        let mine = root.step(sharedSecret: Data(repeating: 2, count: 32))
        let theirs = root.step(sharedSecret: Data(repeating: 3, count: 32))
        p.root = root
        p.send = StoredSession.Send(chain: mine.chain, acknowledged: true)
        p.recv = StoredSession.Receive(chain: theirs.chain, labelKey: theirs.labelKey)
        p.previousReceiveRound = 1
        return p
    }

    private func key(_ round: UInt32, _ counter: UInt32) -> SkippedKey {
        SkippedKey(round: round, counter: counter, mk: Data(count: 32), registeredAt: 1_700_000_000)
    }

    @Test("controle: as três sessões do fixture e s1 duas épocas adiante passam pelo init")
    func validSessions() throws {
        let s = try sessions()
        for p in [s.s1, s.s2, s.s3, roundThree(s.s1)] { _ = try p.build() }
    }

    @Test("recepção anterior sem recepção, ou com rodada diferente da de recepção menos 2 → .previousReceive")
    func previousReceive() throws {
        let s = try sessions()
        var noReceive = s.s3; noReceive.previousReceiveRound = 0
        #expect(throws: SessionStateError.previousReceive) { try noReceive.build() }
        var wrongRound = roundThree(s.s1); wrongRound.previousReceiveRound = 0
        #expect(throws: SessionStateError.previousReceive) { try wrongRound.build() }
    }

    @Test("paridade: o envio de quem iniciou numa rodada ímpar, ou a recepção numa rodada par → .roundParity")
    func roundParity() throws {
        let s = try sessions()
        var otherSide = s.s1; otherSide.initiatedByMe = false
        #expect(throws: SessionStateError.roundParity) { try otherSide.build() }
        var evenReceive = s.s1; evenReceive.recv = s.s2.recv
        #expect(throws: SessionStateError.roundParity) { try evenReceive.build() }
    }

    @Test("rodada da sessão diferente da maior entre envio e recepção, ou sem nenhum dos dois → .sessionRound")
    func sessionRound() throws {
        let s = try sessions()
        var low = s.s1; low.root = s.s3.root
        #expect(throws: SessionStateError.sessionRound) { try low.build() }
        var none = s.s3; none.send = nil
        #expect(throws: SessionStateError.sessionRound) { try none.build() }
    }

    @Test("dk e ekDevida: os dois, ou nenhum → .dkXorEkOwed")
    func dkXorEkOwed() throws {
        let s = try sessions()
        var both = s.s2; both.ekOwed = Data(count: 65)
        #expect(throws: SessionStateError.dkXorEkOwed) { try both.build() }
        var neither = s.s1; neither.ekOwed = nil
        #expect(throws: SessionStateError.dkXorEkOwed) { try neither.build() }
    }

    @Test("dk com o envio reconhecido, ou envio não reconhecido sem dk → .dkRule")
    func dkRule() throws {
        let s = try sessions()
        var acknowledgedWithDK = s.s2; acknowledgedWithDK.send?.acknowledged = true; acknowledgedWithDK.pending = nil
        #expect(throws: SessionStateError.dkRule) { try acknowledgedWithDK.build() }
        var unacknowledgedWithoutDK = s.s1; unacknowledgedWithoutDK.send?.acknowledged = false
        #expect(throws: SessionStateError.dkRule) { try unacknowledgedWithoutDK.build() }
    }

    @Test("passo pendente faltando num envio não reconhecido da rodada ≥ 1, ou presente na rodada 0 → .pendingRule")
    func pendingRule() throws {
        let s = try sessions()
        var missing = s.s2; missing.pending = nil
        #expect(throws: SessionStateError.pendingRule) { try missing.build() }
        var atRoundZero = s.s3; atRoundZero.pending = s.s2.pending
        #expect(throws: SessionStateError.pendingRule) { try atRoundZero.build() }
    }

    @Test("dk de outro modo → .modeMismatch; ekDevida, enc ou LK fora do tamanho → .badKeyLength")
    func modeAndKeyLengths() throws {
        let s = try sessions()
        var otherMode = s.s3; otherMode.dk = s.s2.dk
        #expect(throws: SessionStateError.modeMismatch) { try otherMode.build() }
        var shortEK = s.s1; shortEK.ekOwed = Data(count: 1215)
        #expect(throws: SessionStateError.badKeyLength) { try shortEK.build() }
        // 39-T0125: MAIOR que o certo (1216 + 1) também recusa; `<` no lugar de `!=` deixaria passar
        var longEK = s.s1; longEK.ekOwed = Data(count: 1217)
        #expect(throws: SessionStateError.badKeyLength) { try longEK.build() }
        let pending = try #require(s.s2.pending)
        var longEnc = s.s2; longEnc.pending = StoredSession.Pending(enc: Data(count: pending.enc.count + 1), ekNew: pending.ekNew, labelKey: pending.labelKey)
        #expect(throws: SessionStateError.badKeyLength) { try longEnc.build() }
        var longEKNew = s.s2; longEKNew.pending = StoredSession.Pending(enc: pending.enc, ekNew: Data(count: pending.ekNew.count + 1), labelKey: pending.labelKey)
        #expect(throws: SessionStateError.badKeyLength) { try longEKNew.build() }
        var shortEnc = s.s2; shortEnc.pending = StoredSession.Pending(enc: Data(count: 64), ekNew: pending.ekNew, labelKey: pending.labelKey)
        #expect(throws: SessionStateError.badKeyLength) { try shortEnc.build() }
        // A2 (M1): ekNew fora do tamanho, enc e labelKey corretos — o || original lança; && não
        var shortEKNew = s.s2; shortEKNew.pending = StoredSession.Pending(enc: pending.enc, ekNew: Data(count: 31), labelKey: pending.labelKey)
        #expect(throws: SessionStateError.badKeyLength) { try shortEKNew.build() }
        // A2 (M1): labelKey fora do tamanho, enc e ekNew corretos — o || original lança; && não
        var shortLK = s.s2; shortLK.pending = StoredSession.Pending(enc: pending.enc, ekNew: pending.ekNew, labelKey: Data(count: 31))
        #expect(throws: SessionStateError.badKeyLength) { try shortLK.build() }
        var labelKeyAtRoundZero = s.s2; labelKeyAtRoundZero.recv?.labelKey = Data(count: 32)
        #expect(throws: SessionStateError.badKeyLength) { try labelKeyAtRoundZero.build() }
        // 37-T0125: na rodada ≥ 1 o LK da recepção existe MAS tem 31 B — só "existe" não basta, tem de ter 32
        var shortRecvLK = s.s1; shortRecvLK.recv?.labelKey = Data(count: 31)
        #expect(try #require(shortRecvLK.recv).chain.round >= 1, "o fixture s1 não recebe na rodada ≥ 1")
        #expect(throws: SessionStateError.badKeyLength) { try shortRecvLK.build() }
    }

    // ===== §19.17.5 e §19.17.3: o início pendente e a abertura pública da rodada 0 =====

    @Test("controle do início: s3 (iniciei, rodada 0, não reconhecido) tem o início pendente e a abertura pública; s2 (recebi, recepção na rodada 0) só a abertura; s1 (reconhecido) nenhum dos dois")
    func startFieldsOfTheFixture() throws {
        let s = try sessions()
        #expect(s.s3.startPending != nil && s.s3.startOpening != nil)
        #expect(s.s2.startPending == nil && s.s2.startOpening != nil)
        #expect(s.s1.startPending == nil && s.s1.startOpening == nil)
    }

    @Test("início pendente faltando em quem iniciou e não foi reconhecido na rodada 0, ou presente em quem foi reconhecido, em quem não iniciou, ou depois da rodada 0 → .startPendingRule")
    func startPendingRule() throws {
        let s = try sessions()
        let start = try #require(s.s3.startPending)
        var missing = s.s3; missing.startPending = nil
        #expect(throws: SessionStateError.startPendingRule) { try missing.build() }
        var acknowledged = s.s1; acknowledged.startPending = start
        #expect(throws: SessionStateError.startPendingRule) { try acknowledged.build() }
        var otherSide = s.s2; otherSide.startPending = start
        #expect(throws: SessionStateError.startPendingRule) { try otherSide.build() }
        // s1 duas épocas adiante, com o passo da rodada 2 ainda NÃO reconhecido: iniciei e não fui reconhecido, mas fora da rodada 0
        var laterRound = s.s1
        var root = laterRound.root
        let mine = root.step(sharedSecret: Data(repeating: 2, count: 32))
        laterRound.root = root
        laterRound.send = StoredSession.Send(chain: mine.chain, acknowledged: false)
        laterRound.dk = try SessionKEM.generateRatchetKey(mode: .quantum)
        laterRound.ekOwed = nil
        laterRound.pending = StoredSession.Pending(enc: Data(count: 1120), ekNew: Data(count: 1216), labelKey: mine.labelKey)
        _ = try laterRound.build()   // controle: sem o início pendente, é um estado válido
        laterRound.startPending = StoredSession.StartPending(enc: Data(count: 1120), ekInitial: Data(count: 1216),
                                                             signature: Data(count: 3309), signedBodyHash: nil)
        #expect(throws: SessionStateError.startPendingRule) { try laterRound.build() }
    }

    @Test("abertura pública da rodada 0 faltando com o início pendente ou com a recepção na rodada 0, ou presente em quem foi reconhecido ou em quem já recebe na rodada 2 → .startOpeningRule")
    func startOpeningRule() throws {
        let s = try sessions()
        var initiatorWithout = s.s3; initiatorWithout.startOpening = nil
        #expect(throws: SessionStateError.startOpeningRule) { try initiatorWithout.build() }
        var receiverWithout = s.s2; receiverWithout.startOpening = nil
        #expect(throws: SessionStateError.startOpeningRule) { try receiverWithout.build() }
        var acknowledged = s.s1; acknowledged.startOpening = Data(count: 1216)
        #expect(throws: SessionStateError.startOpeningRule) { try acknowledged.build() }
        // s2 uma época adiante: o passo 1 dela foi reconhecido pelo passo 2 do outro — a recepção saiu da rodada 0
        var leftRoundZero = s.s2
        var root = leftRoundZero.root
        let theirs = root.step(sharedSecret: Data(repeating: 4, count: 32))
        leftRoundZero.root = root
        leftRoundZero.send?.acknowledged = true
        leftRoundZero.recv = StoredSession.Receive(chain: theirs.chain, labelKey: theirs.labelKey)
        leftRoundZero.previousReceiveRound = 0
        leftRoundZero.dk = nil
        leftRoundZero.pending = nil
        leftRoundZero.ekOwed = Data(count: 65)
        #expect(throws: SessionStateError.startOpeningRule) { try leftRoundZero.build() }
        leftRoundZero.startOpening = nil
        _ = try leftRoundZero.build()   // controle: sem a abertura pública, é um estado válido
    }

    @Test("início pendente com enc, ek_inicial ou assinatura fora do tamanho do modo, ou hash do corpo que não tem 32 B; abertura pública fora do tamanho do modo → .badKeyLength; com o hash de 32 B, passa")
    func startLengths() throws {
        let s = try sessions()   // s3 é Compacto: enc 32, ek 32, assinatura 64, abertura 32
        let good = try #require(s.s3.startPending)
        func with(enc: Int = 32, ek: Int = 32, sig: Int = 64, hash: Int? = nil) -> StoredSession.StartPending {
            StoredSession.StartPending(enc: Data(count: enc), ekInitial: Data(count: ek), signature: Data(count: sig),
                                       signedBodyHash: hash.map { Data(count: $0) })
        }
        for bad in [with(enc: 31), with(ek: 33), with(sig: 63), with(hash: 31), with(hash: 0), with(hash: 33)] {   // 38-T0125: 33 B (maior que 32) também recusa
            var p = s.s3; p.startPending = bad
            #expect(throws: SessionStateError.badKeyLength) { try p.build() }
        }
        var withHash = s.s3; withHash.startPending = with(hash: 32)
        #expect(try withHash.build().startPending?.signedBodyHash?.count == 32)
        #expect(good.signedBodyHash == nil)
        for size in [31, 33] {
            var p = s.s3; p.startOpening = Data(count: size)
            #expect(throws: SessionStateError.badKeyLength) { try p.build() }
        }
        var classic = s.s2; classic.startOpening = Data(count: 32)   // s2 é Clássico: a abertura tem 33 B
        #expect(throws: SessionStateError.badKeyLength) { try classic.build() }
    }

    @Test("openingPublicSize — o tamanho da abertura pública no formato do convite: 33, 32 e 1.216 B, e é o que o KEM do modo gera")
    func openingPublicSizes() throws {
        for (mode, size) in [(CryptoMode.classic, 33), (.compact, 32), (.quantum, 1216)] {
            #expect(StoredSession.openingPublicSize(mode: mode) == size)
            #expect(try PendingOpening.make(mode: mode, series: 1).publicKeyBytes.count == size)
        }
    }

    @Test("skipped keys: fora de ordem ou repetida, de outra rodada, à frente da recepção, `maxSkippedPerRound` + 1 numa rodada, `maxSkipped` + 1 na sessão")
    func skippedRules() throws {
        let s = try sessions()
        var unordered = s.s1; unordered.skipped = [key(1, 3), key(1, 2)]
        #expect(throws: SessionStateError.skippedOrder) { try unordered.build() }
        var repeated = s.s1; repeated.skipped = [key(1, 3), key(1, 3)]
        #expect(throws: SessionStateError.skippedOrder) { try repeated.build() }
        var otherRound = s.s1; otherRound.skipped = [key(0, 3)]
        #expect(throws: SessionStateError.skippedRound) { try otherRound.build() }
        var ahead = s.s1; ahead.skipped = [key(1, 5)]   // a recepção de s1 está no contador 5
        #expect(throws: SessionStateError.skippedAhead) { try ahead.build() }
        // os dois tetos, um de cada vez: o valor exato passa e o + 1 recusa
        let perRound = UInt32(StoredSession.maxSkippedPerRound)
        func keys(_ round: UInt32, _ count: UInt32) -> [SkippedKey] { (0..<count).map { key(round, $0) } }
        var full = roundThree(s.s1)   // a recepção da rodada 3 no contador `perRound`: as puladas dela vão até `perRound` − 1
        let r: StoredSession.Receive = try #require(full.recv)
        full.recv = StoredSession.Receive(chain: SessionChain(direction: r.chain.direction, round: r.chain.round, ck: r.chain.ck,
                                                              counter: perRound, sessionID: r.chain.sessionID), labelKey: r.labelKey)
        var atRound = full; atRound.skipped = keys(1, perRound)
        #expect(try atRound.build().skipped.count == StoredSession.maxSkippedPerRound)
        var overRound = full; overRound.skipped = keys(1, perRound + 1)   // abaixo do teto da sessão: só a regra por rodada recusa
        #expect(throws: SessionStateError.tooManySkipped) { try overRound.build() }
        var atSession = full; atSession.skipped = keys(1, perRound) + keys(3, perRound)
        #expect(try atSession.build().skipped.count == StoredSession.maxSkipped)
        // nenhuma rodada passa do teto dela; sem o da sessão, a chave da rodada 2 daria `skippedRound`
        var overSession = full; overSession.skipped = keys(1, perRound) + keys(2, 1) + keys(3, perRound)
        #expect(throws: SessionStateError.tooManySkipped) { try overSession.build() }
    }
}
