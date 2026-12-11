import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("SessionStateCodec — o blob SBXT (§19.14, §19.18.9): canônico, estrito")
struct SessionStateCodecTests {
    private let codec = SessionStateCodec()

    @Test("encode recusa a sessão que uma alteração direta deixou inválida — a mesma regra do decode, na porta da gravação (G4, área 1)")
    func encodeRefusesInvalidSession() throws {
        var w = try TestFixtures.makeSessionState()
        let i = try #require(w.state.sessions.firstIndex { $0.dk != nil })
        w.state.sessions[i].ekOwed = Data(repeating: 1, count: 32)            // dk e ekDevida juntos
        #expect(throws: SessionStateError.dkXorEkOwed) { _ = try codec.encode(w.state) }
        var v = try TestFixtures.makeSessionState()
        let r = try #require(v.state.sessions.firstIndex { $0.recv != nil })
        let round = v.state.sessions[r].recv?.chain.round ?? 0
        v.state.sessions[r].recv?.labelKey = round >= 1 ? nil : Data(repeating: 2, count: 32)
        #expect(throws: SessionStateError.badKeyLength) { _ = try codec.encode(v.state) }   // a LK contra a rodada da recepção
    }

    @Test("encode recusa o grupo que uma alteração direta deixou com a mesma abertura (modo, série) duas vezes — a regra do decode (G4, área 1)")
    func encodeRefusesInvalidGroup() throws {
        var w = try TestFixtures.makeSessionState()
        let g = try #require(w.state.groups.firstIndex { !$0.openings.isEmpty })
        w.state.groups[g].openings.append(w.state.groups[g].openings[0])
        #expect(throws: SessionStateError.duplicateOpening) { _ = try codec.encode(w.state) }
        #expect(throws: SessionStateError.duplicateOpening) { _ = try codec.decode(codec.encodeUnvalidated(w.state)) }
    }

    @Test("encodeLegacy aplica a mesma conferência fail-closed do encode: recusa sessão ou grupo inválidos em 0x06 e 0x05")
    func encodeLegacyRefusesInvalidState() throws {
        var w = try TestFixtures.makeSessionState()
        let i = try #require(w.state.sessions.firstIndex { $0.dk != nil })
        w.state.sessions[i].ekOwed = Data(repeating: 1, count: 32)
        for version in [SessionStateCodec.version06, SessionStateCodec.legacyVersion] {
            #expect(throws: SessionStateError.dkXorEkOwed) { _ = try codec.encodeLegacy(w.state, version: version) }
        }
        var g = try TestFixtures.makeSessionState()
        let idx = try #require(g.state.groups.firstIndex { !$0.openings.isEmpty })
        g.state.groups[idx].openings.append(g.state.groups[idx].openings[0])
        for version in [SessionStateCodec.version06, SessionStateCodec.legacyVersion] {
            #expect(throws: SessionStateError.duplicateOpening) { _ = try codec.encodeLegacy(g.state, version: version) }
        }
    }

    // ===== o layout do 0x04 (§19.18.9), para adulterar o wire =====

    private func be32(_ d: Data, _ at: Int) -> Int { Int(d[at]) << 24 | Int(d[at + 1]) << 16 | Int(d[at + 2]) << 8 | Int(d[at + 3]) }

    /// Onde começam as cinco seções da 2ª parte do `0x07` (§62): magic + versão (5 B), o `LP` dos convites (4 + o comprimento dele) e o
    /// `LP` das sessões (4 B); é a base dos offsets que antes eram `5`.
    private func sectionsStart(_ wire: Data) -> Int { 5 + 4 + be32(wire, 5) + 4 }

    /// As cinco seções `LP` da 2ª parte, depois dos convites: grupos (pareados), sessões, chaves, tabela, séries.
    private func sections(_ wire: Data) -> [Data] {
        var out: [Data] = []
        var at = sectionsStart(wire)
        for _ in 0..<5 { let len = be32(wire, at); out.append(wire.subdata(in: at + 4 ..< at + 4 + len)); at += 4 + len }
        #expect(at == wire.count)
        return out
    }

    /// O blob com as seções da 2ª parte trocadas, cada uma com o seu `LP` refeito, e o `LP` da parte refeito; os convites ficam.
    private func rebuild(_ wire: Data, _ secs: [Data]) -> Data {
        var rest = Data()
        for s in secs { rest.append(BE.u32(UInt32(s.count))); rest.append(s) }
        var out = Data(wire.prefix(sectionsStart(wire) - 4))
        out.append(BE.u32(UInt32(rest.count))); out.append(rest)
        return out
    }

    /// As posições da seção da tabela, cada uma com os seus bytes: n(1) ‖ n × (rótulo 8 ‖ idChave 32) ‖ 55 B de campos (sessão 16, contato 16, forma, modo e estado 3, rodada, contador e série 12, registro 8).
    private func positions(_ table: Data) -> [Data] {
        var out: [Data] = []
        var at = 4
        for _ in 0..<be32(table, 0) {
            guard at < table.count, at + 1 + 40 * Int(table[at]) + 55 <= table.count else {
                Issue.record("a seção da tabela não tem o layout do 0x04"); return out
            }
            let size = 1 + 40 * Int(table[at]) + 55
            out.append(table.subdata(in: at ..< at + size))
            at += size
        }
        #expect(at == table.count)
        return out
    }

    private func table(_ ps: [Data]) -> Data { var d = BE.u32(UInt32(ps.count)); ps.forEach { d.append($0) }; return d }

    /// O blob com a seção da tabela trocada por estas posições.
    private func withPositions(_ wire: Data, _ ps: [Data]) -> Data {
        var secs = sections(wire)
        secs[3] = table(ps)
        return rebuild(wire, secs)
    }

    /// Deslocamentos dos campos numa posição de UM rótulo (a do fixture: uma chave por modo): n 0, rótulo 1, idChave 9, sessão 41,
    /// contato 57, forma 73, modo 74, estado 75, rodada 76, contador 80, série 84, registro 88; 96 B.
    private enum At {
        static let label = 1, keyID = 9, session = 41, contact = 57, form = 73, mode = 74, state = 75
        static let round = 76, counter = 80, series = 84, registered = 88, size = 96
    }

    @Test("round-trip: decode(encode(s)) == s, e o re-encode é byte a byte igual (3 modos nas sessões, versão 0x07, §62)")
    func roundTripAllModes() throws {
        var w = try TestFixtures.makeSessionState()
        // uma posição consumida (estado 2) e a sessão dela substituída (estado 1 nas vivas) têm de atravessar o codec
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let sid = w.state.sessions[0].sessionID
        let position = try #require(w.state.table.allPositions.first { $0.form != .opening && $0.session == sid })
        w.state.table.markConsumed(session: sid, round: position.round, counter: position.counter, now: now)
        w.state.table.supersede(session: sid, now: now)
        #expect(w.state.table.allPositions.contains { $0.state == .consumed })
        #expect(w.state.table.allPositions.contains { $0.state == .superseded })
        let wire = try codec.encode(w.state)
        let back = try codec.decode(wire)
        #expect(back == w.state)
        #expect(try codec.encode(back) == wire)
        #expect(wire.prefix(4) == Data("SBXT".utf8) && wire[4] == 0x09)
        for mode in [CryptoMode.classic, .compact, .quantum] { #expect(back.table.keys(of: mode) == [TestFixtures.sessionKeyID(mode)]) }
        // o fixture atravessa o codec com os campos da §19.17: o início pendente de s3 e a abertura pública de s2 e de s3
        #expect(back.sessions[2].startPending == w.state.sessions[2].startPending && back.sessions[2].startPending != nil)
        #expect(back.sessions[1].startOpening == w.state.sessions[1].startOpening && back.sessions[1].startOpening?.count == 33)
        #expect(back.sessions[2].startOpening?.count == 32 && back.sessions[0].startOpening == nil)
    }

    @Test("ZER-SBXT — o decode lê o blob no lugar e cada segredo do estado nasce em buffer próprio: nenhum campo aponta para dentro do blob; zerar o blob (o que o store faz) não toca o estado, e o blob fica zerado de verdade, sem cópia-na-escrita cruzada")
    func decodeDoesNotAliasTheBlob() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        let raw = UnsafeMutableRawPointer.allocate(byteCount: wire.count, alignment: 1)
        defer { raw.deallocate() }
        wire.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: wire.count) }
        var plain = Data(bytesNoCopy: raw, count: wire.count, deallocator: .none)   // buffer MEU, referência única
        var state = try codec.decode(plain)
        let inside = { (d: Data) -> Bool in d.withUnsafeBytes { p in
            guard let b = p.baseAddress else { return false }
            return b >= UnsafeRawPointer(raw) && b < UnsafeRawPointer(raw + wire.count) } }
        let s1 = state.sessions[0], s2 = state.sessions[1], s3 = state.sessions[2]
        let secrets: [Data] = [s1.root.rk, try #require(s1.send).chain.ck, try #require(s1.recv).chain.ck, try #require(s1.recv?.labelKey),
                               try #require(s1.ekOwed), s1.skipped[0].mk, try #require(s2.pending).labelKey, try #require(s2.pending).enc,
                               try #require(s3.startPending).signature, try #require(s3.startPending).enc, try #require(s3.startOpening),
                               state.groups[0].openings[0].key.scrubbableSecret()]
        for (i, secret) in secrets.enumerated() { #expect(!inside(secret), "o segredo \(i) do estado aponta para dentro do blob") }
        for p in state.table.allPositions {
            #expect(!inside(p.session) && p.labels.allSatisfy { !inside($0.label) && !inside($0.keyID) })
        }
        for mode in [CryptoMode.classic, .compact, .quantum] { #expect(state.table.keys(of: mode).allSatisfy { !inside($0) }) }
        plain.secureScrub()
        #expect((0..<wire.count).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0 },
                "o scrub do blob não zerou o buffer: alguém ainda o compartilha (o leitor sobreviveu ao decode?)")
        #expect(state == w.state, "zerar o blob mudou o estado: um campo aliasava o buffer")
        state.scrub()
    }

    @Test("o encode nasce num buffer só, do tamanho medido: o blob devolvido tem buffer próprio (não aliasa nenhum segredo do estado) e o re-encode é idêntico")
    func encodeIsOneBuffer() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        let inside = { (d: Data) -> Bool in wire.withUnsafeBytes { p in d.withUnsafeBytes { q in
            guard let b = p.baseAddress, let c = q.baseAddress else { return false }
            return c >= b && c < b + wire.count } } }
        let signature = try #require(w.state.sessions[2].startPending).signature
        #expect(!inside(w.state.sessions[0].root.rk) && !inside(signature))
        #expect(try codec.encode(w.state) == wire)
    }

    @Test("decode ESTRITO — byte a mais no fim → .trailingData; versão 0x01, 0x02, 0x03, 0x04 ou 0x0A → .unsupportedVersion (o 0x0A é a seguinte; o 0x08, o 0x07, o 0x06 e o 0x05 são legados lidos, §62.3, TASK-76 e AT79-02; o 0x04 não é mais lido); magic errado → .badMagic")
    func strictEnvelope() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var extra = wire; extra.append(0x00)
        #expect(throws: SessionStateError.trailingData) { try codec.decode(extra) }
        for version: UInt8 in [0x01, 0x02, 0x03, 0x04, 0x0A] {
            var v = wire; v[4] = version
            #expect(throws: SessionStateError.unsupportedVersion) { try codec.decode(v) }
        }
        var m = wire; m[0] = 0x00
        #expect(throws: SessionStateError.badMagic) { try codec.decode(m) }
    }

    @Test("decode ESTRITO — sobra DENTRO da seção de sessões → .trailingData")
    func sectionTrailing() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        // a seção de sessões é o 2º LP da 2ª parte: offset = base + 4 + len(grupos); o LP da parte (4 B antes da base) cresce junto
        let base = sectionsStart(wire)
        let groupsLen = be32(wire, base)
        let sessLenAt = base + 4 + groupsLen
        let sessLen = Int(wire[sessLenAt]) << 24 | Int(wire[sessLenAt + 1]) << 16 | Int(wire[sessLenAt + 2]) << 8 | Int(wire[sessLenAt + 3])
        var bad = wire
        bad.insert(0x00, at: sessLenAt + 4 + sessLen)              // 1 byte a mais no fim da seção
        bad.replaceSubrange(base - 4 ..< base, with: BE.u32(UInt32(be32(wire, base - 4) + 1)))
        let newLen = UInt32(sessLen + 1)
        bad[sessLenAt] = UInt8(newLen >> 24); bad[sessLenAt + 1] = UInt8((newLen >> 16) & 0xFF)
        bad[sessLenAt + 2] = UInt8((newLen >> 8) & 0xFF); bad[sessLenAt + 3] = UInt8(newLen & 0xFF)
        #expect(throws: SessionStateError.trailingData) { try codec.decode(bad) }
    }

    @Test("decode ESTRITO — `maxSkippedPerRound` skipped keys numa rodada e `maxSkipped` na sessão decodificam; uma a mais em cada teto → .tooManySkipped; privada de 31 B → .badPrivateLength")
    func tooManySkippedAndBadPrivate() throws {
        let w = try TestFixtures.makeSessionState()
        // o encode recusa o estado acima do teto: aqui o blob sai sem a conferência (`encodeUnvalidated`), para o DECODE decidir
        let wire = try codec.encode(w.state)
        // skippedCount de s1: contato 16 ‖ série 4 ‖ modo 1 ‖ iniciador 1 ‖ id 16 ‖ rk 32 ‖ rodada 4 ‖ envio 1+32+4+4+1 ‖
        // recepção 1+32+4+4+32 (a LK: rodada 1) ‖ anterior 1 ‖ dk 1 ‖ ekDevida 1+1216 ‖ pendente 1 ‖ início pendente 1 ‖
        // abertura pública 1 (0x03, §19.17.5) ‖ últimaAceita 8 ‖ lastSent 8 (§26.1, 0x05)
        let base = sectionsStart(wire)
        let sessStart = base + 4 + be32(wire, base) + 4
        let skippedCountAt = sessStart + 4 + (16 + 4 + 1 + 1 + 16 + 32 + 4) + (1 + 32 + 4 + 4 + 1) + (1 + 32 + 4 + 4 + 32)
            + 1 + 1 + (1 + 1216) + 1 + 1 + 1 + 8 + 8
        #expect(wire[skippedCountAt] == 1)
        // a s1 na recepção da `round`, no contador 100 (acima de toda pulada), com `count` puladas em cada rodada dada
        func blob(round: UInt32, previous: UInt32?, _ counts: [(round: UInt32, count: UInt32)]) throws -> Data {
            var state: SessionState = w.state
            let s: StoredSession = state.sessions[0]
            let r: StoredSession.Receive = try #require(s.recv)
            state.sessions[0].recv = StoredSession.Receive(chain: SessionChain(direction: r.chain.direction, round: round, ck: r.chain.ck,
                                                                               counter: 100, sessionID: r.chain.sessionID), labelKey: r.labelKey)
            state.sessions[0].root = SessionRoot(rk: s.root.rk, sessionID: s.root.sessionID, round: round)
            state.sessions[0].previousReceiveRound = previous
            state.sessions[0].skipped = counts.flatMap { entry -> [SkippedKey] in
                (0..<entry.count).map { SkippedKey(round: entry.round, counter: $0, mk: Data(count: 32), registeredAt: 1_700_000_000) }
            }
            return codec.encodeUnvalidated(state)
        }
        let b = UInt32(StoredSession.maxSkippedPerRound)
        let atRound: Data = try blob(round: 1, previous: nil, [(round: 1, count: b)])
        #expect(try codec.decode(atRound).sessions.flatMap(\.skipped).count == StoredSession.maxSkippedPerRound)
        let overRound: Data = try blob(round: 1, previous: nil, [(round: 1, count: b + 1)])   // abaixo do teto da sessão: só a regra por rodada recusa
        #expect(overRound[skippedCountAt] == UInt8(b + 1))
        #expect(throws: SessionStateError.tooManySkipped) { try codec.decode(overRound) }
        let atSession: Data = try blob(round: 3, previous: 1, [(round: 1, count: b), (round: 3, count: b)])
        #expect(try codec.decode(atSession).sessions.flatMap(\.skipped).count == StoredSession.maxSkipped)
        // nenhuma rodada passa do teto dela; sem o da sessão, a chave da rodada 2 daria `skippedRound`
        let overSession: Data = try blob(round: 3, previous: 1, [(round: 1, count: b), (round: 2, count: 1), (round: 3, count: b)])
        #expect(throws: SessionStateError.tooManySkipped) { try codec.decode(overSession) }
        // privada curta: 1º registro do 1º grupo da 2ª parte (o pareado) — offset base+4 (LP)+4 (count) + 16+8+16+16 + 1 (count) + 1 (modo) + 4 (série) → privLen(2)
        let privLenAt = base + 4 + 4 + 16 + 8 + 16 + 16 + 1 + 1 + 4
        #expect(wire[privLenAt] == 0 && wire[privLenAt + 1] == 32)
        var short = wire; short[privLenAt + 1] = 31
        #expect(throws: SessionStateError.badPrivateLength) { try codec.decode(short) }
    }

    @Test("tabela canônica: as posições aparecem no wire em ordem crescente do menor rótulo, seja qual for a ordem de inserção")
    func tableIsCanonicallyOrdered() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        let ps = positions(sections(wire)[3])
        #expect(ps.count == w.state.table.allPositions.count && ps.count > 1)
        #expect(ps.allSatisfy { $0[0] == 1 && $0.count == At.size }, "o fixture mudou: uma chave por modo, um rótulo por posição")
        let labels = ps.map { $0.subdata(in: At.label ..< At.label + 8) }
        for i in 1..<labels.count { #expect(labels[i - 1].lexicographicallyPrecedes(labels[i]), "posição \(i) fora de ordem") }
        // a ordem de inserção não muda o wire:
        var reversed = w.state
        reversed.table = SessionLookupTable(positions: w.state.table.allPositions.reversed(), registeredKeys: w.state.table.registeredKeys,
                                            lastConsumedSeries: w.state.table.consumedSeries)
        #expect(try codec.encode(reversed) == wire)
    }

    @Test("decode ESTRITO — o mesmo (modo, série) duas vezes num grupo → .duplicateOpening")
    func duplicateOpening() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        // série do 2º registro do 1º grupo → igual à do 1º (1): registro 1 começa em privLenAt(1º)+2+32; série em +1
        let rec0 = sectionsStart(wire) + 4 + 4 + 16 + 8 + 16 + 16 + 1
        let rec1 = rec0 + 1 + 4 + 2 + 32
        var dup = wire
        dup[rec1 + 4] = 1   // byte baixo da série (era 2)
        #expect(throws: SessionStateError.duplicateOpening) { try codec.decode(dup) }
    }

    @Test("decode canônico — posições e séries em ordem estritamente crescente, instante da tabela ≤ 2^53 (achado do fuzz, 14/09)")
    func canonicalOrderAndTimestamp() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        let secs = sections(wire)
        func rebuilt(table: Data? = nil, series: Data? = nil) -> Data {
            rebuild(wire, [secs[0], secs[1], secs[2], table ?? secs[3], series ?? secs[4]])
        }
        let ps = positions(secs[3])
        #expect(ps.count > 1)
        // série = contato 16 ‖ modo 1 ‖ série 4 = 21 B
        func series(_ items: [(Data, UInt8, UInt32)]) -> Data {
            var d = BE.u32(UInt32(items.count))
            items.forEach { d.append($0.0); d.append($0.1); d.append(BE.u32($0.2)) }
            return d
        }
        var big = ps[0]
        big.replaceSubrange(At.registered ..< At.size, with: BE.u64(0x1000_0000_0000_0001))
        let u1 = Data(repeating: 0x01, count: 16), u2 = Data(repeating: 0x02, count: 16)
        // controles: canônico decodifica e re-encoda igual (contatos crescentes; mesmo contato com modos crescentes)
        for ok in [rebuilt(series: series([(u1, 0x03, 5), (u2, 0x03, 7)])), rebuilt(series: series([(u1, 0x01, 5), (u1, 0x03, 7)]))] {
            #expect(try codec.encode(try codec.decode(ok)) == ok)
        }
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(rebuilt(table: table([ps[1], ps[0]] + ps[2...]))) }
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(rebuilt(table: table([ps[0], ps[0]] + ps[1...]))) }
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.decode(rebuilt(table: table([big] + ps[1...]))) }
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(rebuilt(series: series([(u2, 0x03, 5), (u1, 0x03, 7)]))) }
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(rebuilt(series: series([(u1, 0x03, 5), (u1, 0x03, 7)]))) }
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(rebuilt(series: series([(u1, 0x03, 5), (u1, 0x01, 7)]))) }
    }

    @Test("decode ESTRITO da posição — modo fora de {1,2,3} → .badMode; estado fora de {0,1,2,3} → .badFlag (o 0x03, encerrada, passa a válido: §26.1)")
    func tableEntryModeAndFlagStrict() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var ps = positions(sections(wire)[3])
        let original = ps[0]
        ps[0][At.mode] = 0x00
        #expect(throws: SessionStateError.badMode) { try codec.decode(withPositions(wire, ps)) }
        ps[0] = original
        ps[0][At.state] = 0x04
        #expect(throws: SessionStateError.badFlag) { try codec.decode(withPositions(wire, ps)) }
    }

    @Test("decode ESTRITO — reconhecido fora de {0,1} → .badFlag; e o decode passa pelas invariantes: envio de s1 sem reconhecimento e sem dk → .dkRule")
    func acknowledgedFlagAndInvariants() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        let base = sectionsStart(wire)
        // reconhecido de s1: seção de sessões (LP 4, count 4) ‖ contato 16 ‖ série 4 ‖ modo 1 ‖ iniciador 1 ‖ id 16 ‖ rk 32 ‖
        // rodada 4 ‖ flag do envio 1 ‖ ck 32 ‖ contador 4 ‖ rodada 4
        let acknowledgedAt = base + 4 + be32(wire, base) + 4 + 4 + 16 + 4 + 1 + 1 + 16 + 32 + 4 + 1 + 32 + 4 + 4
        #expect(wire[acknowledgedAt] == 0x01)
        var two = wire; two[acknowledgedAt] = 0x02
        #expect(throws: SessionStateError.badFlag) { try codec.decode(two) }
        var unacknowledged = wire; unacknowledged[acknowledgedAt] = 0x00
        #expect(throws: SessionStateError.dkRule) { try codec.decode(unacknowledged) }
    }

    @Test("decode ESTRITO — posição de INÍCIO fora da rodada 0, ou de abertura ainda não usada (sessão zerada) com contador fora da janela 0…openingWindow − 1 → .openingEntryNotZero; dentro da janela, e a de uma sessão em qualquer contador, decodificam (§19.17.3)")
    func openingEntryNotZero() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        let ps = positions(sections(wire)[3])
        // a 1ª posição vira INÍCIO com sessão, rodada e contador escolhidos
        let ofSession = Data(repeating: 0, count: 15) + Data([1])
        func opening(round: UInt32, counter: UInt32, session: Data = Data(count: 16)) -> Data {
            var p = ps[0]
            p[At.form] = 0x03
            p.replaceSubrange(At.session ..< At.session + 16, with: session)
            p.replaceSubrange(At.round ..< At.series, with: BE.u32(round) + BE.u32(counter))
            return withPositions(wire, [p] + ps[1...])
        }
        #expect(throws: SessionStateError.openingEntryNotZero) { try codec.decode(opening(round: 1, counter: 0)) }
        #expect(throws: SessionStateError.openingEntryNotZero) { try codec.decode(opening(round: 1, counter: 0, session: ofSession)) }
        #expect(throws: SessionStateError.openingEntryNotZero) { try codec.decode(opening(round: 0, counter: SessionDerivation.openingWindow)) }
        #expect(throws: SessionStateError.openingEntryNotZero) { try codec.decode(opening(round: 0, counter: .max)) }
        for counter: UInt32 in [0, SessionDerivation.openingWindow - 1] {
            let back = try codec.decode(opening(round: 0, counter: counter))
            #expect(back.table.allPositions.first?.counter == counter && back.table.allPositions.first?.form == .opening)
        }
        let position = try codec.decode(opening(round: 0, counter: 300, session: ofSession))
        #expect(position.table.allPositions.first?.counter == 300 && position.table.allPositions.first?.session == ofSession)
    }

    @Test("decode — posição com estado 0x02 (consumida) decodifica e volta consumida")
    func consumedEntryDecodes() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var ps = positions(sections(wire)[3])
        ps[0][At.state] = 0x02
        let back = try codec.decode(withPositions(wire, ps))
        #expect(back.table.allPositions.first?.state == .consumed)
    }

    @Test("decode — posição com estado 0x03 (encerrada, §26.1) decodifica e volta encerrada")
    func closedEntryDecodes() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var ps = positions(sections(wire)[3])
        ps[0][At.state] = 0x03
        let back = try codec.decode(withPositions(wire, ps))
        #expect(back.table.allPositions.first?.state == .closed)
    }

    @Test("encode/decode — posições de INÍCIO registradas COM contato voltam iguais; a abertura não usada leva a sessão zerada e o contato no wire (§62: a sem contato não existe em memória)")
    func openingEntriesRoundTrip() throws {
        var w = try TestFixtures.makeSessionState()
        let at = Date(timeIntervalSince1970: 1_700_000_000)
        let paired = w.state.groups[0].openings[1]   // Clássico série 2: a série consumida de A é 2, então a posição viva não é anterior
        w.state.table.registerOpening(contact: w.contactA, mode: paired.key.publicKey.mode,
                                      publicKey: paired.key.publicKey.rawRepresentation, series: paired.series, now: at)
        let wire = try codec.encode(w.state)
        let back = try codec.decode(wire)
        #expect(back == w.state)
        #expect(try codec.encode(back) == wire, "o re-encode não é canônico")
        let mode = paired.key.publicKey.mode
        let keyID = TestFixtures.sessionKeyID(mode)
        let contactBytes = withUnsafeBytes(of: w.contactA.uuid) { Data($0) }
        for counter in UInt32(0)..<8 {
            let label = SessionDerivation.openingLabel(publicKey: paired.key.publicKey.rawRepresentation, counter: counter, keyID: keyID)
            // a posição começa 1 B antes do rótulo (o n)
            let start = try #require(wire.range(of: label)?.lowerBound) - At.label
            #expect(wire[start] == 1 && wire[start + At.keyID ..< start + At.session] == keyID, "o par (rótulo, idChave) não foi ao wire")
            #expect(wire[start + At.session ..< start + At.contact] == Data(count: 16), "a sessão da abertura não usada não saiu zerada")
            #expect(wire[start + At.contact ..< start + At.form] == contactBytes, "o contato da posição não foi ao wire")
            #expect(wire[start + At.counter ..< start + At.series] == BE.u32(counter), "o contador da posição da janela não foi ao wire")
            #expect(back.table.find(label) == .hit(.init(session: Data(count: 16), contact: w.contactA, form: .opening, mode: mode, round: 0,
                                                         counter: counter, series: paired.series, keyID: keyID)))
        }
    }

    @Test("decode ESTRITO — na 0x07, posição de CADEIA, RODADA ou INÍCIO com o contato zerado → .entryWithoutContact, em toda forma (R3, §62.3)")
    func entryWithoutContact() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var ps = positions(sections(wire)[3])
        // a posição do teste é a PRIMEIRA de CADEIA ou RODADA — o fixture também tem as posições de INÍCIO de s2 (§19.17.3), e a
        // ordem é a dos rótulos, que mudam a cada fixture
        let i = try #require(ps.firstIndex { $0[At.form] != 0x03 })
        let original = ps[i]
        ps[i].replaceSubrange(At.contact ..< At.form, with: Data(count: 16))
        #expect(throws: SessionStateError.entryWithoutContact) { try codec.decode(withPositions(wire, ps)) }
        // a mesma posição como INÍCIO (a forma de abertura, que a 0x06 aceitava sem contato): na 0x07 também recusa
        ps[i] = original
        ps[i][At.form] = 0x03
        ps[i].replaceSubrange(At.session ..< At.contact, with: Data(count: 16))
        ps[i].replaceSubrange(At.round ..< At.series, with: Data(count: 8))
        ps[i].replaceSubrange(At.contact ..< At.form, with: Data(count: 16))
        #expect(throws: SessionStateError.entryWithoutContact) { try codec.decode(withPositions(wire, ps)) }
    }

    @Test("decode da 0x06 (legado) — a posição de INÍCIO com o contato zerado é lida, conferida e DESCARTADA, não entra na tabela; CADEIA ou RODADA sem contato segue recusando (§62.3)")
    func legacyOpeningWithoutContactIsDropped() throws {
        let state = try TestFixtures.makeSessionState().state
        let wire = try codec.encodeLegacy(state, version: SessionStateCodec.version06)
        var secs = flatSections(wire)
        var ps = positions(secs[3])
        let i = try #require(ps.firstIndex { $0[At.form] != 0x03 })
        ps[i].replaceSubrange(At.contact ..< At.form, with: Data(count: 16))
        secs[3] = table(ps)
        #expect(throws: SessionStateError.entryWithoutContact) { try codec.decode(flatRebuild(wire, secs)) }
        ps[i][At.form] = 0x03
        ps[i].replaceSubrange(At.session ..< At.contact, with: Data(count: 16))
        ps[i].replaceSubrange(At.round ..< At.series, with: Data(count: 8))
        secs[3] = table(ps)
        let back = try codec.decode(flatRebuild(wire, secs))
        let label = ps[i].subdata(in: At.label ..< At.keyID)
        #expect(!back.table.allPositions.contains { $0.labels.contains { $0.label == label } }, "a posição de início sem contato entrou na tabela")
        #expect(back.table.allPositions.count == ps.count - 1, "a descartada foi a única a sair")
    }

    @Test("encode/decode — depois de um acceptStart de verdade no contador 2: a posição consumida, as da sessão que nasceu (com o contador delas), a janela aposentada da série menor e a série consumida voltam iguais")
    func acceptedStartRoundTrip() throws {
        var w = try TestFixtures.makeSessionState()
        let at = Date(timeIntervalSince1970: 1_700_000_000)
        let low = w.state.groups[0].openings[4], high = w.state.groups[0].openings[5]   // Quantum, séries 1 e 2
        for o in [low, high] {
            w.state.table.registerOpening(contact: w.contactA, mode: o.key.publicKey.mode,
                                          publicKey: o.key.publicKey.rawRepresentation, series: o.series, now: at)
        }
        let highKey = high.key.publicKey.rawRepresentation, lowKey = low.key.publicKey.rawRepresentation
        let k = TestFixtures.sessionKeyID(.quantum)
        let session = Data(repeating: 0x5E, count: 16)
        let accepted1 = w.state.table.acceptStart(label: SessionDerivation.openingLabel(publicKey: highKey, counter: 2, keyID: k),
                                                  publicKey: highKey, session: session, now: at)
        #expect(accepted1)
        let key = SessionLookupTable.SeriesKey(contact: w.contactA, mode: .quantum)
        #expect(w.state.table.consumedSeries[key] == 2)
        let wire = try codec.encode(w.state)
        let back = try codec.decode(wire)
        #expect(back == w.state)
        #expect(try codec.encode(back) == wire, "o re-encode não é canônico")
        #expect(back.table.find(SessionDerivation.openingLabel(publicKey: highKey, counter: 2, keyID: k)) == .alreadyRead)
        for counter in (UInt32(0)...10) where counter != 2 {
            #expect(back.table.find(SessionDerivation.openingLabel(publicKey: highKey, counter: counter, keyID: k))
                    == .hit(.init(session: session, contact: w.contactA, form: .opening, mode: .quantum, round: 0, counter: counter,
                                  series: 2, keyID: k)),
                    "contador \(counter)")
        }
        for counter in UInt32(0)..<8 {
            #expect(back.table.find(SessionDerivation.openingLabel(publicKey: lowKey, counter: counter, keyID: k)) == .earlierSession(series: 1))
        }
        #expect(back.table.consumedSeries[key] == 2)
    }


    // ===== §19.18.9: o conjunto de chaves e os rótulos-irmãos no SBXT 0x04 =====

    /// O fixture com uma SEGUNDA chave Quantum registrada (maior que a do fixture): as posições Quantum com material ganham o
    /// rótulo-irmão dela.
    private func twoQuantumKeys() throws -> (state: SessionState, first: Data, second: Data) {
        var w = try TestFixtures.makeSessionState()
        let first = TestFixtures.sessionKeyID(.quantum), second = Data(repeating: 0xF0, count: 32)
        try w.state.registerKey(second, mode: .quantum, now: Date(timeIntervalSince1970: 1_700_000_000))
        return (w.state, first, second)
    }

    @Test("rótulos-irmãos — com duas chaves no modo, a posição vai ao wire com n = 2 e os pares em ordem de idChave; round-trip igual, re-encode canônico, e os dois rótulos voltam apontando para a mesma posição, cada um com a sua chave")
    func siblingLabelsRoundTrip() throws {
        let (state, first, second) = try twoQuantumKeys()
        #expect(state.table.keys(of: .quantum) == [first, second])
        let wire = try codec.encode(state)
        let back = try codec.decode(wire)
        #expect(back == state)
        #expect(try codec.encode(back) == wire)
        let ps = positions(sections(wire)[3])
        let pairs = ps.filter { $0[0] == 2 }
        #expect(!pairs.isEmpty, "nenhuma posição ganhou o rótulo-irmão")
        for p in pairs {
            #expect(p[At.keyID ..< At.keyID + 32] == first && p[At.keyID + 40 ..< At.keyID + 72] == second, "pares fora da ordem de idChave")
        }
        // uma posição VIVA de sessão: a de abertura não pareada responde `.unpairedOpening`, e a abertura abaixo da série consumida
        // `.earlierSession` — escolher pela ordem dos rótulos (aleatórios no fixture) deixava o teste vermelho numa em três
        let position = try #require(back.table.allPositions.first {
            $0.labels.count == 2 && $0.state == .live && $0.session != SessionLookupTable.noSession
        })
        let byFirst = try #require(position.label(for: first)), bySecond = try #require(position.label(for: second))
        guard case .hit(let a) = back.table.find(byFirst), case .hit(let b) = back.table.find(bySecond) else {
            Issue.record("os rótulos-irmãos não acertam a posição"); return
        }
        #expect(a.keyID == first && b.keyID == second)
        #expect(a.session == b.session && a.round == b.round && a.counter == b.counter && a.form == b.form)
    }

    @Test("decode ESTRITO de chavesRegistradas → .keySetRule: modo fora de ordem, modo repetido, conjunto vazio, chaves fora de ordem ou repetidas; modo fora de {1,2,3} → .badMode; sobra na seção → .trailingData; duas chaves em ordem num modo decodificam (a posição pode ter menos rótulos que o conjunto)")
    func keySetStrict() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        let secs = sections(wire)
        let k1 = TestFixtures.sessionKeyID(.classic), k2 = TestFixtures.sessionKeyID(.compact), k3 = TestFixtures.sessionKeyID(.quantum)
        func keys(_ modes: [(UInt8, [Data])], extra: Data = Data()) -> Data {
            var d = BE.u32(UInt32(modes.count))
            for (tag, ks) in modes { d.append(tag); d.append(BE.u32(UInt32(ks.count))); ks.forEach { d.append($0) } }
            d.append(extra)
            return d
        }
        let expected = keys([(0x01, [k1]), (0x02, [k2]), (0x03, [k3])])
        #expect(secs[2] == expected, "o fixture mudou: a seção de chaves não é count 3 ‖ (modo ‖ n 1 ‖ idChave) por modo")
        func with(_ k: Data) -> Data { rebuild(wire, [secs[0], secs[1], k, secs[3], secs[4]]) }
        let high = Data(repeating: 0xF0, count: 32)
        #expect(with(expected) == wire, "o controle: a seção remontada é o wire")
        let two = with(keys([(0x01, [k1]), (0x02, [k2]), (0x03, [k3, high])]))
        #expect(try codec.encode(try codec.decode(two)) == two)
        let refused: [Data] = [
            keys([(0x02, [k2]), (0x01, [k1]), (0x03, [k3])]),
            keys([(0x01, [k1]), (0x01, [high]), (0x02, [k2]), (0x03, [k3])]),
            keys([(0x01, [k1]), (0x02, [k2]), (0x03, [k3]), (0x03, [high])]),
            keys([(0x01, [k1]), (0x02, [k2]), (0x03, [])]),
            keys([(0x01, [k1]), (0x02, [k2]), (0x03, [high, k3])]),
            keys([(0x01, [k1]), (0x02, [k2]), (0x03, [k3, k3])]),
        ]
        for k in refused { #expect(throws: SessionStateError.keySetRule) { try codec.decode(with(k)) } }
        // AT6-08: o teto do registro (`maxKeysPerMode`, 255) vale no decode — 255 chaves num modo decodificam, 256 são keySetRule
        let others: [Data] = (0..<255).map { Data(SHA256.hash(data: Data("AT6-08".utf8) + Data([UInt8($0)]))) }
        func sortedKeys(_ ks: [Data]) -> [Data] { ks.sorted { $0.lexicographicallyPrecedes($1) } }
        let atCeiling = try codec.decode(with(keys([(0x01, [k1]), (0x02, [k2]), (0x03, sortedKeys([k3] + others.dropLast()))])))
        #expect(atCeiling.table.keys(of: .quantum).count == 255, "o controle: 255 chaves num modo decodificam")
        #expect(throws: SessionStateError.keySetRule) {
            try codec.decode(with(keys([(0x01, [k1]), (0x02, [k2]), (0x03, sortedKeys([k3] + others))])))
        }
        #expect(throws: SessionStateError.badMode) { try codec.decode(with(keys([(0x01, [k1]), (0x02, [k2]), (0x04, [k3])]))) }
        #expect(throws: SessionStateError.trailingData) {
            try codec.decode(with(keys([(0x01, [k1]), (0x02, [k2]), (0x03, [k3])], extra: Data([0x00]))))
        }
    }

    @Test("decode ESTRITO dos rótulos da posição → .positionLabels: posição sem rótulo, pares fora da ordem de idChave, a mesma chave duas vezes, chave fora do conjunto, chave de outro modo; o rótulo (o primeiro par) de outra posição posto nesta (cai pela ORDEM das posições, medido: com o `guard seen.insert` tirado ele segue passando; a repetição isolada é o teste abaixo) → .unorderedEntries")
    func positionLabelsStrict() throws {
        let (state, first, second) = try twoQuantumKeys()
        let wire = try codec.encode(state)
        let ps = positions(sections(wire)[3])
        let i = try #require(ps.firstIndex { $0[0] == 2 })
        let p = ps[i]
        let pairA = p.subdata(in: 1 ..< 41), pairB = p.subdata(in: 41 ..< 81), tail = p.subdata(in: 81 ..< p.count)
        #expect(pairA.suffix(32) == first && pairB.suffix(32) == second)
        func replaced(_ q: Data) -> Data { var qs = ps; qs[i] = q; return withPositions(wire, qs) }
        func position(_ pairs: [Data]) -> Data { var d = Data([UInt8(pairs.count)]); pairs.forEach { d.append($0) }; d.append(tail); return d }
        func pair(_ label: Data, _ keyID: Data) -> Data { label + keyID }
        // controle: a mesma posição remontada pelos pedaços é o wire
        #expect(replaced(position([pairA, pairB])) == wire)
        #expect(throws: SessionStateError.positionLabels) { try codec.decode(replaced(position([]))) }
        #expect(throws: SessionStateError.positionLabels) { try codec.decode(replaced(position([pairB, pairA]))) }
        #expect(throws: SessionStateError.positionLabels) {
            try codec.decode(replaced(position([pairA, pair(pairB.prefix(8), first)])))
        }
        #expect(throws: SessionStateError.positionLabels) {
            try codec.decode(replaced(position([pairA, pair(pairB.prefix(8), Data(repeating: 0xFE, count: 32))])))
        }
        #expect(throws: SessionStateError.positionLabels) {
            try codec.decode(replaced(position([pair(pairA.prefix(8), TestFixtures.sessionKeyID(.classic))])))
        }
        // o rótulo de outra posição posto nesta: recusado pela ordem das posições (G4 r31, K-diff-1: a repetição isolada é o teste abaixo)
        let other = ps[i == 0 ? 1 : 0].subdata(in: At.label ..< At.keyID)
        #expect(throws: SessionStateError.unorderedEntries) {
            try codec.decode(replaced(position([pair(other, first), pairB])))
        }
    }

    @Test("G4 r31, K-diff-1 — a REPETIÇÃO do rótulo isolada (`guard seen.insert(label).inserted`): o rótulo NÃO-menor da posição A trocado pelo NÃO-menor da B mantém os dois menores e a ordem das posições íntegra, e o decode recusa só pela repetição → .unorderedEntries; o controle (a troca por um rótulo novo, na mesma posição) decodifica")
    func repeatedLabelIsolatedFromTheOrderRule() throws {
        let (state, _, _) = try twoQuantumKeys()
        let wire = try codec.encode(state)
        let ps = positions(sections(wire)[3])
        func label(_ p: Data, _ k: Int) -> Data { p.subdata(in: 1 + 40 * k ..< 1 + 40 * k + 8) }
        func notMin(_ p: Data) -> Int { label(p, 0).lexicographicallyPrecedes(label(p, 1)) ? 1 : 0 }
        let twoLabeled = ps.indices.filter { ps[$0][0] == 2 }
        try #require(twoLabeled.count >= 2, "a montagem não tem duas posições com dois rótulos")
        let a = twoLabeled[0], b = twoLabeled[1]
        let aMin = label(ps[a], 1 - notMin(ps[a])), bMin = label(ps[b], 1 - notMin(ps[b])), bNotMin = label(ps[b], notMin(ps[b]))
        #expect(aMin.lexicographicallyPrecedes(bMin) && bMin.lexicographicallyPrecedes(bNotMin), "a construção não deixou a ordem íntegra: aMin < bMin < bNotMin")
        func swapping(_ newLabel: Data) -> Data {
            var qs = ps
            qs[a].replaceSubrange(1 + 40 * notMin(ps[a]) ..< 1 + 40 * notMin(ps[a]) + 8, with: newLabel)
            return withPositions(wire, qs)
        }
        // controle: um rótulo novo (maior que os dois menores, ausente da tabela) no mesmo lugar decodifica
        var fresh = bNotMin
        fresh[fresh.startIndex] = 0xFF; fresh[fresh.startIndex + 1] = 0xFF
        #expect(!ps.contains { p in (0..<Int(p[0])).contains { label(p, $0) == fresh } }, "o rótulo do controle já existe")
        _ = try codec.decode(swapping(fresh))
        #expect(throws: SessionStateError.unorderedEntries) { try codec.decode(swapping(bNotMin)) }
    }


    // ===== §19.17.5: o início pendente e a abertura pública no SBXT (o layout das sessões do 0x03 segue no 0x04) =====

    /// O wire de um estado com UMA sessão, e onde ela começa: magic 4 ‖ versão 1 ‖ LP dos convites (4 + count 4) ‖ LP da 2ª parte 4 ‖ LP dos grupos (4 + count 4) ‖ LP das sessões 4 ‖ count 4.
    private func single(_ s: StoredSession) throws -> (wire: Data, start: Int) {
        (try codec.encode(SessionState(groups: [], sessions: [s], table: SessionLookupTable())), 5 + 4 + 4 + 4 + 4 + 4 + 4 + 4)
    }

    /// Refaz o wire de uma sessão só com `removed` bytes tirados a partir de `at` (dentro da sessão), acertando o `LP` da seção das
    /// sessões e o `LP` da 2ª parte, que a contém.
    private func cut(_ wire: Data, at: Int, removed: Int) -> Data {
        var d = wire
        d.removeSubrange(at ..< at + removed)
        let base = sectionsStart(wire)
        let lenAt = base + 4 + be32(wire, base)
        d.replaceSubrange(lenAt ..< lenAt + 4, with: BE.u32(UInt32(be32(wire, lenAt) - removed)))
        d.replaceSubrange(base - 4 ..< base, with: BE.u32(UInt32(be32(wire, base - 4) - removed)))
        return d
    }

    @Test("SBXT — o início pendente com o hash do corpo presente atravessa o codec, byte a byte; e as três flags novas (início pendente, hash, abertura pública) fora de {0,1} → .badFlag")
    func startPendingRoundTripAndFlags() throws {
        let s3 = try TestFixtures.makeSessionState().state.sessions[2]   // Compacto: enc 32, ek 32, assinatura 64, abertura 32
        let pending = try #require(s3.startPending)
        let hash = Data((0..<32).map { UInt8($0) })
        let withHash = try StoredSession(contact: s3.contact, series: s3.series, mode: s3.mode, initiatedByMe: true, sessionID: s3.sessionID,
                                         root: s3.root, send: s3.send, recv: nil, previousReceiveRound: nil, dk: s3.dk, ekOwed: nil,
                                         pending: nil,
                                         startPending: .init(enc: pending.enc, ekInitial: pending.ekInitial, signature: pending.signature,
                                                             signedBodyHash: hash),
                                         startOpening: s3.startOpening, lastAccepted: s3.lastAccepted, lastSent: s3.lastAccepted, skipped: [])
        let (wire, start) = try single(withHash)
        let back = try codec.decode(wire)
        #expect(back.sessions == [withHash] && back.sessions[0].startPending?.signedBodyHash == hash)
        #expect(try codec.encode(back) == wire)
        // s3: contato 16 ‖ série 4 ‖ modo 1 ‖ iniciador 1 ‖ id 16 ‖ rk 32 ‖ rodada 4 ‖ envio 1+32+4+4+1 ‖ recepção 1 ‖ anterior 1 ‖
        // dk 1+32 ‖ ekDevida 1 ‖ pendente 1 ‖ [início pendente: flag ‖ enc 32 ‖ ek 32 ‖ assinatura 64 ‖ flag do hash ‖ hash 32] ‖
        // [abertura pública: flag ‖ 32]
        let startFlag = start + (16 + 4 + 1 + 1 + 16 + 32 + 4) + (1 + 32 + 4 + 4 + 1) + 1 + 1 + (1 + 32) + 1 + 1
        let hashFlag = startFlag + 1 + 32 + 32 + 64
        let openingFlag = hashFlag + 1 + 32
        #expect(wire[startFlag] == 0x01 && wire[hashFlag] == 0x01 && wire[openingFlag] == 0x01)
        #expect(wire[hashFlag + 1 ..< hashFlag + 33] == hash && wire[startFlag + 65 ..< startFlag + 129] == pending.signature)
        for at in [startFlag, hashFlag, openingFlag] {
            var bad = wire; bad[at] = 0x02
            #expect(throws: SessionStateError.badFlag) { try codec.decode(bad) }
        }
    }

    @Test("SBXT — o decode passa pelas invariantes do início: s3 sem o início pendente → .startPendingRule; s3 sem a abertura pública → .startOpeningRule; s2 sem a abertura pública → .startOpeningRule")
    func startInvariantsOnDecode() throws {
        let sessions = try TestFixtures.makeSessionState().state.sessions
        let (wire3, start3) = try single(sessions[2])
        let startFlag = start3 + (16 + 4 + 1 + 1 + 16 + 32 + 4) + (1 + 32 + 4 + 4 + 1) + 1 + 1 + (1 + 32) + 1 + 1
        #expect(wire3[startFlag] == 0x01 && wire3[startFlag + 129] == 0x00, "o fixture mudou: o início pendente de s3 não está onde o teste espera")
        // tira o conteúdo do início pendente (enc 32 ‖ ek 32 ‖ assinatura 64 ‖ flag do hash 1) e baixa a flag
        var noPending = cut(wire3, at: startFlag + 1, removed: 129)
        noPending[startFlag] = 0x00
        #expect(throws: SessionStateError.startPendingRule) { try codec.decode(noPending) }
        // tira a abertura pública (32 B) e baixa a flag dela
        let openingFlag = startFlag + 1 + 129
        #expect(wire3[openingFlag] == 0x01)
        var noOpening = cut(wire3, at: openingFlag + 1, removed: 32)
        noOpening[openingFlag] = 0x00
        #expect(throws: SessionStateError.startOpeningRule) { try codec.decode(noOpening) }
        // s2 (Clássico, recebi): ... envio 1+32+4+4+1 ‖ recepção 1+32+4+4 (rodada 0: sem LK) ‖ anterior 1 ‖ dk 1+32 ‖ ekDevida 1 ‖
        // pendente 1+65+65+32 ‖ início pendente 1 ‖ [abertura pública: flag ‖ 33]
        let (wire2, start2) = try single(sessions[1])
        let opening2 = start2 + (16 + 4 + 1 + 1 + 16 + 32 + 4) + (1 + 32 + 4 + 4 + 1) + (1 + 32 + 4 + 4) + 1 + (1 + 32) + 1
            + (1 + 65 + 65 + 32) + 1
        #expect(wire2[opening2 - 1] == 0x00 && wire2[opening2] == 0x01, "o fixture mudou: a abertura pública de s2 não está onde o teste espera")
        var receiverWithout = cut(wire2, at: opening2 + 1, removed: 33)
        receiverWithout[opening2] = 0x00
        #expect(throws: SessionStateError.startOpeningRule) { try codec.decode(receiverWithout) }
    }

    // ===== §60 (T3): a migração do SBXT 0x05 — as janelas gravadas pela regra de 8 alargam até a de 10, com as sessões =====

    /// O `sbxt_v05_legado.json`, gravado pelo código de 8 (o gerador temporário do registro da §60): o blob base no nível de cima, como no
    /// v04, e os três blobs do T3 com as contagens deles — `alheias` (o (g)), `guarda` e `fronteira` (o (j)).
    private struct LegacyFixture: Decodable {
        struct Opening: Decodable { let modo: UInt8; let serie: UInt32; let publica: String }
        struct Group: Decodable { let id: String; let notAfter: UInt64; let usedInviteID: String; let pairedContact: UUID?; let aberturas: [Opening] }
        struct Series: Decodable { let contato: UUID; let modo: UInt8; let ultima: UInt32 }
        struct Blob: Decodable { let blob: String; let sessoes: Int; let entradas: Int }
        let sessoes: Int
        let entradas: Int
        let series: [Series]
        let grupos: [Group]
        let blob: String
        let alheias: Blob
        let guarda: Blob
        let fronteira: Blob
    }

    private func legacy() throws -> LegacyFixture {
        let url = try #require(Bundle.module.url(forResource: "sbxt_v05_legado", withExtension: "json"))
        return try JSONDecoder().decode(LegacyFixture.self, from: Data(contentsOf: url))
    }

    private func bytes(_ b64: String) throws -> Data { try #require(Data(base64Encoded: b64)) }

    /// Quantas posições de INÍCIO SEM contato (forma 0x03, contato zerado) a tabela de um blob LEGADO de cinco seções (0x05) traz, lidas
    /// direto dos bytes e não pelo codec: o decode da 0x06/0x05 as lê, confere e DESCARTA (§62), e a contagem do que sobra é `entradas − isto`.
    private func legacyUnpairedOpenings(_ wire: Data) -> Int { flatTable(wire).filter(\.openingWithoutContact).count }

    /// O layout PLANO do legado (0x06 e 0x05): as cinco seções logo depois de magic + versão, sem a moldura de duas partes.
    private func flatSections(_ wire: Data) -> [Data] {
        var out: [Data] = []
        var at = 5
        for _ in 0..<5 { let len = be32(wire, at); out.append(wire.subdata(in: at + 4 ..< at + 4 + len)); at += 4 + len }
        #expect(at == wire.count)
        return out
    }

    /// O blob plano com as seções trocadas, cada uma com o seu `LP` refeito.
    private func flatRebuild(_ wire: Data, _ secs: [Data]) -> Data {
        var out = Data(wire.prefix(5))
        for s in secs { out.append(BE.u32(UInt32(s.count))); out.append(s) }
        return out
    }

    /// As posições da tabela de um blob PLANO, lidas dos bytes: os rótulos dela e se é uma posição de INÍCIO (forma 0x03) com o contato zerado.
    private func flatTable(_ wire: Data) -> [(labels: Set<Data>, openingWithoutContact: Bool)] {
        let table = flatSections(wire)[3]
        var out: [(labels: Set<Data>, openingWithoutContact: Bool)] = []
        var p = 4
        for _ in 0..<be32(table, 0) {
            let n = Int(table[p])
            let labels = Set((0..<n).map { table.subdata(in: p + 1 + 40 * $0 ..< p + 1 + 40 * $0 + 8) })
            let fields = p + 1 + 40 * n   // sessão 16 ‖ contato 16 ‖ forma 1 ‖ … (55 B)
            out.append((labels, table[fields + 32] == 0x03 && table[fields + 16 ..< fields + 32].allSatisfy { $0 == 0 }))
            p = fields + 55
        }
        return out
    }

    /// O mesmo wire com o byte da versão trocado para o `0x06` (o legado que não alarga): o layout plano é o mesmo, e o `0x06` decodifica
    /// sem alargar — é o estado de antes da migração, a referência das bordas.
    private func asCurrent(_ wire: Data) -> Data { var v = wire; v[4] = SessionStateCodec.version06; return v }

    private func byLabel(_ t: SessionLookupTable) -> [Data: SessionLookupTable.Position] {
        var out: [Data: SessionLookupTable.Position] = [:]
        for p in t.allPositions { for l in p.labels { out[l.label] = p } }
        return out
    }

    /// Uma janela, conferida contador a contador em `range`: cada contador tem UMA posição viva com o rótulo de cada chave registrada do
    /// modo (`derive(contador, idChave)`, calculado aqui pela `SessionDerivation`, nunca copiado), da sessão, rodada e forma pedidas. As
    /// posições acima da borda — a maior do intervalo que já existia em `before`, o estado sem alargar — herdam da borda a sessão, o
    /// contato, o modo, a rodada, a forma, a série e o `registeredAt` (o (d)).
    private func expectWindow(_ after: SessionLookupTable, before: SessionLookupTable, _ name: String, mode: CryptoMode, session: Data,
                              round: UInt32, form: SessionForm, _ range: ClosedRange<UInt32>, derive: (UInt32, Data) -> Data) {
        let keys = after.keys(of: mode)
        let now = byLabel(after), old = byLabel(before)
        var border: SessionLookupTable.Position?
        for c in range {
            let labels = keys.map { derive(c, $0) }
            let found = labels.compactMap { now[$0] }
            guard found.count == keys.count, let p = found.first, found.allSatisfy({ $0 == p }) else {
                Issue.record("\(name): o contador \(c) não tem uma posição com os \(keys.count) rótulos do modo"); continue
            }
            #expect(p.labels.count == keys.count, "\(name): a posição do contador \(c) tem \(p.labels.count) rótulos")
            #expect(p.session == session && p.round == round && p.form == form && p.counter == c && p.mode == mode && p.state == .live,
                    "\(name): a posição do contador \(c) não é desta janela, ou não está viva")
            if let b = old[labels[0]] { border = b; continue }
            guard let b = border else { Issue.record("\(name): o contador \(c) é novo e não há borda abaixo dele"); continue }
            #expect(p.contact == b.contact && p.series == b.series && p.registeredAt == b.registeredAt,
                    "\(name): a posição nova do contador \(c) não herdou da borda (contador \(b.counter))")
        }
    }

    private func liveCounters(_ t: SessionLookupTable, session: Data, round: UInt32, form: SessionForm, from: UInt32) -> [UInt32] {
        t.allPositions.filter { $0.session == session && $0.round == round && $0.form == form && $0.state == .live && $0.counter >= from }
            .map(\.counter).sorted()
    }

    /// As janelas que a `widenWindows` cobre num estado (a (a) a (d) do §60.2 item 3), cada uma conferida pela `expectWindow`. Devolve
    /// quantas conferiu, para quem chama provar que as percorreu.
    @discardableResult
    private func expectAllWindows(_ s: SessionState, before: SessionState, skipping skip: Set<Data> = []) -> Int {
        let o = SessionDerivation.openingWindow, w = SessionDerivation.receiveWindow
        var n = 0
        // (a) cada abertura ainda não usada de cada grupo PAREADO: 0…O−1, pela abertura pública. O grupo não pareado não tem posição (§62): o
        // decode da 0x06/0x05 as descarta antes de alargar, e a janela não volta
        let at = byLabel(s.table)
        for g in s.groups {
            for op in g.openings {
                let pk = op.key.publicKey.rawRepresentation
                if g.pairedContact == nil {
                    let keys = s.table.keys(of: op.key.publicKey.mode)
                    let back = (0..<o).contains { c in keys.contains { at[SessionDerivation.openingLabel(publicKey: pk, counter: c, keyID: $0)]?.form == .opening } }
                    #expect(!back, "a janela da abertura \(op.key.publicKey.mode) série \(op.series) do grupo não pareado voltou à tabela")
                    continue
                }
                expectWindow(s.table, before: before.table, "abertura \(op.key.publicKey.mode) série \(op.series)", mode: op.key.publicKey.mode,
                             session: SessionLookupTable.noSession, round: 0, form: .opening, 0...(o - 1)) {
                    SessionDerivation.openingLabel(publicKey: pk, counter: $0, keyID: $1)
                }
                n += 1
            }
        }
        for st in s.sessions where !skip.contains(st.sessionID) {
            if let recv = st.recv {
                let from = recv.chain.counter
                if recv.chain.round == 0 {
                    // (b) o INÍCIO da rodada 0 de uma sessão que o outro abriu
                    if !st.initiatedByMe, let pk = st.startOpening {
                        expectWindow(s.table, before: before.table, "início da sessão", mode: st.mode, session: st.sessionID, round: 0,
                                     form: .opening, from...(from + w - 1)) {
                            SessionDerivation.openingLabel(publicKey: pk, counter: $0, keyID: $1)
                        }
                        #expect(liveCounters(s.table, session: st.sessionID, round: 0, form: .opening, from: from) == Array(from...(from + w - 1)))
                        n += 1
                    }
                } else {
                    // (c) a recepção da rodada 1 em diante: a CADEIA pelo CK de cada contador, a RODADA pela LK da época, cada uma por si
                    var cks: [UInt32: Data] = [from: recv.chain.ck]
                    for c in from..<(from + w - 1) { cks[c + 1] = SessionDerivation.nextChainKey(ck: cks[c]!) }
                    expectWindow(s.table, before: before.table, "CADEIA", mode: st.mode, session: st.sessionID, round: recv.chain.round,
                                 form: .chain, from...(from + w - 1)) {
                        SessionDerivation.label(ck: cks[$0]!, counter: $0, form: .chain, keyID: $1)
                    }
                    #expect(liveCounters(s.table, session: st.sessionID, round: recv.chain.round, form: .chain, from: from) == Array(from...(from + w - 1)))
                    n += 1
                    if let lk = recv.labelKey {
                        expectWindow(s.table, before: before.table, "RODADA", mode: st.mode, session: st.sessionID, round: recv.chain.round,
                                     form: .round, from...(from + w - 1)) {
                            SessionDerivation.roundLabel(lk: lk, counter: $0, keyID: $1)
                        }
                        #expect(liveCounters(s.table, session: st.sessionID, round: recv.chain.round, form: .round, from: from) == Array(from...(from + w - 1)))
                        n += 1
                    }
                }
            }
            // (d) a janela do passo que espero (há dk)
            if st.dk != nil {
                let lk = st.root.nextRoundLabelKey()
                let round = st.root.round &+ 1
                expectWindow(s.table, before: before.table, "passo esperado", mode: st.mode, session: st.sessionID, round: round,
                             form: .round, 0...(w - 1)) {
                    SessionDerivation.roundLabel(lk: lk, counter: $0, keyID: $1)
                }
                #expect(liveCounters(s.table, session: st.sessionID, round: round, form: .round, from: 0) == Array(0...(w - 1)))
                n += 1
            }
        }
        return n
    }

    @Test("§60 (T3) — migração do 0x05: o blob que o código de 8 escreveu é lido uma última vez e as janelas alargam até a de 10 — as aberturas não usadas (a), o INÍCIO da rodada 0 (b), a CADEIA e a RODADA (c) e o passo esperado (d), cada uma de `from` a `from + receiveWindow − 1`, um rótulo por chave do modo; a posição nova herda da borda; dois decodes iguais; o que sai grava em 0x06 e relido é o mesmo")
    func migratesLegacyBlob() throws {
        let fx = try legacy()
        let blob = try bytes(fx.blob)
        #expect(blob[4] == SessionStateCodec.legacyVersion && SessionStateCodec.legacyVersion == 0x05 && fx.sessoes == 3,
                "o fixture não é o blob 0x05 com as três sessões")
        let dropped = legacyUnpairedOpenings(blob)
        #expect(dropped == 48, "o blob 0x05 traz 48 posições de INÍCIO sem contato (LEV5 §4.3): o fixture mudou")
        let before = try codec.decode(asCurrent(blob))
        #expect(before.table.allPositions.count == fx.entradas - dropped, "o vigente alargou o que não devia, descartou outra coisa, ou o fixture mudou")
        let state = try codec.decode(blob)
        #expect(state.sessions.count == fx.sessoes)
        #expect(state.sessions == before.sessions, "a migração mexeu nas sessões")
        for mode in [CryptoMode.quantum, .classic] { #expect(state.table.keys(of: mode).count == 2, "a segunda chave do \(mode) saiu") }
        #expect(state.groups.count == fx.grupos.count)
        for (g, want) in zip(state.groups, fx.grupos) {
            #expect(g.id == Data(base64Encoded: want.id) && g.notAfter == want.notAfter && g.pairedContact == want.pairedContact)
            #expect(g.openings.map(\.key.modeTag) == want.aberturas.map(\.modo) && g.openings.map(\.series) == want.aberturas.map(\.serie))
        }
        #expect(state.table.consumedSeries.count == fx.series.count)
        // (a)–(d) e o herdar da borda (d): as 6 aberturas do grupo PAREADO (as do não pareado foram descartadas), o INÍCIO da s2, a CADEIA e a RODADA da s1, o passo esperado
        // da s2; a s3 (substituída) é o (h). A janela que separa "até from + 9" de "a borda mais dois" é a da s1: a recepção no contador 5
        // e a borda no 7 (TestFixtures.makeSessionState), então a borda mais dois daria 8…9, e o certo é 8…14.
        let s3 = state.sessions[2].sessionID
        #expect(expectAllWindows(state, before: before, skipping: [s3]) == 6 + 1 + 2 + 1, "a conferência não percorreu as 10 janelas")
        #expect(state.table.allPositions.count > before.table.allPositions.count, "nada alargou")
        // dois decodes do mesmo blob dão o mesmo estado (o decode não tem relógio)
        #expect(try codec.decode(blob) == state)
        // (c) o re-encode é o vigente, e relido é o mesmo estado e o mesmo blob
        let rewritten = try codec.encode(state)
        #expect(rewritten[4] == SessionStateCodec.version && SessionStateCodec.version == 0x09)
        #expect(try codec.decode(rewritten) == state)
        #expect(try codec.encode(codec.decode(rewritten)) == rewritten)
        // (e) idempotente: o vigente que sai da migração, alargado de novo, não muda
        var again = state
        again.widenWindows()
        #expect(again == state)
    }

    @Test("§60 (T3 b) — depois da migração, o acceptStart no contador 9 de uma abertura não usada do grupo pareado aceita, e a janela da sessão que nasce fica 0…19 sem buraco")
    func migratedOpeningAcceptsTheTenthStart() throws {
        let fx = try legacy()
        var state = try codec.decode(try bytes(fx.blob))
        let paired = try #require(state.groups.first { $0.pairedContact != nil })
        let op = try #require(paired.openings.first { $0.key.publicKey.mode == .quantum })
        let pk = op.key.publicKey.rawRepresentation
        let key = try #require(state.table.keys(of: .quantum).first)
        let session = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        // o fixture é o estado da regra de 8: o contador 9 é a 10ª mensagem do começo, a que a migração tem de deixar abrir
        let at: UInt32 = 9
        let accepted = state.table.acceptStart(label: SessionDerivation.openingLabel(publicKey: pk, counter: at, keyID: key), publicKey: pk,
                                               session: session, now: Date(timeIntervalSince1970: 1_700_000_100))
        #expect(accepted)
        let counters = state.table.allPositions.filter { $0.session == session }.map(\.counter).sorted()
        #expect(counters == Array(0...(at + SessionDerivation.receiveWindow)))
    }

    @Test("§60 (T3 f) — o mesmo blob com o byte da versão trocado para o do vigente decodifica SEM alargar (o 0x06 é legado lido, sem a widenWindows): o número de posições é o do fixture menos as sem contato descartadas, e o re-encode relido é o mesmo estado")
    func currentVersionDoesNotWiden() throws {
        let fx = try legacy()
        let raw = try bytes(fx.blob)
        let state = try codec.decode(asCurrent(raw))
        #expect(state.table.allPositions.count == fx.entradas - legacyUnpairedOpenings(raw))
        #expect(try codec.decode(try codec.encode(state)) == state)
    }

    @Test("§62.3 — a posição de INÍCIO sem contato DESCARTADA não volta no decode da 0x05, seja a borda da janela (viva ou consumida) ou o topo dela (1 a 9 posições): o rótulo não está na tabela e a contagem é a do legado menos as descartadas (o `widenWindows` a recriava viva, com o contato da vizinha, porque a vizinha passava a ser a borda)")
    func discardedOpeningDoesNotComeBack() throws {
        for consumedEdge in [false, true] {
            var state = try TestFixtures.makeSessionState().state
            if consumedEdge {
                let edge = try #require(state.table.allPositions.filter { $0.form == .opening }.max { $0.counter < $1.counter })
                state.table.markConsumed(session: edge.session, round: 0, counter: edge.counter, now: Date(timeIntervalSince1970: 1_700_000_000))
            }
            state.widenWindows()   // o que o código de 8 e a migração deixam: o estado alargado, ponto fixo da widenWindows
            let wire = try codec.encodeLegacy(state, version: SessionStateCodec.legacyVersion)
            let secs = flatSections(wire), ps = positions(secs[3])
            let base = try codec.decode(wire).table.allPositions.count
            try #require(base == ps.count, "o legado alargado é ponto fixo: o decode não acrescenta posição")
            // as posições de INÍCIO (forma 0x03) do maior contador para o menor: a primeira é a borda da janela
            let openings = ps.enumerated().filter { $0.element[At.form] == 0x03 }.sorted { be32($0.element, At.counter) > be32($1.element, At.counter) }
            try #require(openings.count >= 10, "o fixture tem a janela de INÍCIO da s2 com 11 posições")
            for k in 1...9 {
                var patched = ps
                for o in openings.prefix(k) { patched[o.offset].replaceSubrange(At.contact ..< At.form, with: Data(count: 16)) }
                var s = secs; s[3] = table(patched)
                let back = try codec.decode(flatRebuild(wire, s))
                let gone = Set(openings.prefix(k).map { $0.element.subdata(in: At.label ..< At.keyID) })
                #expect(!back.table.allPositions.contains { $0.labels.contains { gone.contains($0.label) } },
                        "borda \(consumedEdge ? "consumida" : "viva"), topo \(k): a descartada voltou à tabela")
                #expect(back.table.allPositions.count == base - k,
                        "borda \(consumedEdge ? "consumida" : "viva"), topo \(k): \(back.table.allPositions.count) posições, esperava \(base - k)")
            }
        }
    }

    @Test("§62.3 — a abertura de um grupo NÃO pareado ainda sem sessão (a chamada (a) do `widenWindows`, a de `noSession`) com o contato zerado na borda e no topo da janela (1 a 9 posições) não volta no decode da 0x05: o `excluding` tem de chegar a essa chamada também, senão a vizinha viva vira a borda e recria a descartada")
    func discardedUnusedOpeningDoesNotComeBack() throws {
        var made = try TestFixtures.makeSessionState()
        let unpaired = try #require(made.state.groups.first { $0.pairedContact == nil })
        let opening = try #require(unpaired.openings.first { $0.key.publicKey.mode == .classic })
        made.state.table.registerOpening(contact: made.contactA, mode: .classic, publicKey: opening.key.publicKey.rawRepresentation,
                                         series: opening.series, now: Date(timeIntervalSince1970: 1_700_000_000))
        var state = made.state
        state.widenWindows()   // o estado alargado, ponto fixo da widenWindows
        let wire = try codec.encodeLegacy(state, version: SessionStateCodec.legacyVersion)
        let secs = flatSections(wire), ps = positions(secs[3])
        let base = try codec.decode(wire).table.allPositions.count
        try #require(base == ps.count, "o legado alargado é ponto fixo: o decode não acrescenta posição")
        // as posições de INÍCIO (forma 0x03) SEM sessão (a abertura ainda não usada), do maior contador para o menor: a primeira é a borda
        let window = ps.enumerated().filter { $0.element[At.form] == 0x03 && $0.element[At.session ..< At.contact].allSatisfy { $0 == 0 } }
            .sorted { be32($0.element, At.counter) > be32($1.element, At.counter) }
        try #require(window.count == Int(SessionDerivation.openingWindow), "a janela da abertura sem sessão tem openingWindow posições")
        for k in 1...9 {
            var patched = ps
            for o in window.prefix(k) { patched[o.offset].replaceSubrange(At.contact ..< At.form, with: Data(count: 16)) }
            var s = secs; s[3] = table(patched)
            let back = try codec.decode(flatRebuild(wire, s))
            let gone = Set(window.prefix(k).map { $0.element.subdata(in: At.label ..< At.keyID) })
            #expect(!back.table.allPositions.contains { $0.labels.contains { gone.contains($0.label) } }, "topo \(k): a descartada voltou à tabela")
            #expect(back.table.allPositions.count == base - k, "topo \(k): \(back.table.allPositions.count) posições, esperava \(base - k)")
        }
    }

    @Test("§60 (T3 g) — a posição alheia: com os rótulos de X (contador 9, chave menor) e de Y (contador 8, chave maior) ocupados por posições da s1, o decode não lança e as alheias não mudam; em X o 8 entra com as duas chaves e o 9 não entra; em Y o 8 não entra e o 9 entra com as duas")
    func migrationSkipsAlienLabels() throws {
        let fx = try legacy()
        let wire = try bytes(fx.alheias.blob)
        let before = try codec.decode(asCurrent(wire))
        #expect(before.table.allPositions.count == fx.alheias.entradas - legacyUnpairedOpenings(wire) && before.sessions.count == fx.alheias.sessoes)
        let state = try codec.decode(wire)
        let s1 = state.sessions[0].sessionID
        let aliens = { (t: SessionLookupTable) in t.allPositions.filter { $0.session == s1 && $0.form == .chain && $0.counter >= 30 } }
        #expect(aliens(before.table).count == 2)
        #expect(aliens(state.table) == aliens(before.table), "uma alheia mudou")
        let unpaired = try #require(state.groups.first { $0.pairedContact == nil })
        let quantum = unpaired.openings.filter { $0.key.publicKey.mode == .quantum }
        #expect(quantum.count == 2)
        let x = quantum[0].key.publicKey.rawRepresentation, y = quantum[1].key.publicKey.rawRepresentation
        let keys = state.table.keys(of: .quantum)
        let at = byLabel(state.table)
        func opening(_ pk: Data, _ c: UInt32) -> [SessionLookupTable.Position?] {
            keys.map { k in at[SessionDerivation.openingLabel(publicKey: pk, counter: c, keyID: k)].flatMap { $0.form == .opening ? $0 : nil } }
        }
        // os contadores 8 e 9 são os do fixture (as alheias A e B), a 9ª e a 10ª posições de uma janela que a regra de 8 gravou com 0…7.
        // §62: X e Y são aberturas do grupo NÃO pareado, e as posições delas foram descartadas na migração: nenhuma janela volta (o pulo da
        // alheia pela widen, que este teste exercia aqui, é o `widenSkipsAlienLabels` da tabela)
        for pk in [x, y] { for c in UInt32(0)..<SessionDerivation.openingWindow { #expect(opening(pk, c).allSatisfy { $0 == nil }, "a janela do grupo não pareado voltou (contador \(c))") } }
    }

    @Test("§60 (T3 h) — a sessão substituída (a s3) não ganha posição viva: as posições dela são as do fixture, todas substituídas")
    func migrationDoesNotGrowMarkedWindows() throws {
        let fx = try legacy()
        let blob = try bytes(fx.blob)
        let before = try codec.decode(asCurrent(blob)), state = try codec.decode(blob)
        let s3 = state.sessions[2].sessionID
        let of = { (t: SessionLookupTable) in t.allPositions.filter { $0.session == s3 } }
        #expect(!of(before.table).isEmpty && of(before.table).allSatisfy { $0.state == .superseded })
        #expect(of(state.table) == of(before.table))
    }

    @Test("§60 (T3 j) — o contador alto: com as recepções da s1 e da s2 no UInt32.max − 8 o decode não trava, as posições delas são as do wire, e o passo esperado da s2 e as aberturas alargam; com a da s1 no UInt32.max − 9, a CADEIA dela vai até UInt32.max, e a RODADA fica como está")
    func migrationGuardsTheHighCounter() throws {
        let fx = try legacy()
        let w = SessionDerivation.receiveWindow
        // a guarda: a (b) e a (c) ficam como estão; o resto alarga
        let guarda = try bytes(fx.guarda.blob)
        let gBefore = try codec.decode(asCurrent(guarda))
        #expect(gBefore.table.allPositions.count == fx.guarda.entradas - legacyUnpairedOpenings(guarda) && gBefore.sessions.count == fx.guarda.sessoes)
        // o UInt32.max − 8 é o primeiro contador em que from + 9 passa de 2³² − 1 (o fixture), e por isso a fronteira da guarda
        #expect(gBefore.sessions[0].recv?.chain.counter == UInt32.max - 8 && gBefore.sessions[1].recv?.chain.counter == UInt32.max - 8)
        let g = try codec.decode(guarda)
        let s1 = g.sessions[0].sessionID, s2 = g.sessions[1].sessionID
        let recvOf = { (t: SessionLookupTable, s: Data, round: UInt32) in t.allPositions.filter { $0.session == s && $0.round == round } }
        #expect(recvOf(g.table, s1, 1) == recvOf(gBefore.table, s1, 1), "a recepção guardada da s1 mudou")
        #expect(recvOf(g.table, s2, 0) == recvOf(gBefore.table, s2, 0), "a recepção guardada da s2 mudou")
        var copy = g
        copy.sessions = []
        // as aberturas e o passo esperado da s2 alargam (a guarda pula a janela, e não sai da widenWindows)
        #expect(expectAllWindows(copy, before: SessionState(groups: gBefore.groups, sessions: [], table: gBefore.table)) == 6)
        let step = g.sessions[1].root.round &+ 1
        #expect(liveCounters(g.table, session: s2, round: step, form: .round, from: 0) == Array(0...(w - 1)))
        // a fronteira: a recepção da s1 no UInt32.max − 9, com a CADEIA de verdade de UInt32.max − 9 a UInt32.max − 2
        let fronteira = try bytes(fx.fronteira.blob)
        let fBefore = try codec.decode(asCurrent(fronteira))
        #expect(fBefore.table.allPositions.count == fx.fronteira.entradas - legacyUnpairedOpenings(fronteira) && fBefore.sessions.count == fx.fronteira.sessoes)
        let from = UInt32.max - 9   // o fixture: o último contador em que a guarda deixa alargar
        #expect(fBefore.sessions[0].recv?.chain.counter == from)
        #expect(liveCounters(fBefore.table, session: s1, round: 1, form: .chain, from: from) == Array(from...(UInt32.max - 2)))
        let f = try codec.decode(fronteira)
        let f1 = f.sessions[0].sessionID
        #expect(liveCounters(f.table, session: f1, round: 1, form: .chain, from: from) == Array(from...UInt32.max))
        let rodada = { (t: SessionLookupTable) in t.allPositions.filter { $0.session == f1 && $0.round == 1 && $0.form == .round } }
        #expect(rodada(f.table) == rodada(fBefore.table), "a RODADA sem borda no intervalo mudou")
    }

    @Test("§60 (T3 i) — migração do 0x05, estrita no envelope: byte a mais no fim, LP que passa do buffer e seção de grupos malformada recusam; o 0x04 não é mais lido (unsupportedVersion)")
    func legacyIsStrict() throws {
        let fx = try legacy()
        let blob = try bytes(fx.blob)
        var extra = blob; extra.append(0x00)
        #expect(throws: SessionStateError.trailingData) { try codec.decode(extra) }
        #expect(throws: SessionStateError.short) { try codec.decode(blob.dropLast()) }
        var badGroups = blob; badGroups[5 + 4 + 4 + 16 + 8 + 16 + 16 + 1] = 0x09   // o modo da 1ª abertura do 1º grupo
        #expect(throws: SessionStateError.badMode) { try codec.decode(badGroups) }
        let v04 = try #require(Bundle.module.url(forResource: "sbxt_v04_legado", withExtension: "json"))
        struct Old: Decodable { let blob: String }
        let old = try bytes(try JSONDecoder().decode(Old.self, from: Data(contentsOf: v04)).blob)
        #expect(old[4] == 0x04)
        #expect(throws: SessionStateError.unsupportedVersion) { try codec.decode(old) }
    }

    // ===== §26.1: a guarda dos instantes (lastAccepted e lastSent) no teto do decode (2^53) =====

    @Test("a guarda dos instantes no vigente: lastAccepted e lastSent decodificam em 2^53 e recusam (timestampOutOfRange) em 2^53+1 — no encode e no decode —, cada guarda isolada da outra")
    func timestampGuardOnCurrentVersion() throws {
        let ceiling: UInt64 = 1 << 53
        var w = try TestFixtures.makeSessionState()
        w.state.sessions[0].lastAccepted = ceiling
        w.state.sessions[0].lastSent = ceiling
        #expect(try codec.decode(codec.encode(w.state)) == w.state, "o teto exato não decodifica")

        var overAccepted = w.state
        overAccepted.sessions[0].lastAccepted = ceiling + 1
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.encode(overAccepted) }
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.decode(codec.encodeUnvalidated(overAccepted)) }

        var overSent = w.state
        overSent.sessions[0].lastSent = ceiling + 1
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.encode(overSent) }
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.decode(codec.encodeUnvalidated(overSent)) }
    }

    // ===== §29 (b): a guarda do registro da chave pulada no teto do decode (2^53) =====

    @Test("§29 G3 — a guarda do registro da chave pulada no vigente: decodifica em 2^53 e recusa (timestampOutOfRange) em 2^53+1, no encode e no decode (mutantes: a guarda ausente; a guarda estrita)")
    func skippedRegistrationGuardOnCurrentVersion() throws {
        let ceiling: UInt64 = 1 << 53
        var w = try TestFixtures.makeSessionState()
        // s1 tem a recepção na rodada 1, contador 5: a pulada (1, 3) é a do fixture, com o registro trocado
        w.state.sessions[0].skipped = [SkippedKey(round: 1, counter: 3, mk: Data(count: 32), registeredAt: ceiling)]
        #expect(try codec.decode(codec.encode(w.state)) == w.state, "o teto exato não decodifica")

        var over = w.state
        over.sessions[0].skipped = [SkippedKey(round: 1, counter: 3, mk: Data(count: 32), registeredAt: ceiling + 1)]
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.encode(over) }
        #expect(throws: SessionStateError.timestampOutOfRange) { try codec.decode(codec.encodeUnvalidated(over)) }
    }

    @Test("as privadas que o decode reconstrói dos bytes do blob — e cujos bytes zera logo depois — funcionam: o que foi encapsulado para cada abertura e cada dk antes do encode abre com a chave decodificada, nos três modos (a comparação pela pública não pegaria uma privada corrompida; G4, área 1, rodada 4)")
    func decodedPrivatesStillDecapsulate() throws {
        let state = try TestFixtures.makeSessionState().state
        var cases: [(enc: Data, ss: Data, key: (SessionState) -> OpeningPrivateKey?)] = []
        var modes = Set<UInt8>()
        for (g, group) in state.groups.enumerated() {
            for (o, opening) in group.openings.enumerated() {
                let sealed = try SessionKEM.encapsulate(to: opening.key.publicKey)
                cases.append((sealed.enc, sealed.ss, { $0.groups[g].openings[o].key }))
                modes.insert(opening.key.modeTag)
            }
        }
        for (i, session) in state.sessions.enumerated() {
            guard let dk = session.dk else { continue }
            let sealed = try SessionKEM.encapsulate(to: dk.publicKey)
            cases.append((sealed.enc, sealed.ss, { $0.sessions[i].dk }))
            modes.insert(dk.modeTag)
        }
        #expect(modes == [0x01, 0x02, 0x03], "o fixture não cobre os três modos")
        let decoded = try codec.decode(try codec.encode(state))
        for c in cases {
            let key = try #require(c.key(decoded))
            #expect(try SessionKEM.decapsulate(c.enc, with: key) == c.ss, "a privada decodificada não abre o que foi encapsulado para ela")
        }
    }

    @Test("o decode que falha não deixa segredo para trás: nem das sessões já montadas (a tabela quebrada depois delas), nem da que falha no meio (cada sessão por vez, com a invariante quebrada depois de lidos todos os segredos dela) — nenhum buffer que ele pediu guarda uma raiz, uma cadeia, uma LK, uma chave pulada, a assinatura do início ou a semente de uma privada (G4, área 1, rodada 5)")
    func failedDecodeLeavesNoSecretBehind() throws {
        let state = try TestFixtures.makeSessionState().state
        var secrets = Set<Data>()
        for s in state.sessions {
            secrets.insert(s.root.rk)
            if let x = s.send?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.labelKey { secrets.insert(x) }
            if let x = s.pending?.labelKey { secrets.insert(x) }
            if let x = s.startPending?.signature { secrets.insert(x) }
            if let dk = s.dk { secrets.insert(dk.scrubbableSecret()) }
            for k in s.skipped { secrets.insert(k.mk) }
        }
        for g in state.groups { for o in g.openings { secrets.insert(o.key.scrubbableSecret()) } }
        #expect(secrets.count >= 10, "o fixture não tem segredos bastantes para o teste valer")
        let wire = try codec.encode(state)
        let ps = positions(sections(wire)[3])
        var failing: [(name: String, wire: Data)] = [("a tabela fora de ordem, depois das sessões", withPositions(wire, [ps[1], ps[0]] + ps[2...]))]
        for i in state.sessions.indices {
            var broken = state
            broken.sessions[i].lastAccepted = (1 << 53) + 1
            failing.append(("a sessão \(i) com o instante fora do teto, depois dos segredos dela", codec.encodeUnvalidated(broken)))
        }
        for c in failing {
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionStateError.self) { _ = try codec.decode(c.wire, buffers: buffers.make) }
            let left = buffers.contents.filter { secrets.contains($0) }.count
            #expect(left == 0, "\(c.name): \(left) segredo(s) ficaram num buffer do decode")
        }
        // o controle: no decode que dá certo, os segredos das sessões estão nesses buffers até o scrub — o teste os enxerga
        let buffers = TestOwnedBuffers()
        var ok = try codec.decode(wire, buffers: buffers.make)
        #expect(buffers.contents.contains { secrets.contains($0) }, "o controle não achou os segredos nos buffers: o teste não enxergaria nada")
        ok.scrub()
        #expect(!buffers.contents.contains { secrets.contains($0) }, "o scrub do estado decodificado não zerou o que o decode copiou")
    }

    @Test("o decode que falha por CORTE no meio de uma sessão (a seção das sessões truncada em vários pontos, com o LP dela acertado) não deixa segredo nos buffers — o caso de gravação parcial, ao lado do de invariante (G4, área 1, rodada 6)")
    func truncatedSessionLeavesNoSecretBehind() throws {
        let state = try TestFixtures.makeSessionState().state
        var secrets = Set<Data>()
        for s in state.sessions {
            secrets.insert(s.root.rk)
            if let x = s.send?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.labelKey { secrets.insert(x) }
            if let x = s.pending?.labelKey { secrets.insert(x) }
            if let x = s.startPending?.signature { secrets.insert(x) }
            for k in s.skipped { secrets.insert(k.mk) }
        }
        let wire = try codec.encode(state)
        let secs = sections(wire)
        var cuts = 0
        for cut in stride(from: 4 + 16 + 4 + 1 + 1 + 16 + 32, to: secs[1].count, by: 13) {
            var truncated = secs
            truncated[1] = Data(secs[1].prefix(cut))
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionStateError.self) { _ = try codec.decode(rebuild(wire, truncated), buffers: buffers.make) }
            let left = buffers.contents.filter { secrets.contains($0) }.count
            #expect(left == 0, "corte em \(cut): \(left) segredo(s) ficaram num buffer do decode")
            cuts += 1
        }
        #expect(cuts > 50, "poucos cortes: o teste não varre a seção")
    }

    // ===== §62 (C6 (a), (b)): a ordem canônica dos `groups` pelos mutadores (62.5) =====

    private func twoInvites() throws -> (state: SessionState, ids: [Data]) {
        var s = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let ids = [Data(repeating: 0x11, count: 16), Data(repeating: 0x22, count: 16)]
        for id in ids {
            try s.addInviteGroup(id: id, notAfter: 1_800_000_000, usedInviteID: Invite.noUsedInviteID, openings: try PendingOpening.invite(),
                                 pairedWith: nil, now: Date(timeIntervalSince1970: 1_700_000_000))
        }
        return (s, ids)
    }

    @Test("C6 (a) — dois convites [U1, U2]: o pareamento do U2 move o grupo para a fronteira ([P2, U1]), o do U1 deixa [P1, U2]; os ids na ordem, e decode(encode(s)) == s")
    func canonicalOrderByPairGroup() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        for pairFirst in [false, true] {
            let made = try twoInvites(); var s = made.state; let ids = made.ids
            let chosen = pairFirst ? ids[0] : ids[1], other = pairFirst ? ids[1] : ids[0]
            let contact = UUID()
            #expect(try s.pairGroup(inviteID: chosen, contact: contact, now: now) == .paired)
            #expect(s.groups.map(\.id) == [chosen, other], "o pareado não foi para a fronteira (pareia no lugar?)")
            #expect(s.groups.map(\.pairedContact) == [contact, nil])
            #expect(try codec.decode(codec.encode(s)) == s)
        }
    }

    @Test("C6 (b) — o addReposition de um contato sem grupo pareado, num estado [P1, U2], insere o grupo novo na fronteira: [P1, Pnovo, U2]")
    func canonicalOrderByAddReposition() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let made = try twoInvites(); var s = made.state; let ids = made.ids
        let first = UUID(), second = UUID()
        #expect(try s.pairGroup(inviteID: ids[0], contact: first, now: now) == .paired)   // [P1, U2]
        try s.addReposition(try PendingOpening.make(mode: .compact, series: 3), contact: second, now: now)
        #expect(s.groups.map(\.pairedContact) == [first, second, nil], "o grupo novo não entrou na fronteira")
        #expect(s.groups[0].id == ids[0] && s.groups[2].id == ids[1])
        #expect(try codec.decode(codec.encode(s)) == s)
    }

    // ===== §62.3: o SBXT 0x07 de duas partes — C1, C2, C3 (0x06), C6 (c) =====

    private func contactBytes(_ id: UUID) -> Data { withUnsafeBytes(of: id.uuid) { Data($0) } }

    /// O corpo da 1ª parte (os convites: `count u32 ‖ grupos`), sem o `LP` dele.
    private func invitesBody(_ wire: Data) -> Data { wire.subdata(in: 9 ..< 9 + be32(wire, 5)) }

    /// O blob com a 1ª parte trocada, com o `LP` dela refeito; a 2ª parte (com o `LP` dela) fica como está.
    private func withInvites(_ wire: Data, _ invites: Data) -> Data {
        var out = Data(wire.prefix(5))
        out.append(BE.u32(UInt32(invites.count))); out.append(invites)
        out.append(wire.suffix(from: sectionsStart(wire) - 4))
        return out
    }

    /// O deslocamento do contato do 1º grupo de uma seção de grupos (`count 4 ‖ id 16 ‖ notAfter 8 ‖ convite usado 16 ‖ contato 16`).
    private let groupContactAt = 4 + 16 + 8 + 16

    @Test("C1 (§62.3) — a 0x07 ida e volta: o estado do makeSessionState (um pareado, um não pareado) vai em duas partes, o não pareado na 1ª (contato zerado) e o pareado na 2ª, e volta ==, com os groups na ordem canônica")
    func version07RoundTrip() throws {
        let w = try TestFixtures.makeSessionState()
        let paired = try #require(w.state.groups.first { $0.pairedContact != nil })
        let unpaired = try #require(w.state.groups.first { $0.pairedContact == nil })
        #expect(w.state.groups.map(\.id) == [paired.id, unpaired.id], "o fixture deixou de ser [pareado, não pareado]")
        let wire = try codec.encode(w.state)
        #expect(wire.prefix(4) == Data("SBXT".utf8) && wire[4] == 0x09)
        let invites = invitesBody(wire)
        #expect(be32(invites, 0) == 1 && invites.subdata(in: 4 ..< 20) == unpaired.id, "o convite não está na 1ª parte")
        #expect(invites.subdata(in: groupContactAt ..< groupContactAt + 16) == Data(count: 16), "o contato do convite não saiu zerado")
        let groups = sections(wire)[0]
        #expect(be32(groups, 0) == 1 && groups.subdata(in: 4 ..< 20) == paired.id, "o pareado não está na 2ª parte")
        #expect(groups.subdata(in: groupContactAt ..< groupContactAt + 16) == contactBytes(try #require(paired.pairedContact)))
        let back = try codec.decode(wire)
        #expect(back == w.state)
        #expect(back.groups.map(\.id) == [paired.id, unpaired.id], "a ordem canônica não voltou")
        #expect(try codec.encode(back) == wire, "o re-encode não é canônico")
    }

    @Test("C2 (R1, §62.3) — a moldura: depois da versão, exatamente dois LP e nada depois: byte a mais fora (.trailingData), byte a mais dentro da 2ª parte (.trailingData), 2ª parte ausente (.short)")
    func version07Framing() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var outside = wire; outside.append(0x00)
        #expect(throws: SessionStateError.trailingData) { try codec.decode(outside) }
        // sobra DENTRO da 2ª parte, depois das cinco seções, com o LP da parte acertado
        var inside = wire; inside.append(0x00)
        inside.replaceSubrange(sectionsStart(wire) - 4 ..< sectionsStart(wire), with: BE.u32(UInt32(be32(wire, sectionsStart(wire) - 4) + 1)))
        #expect(throws: SessionStateError.trailingData) { try codec.decode(inside) }
        // só a 1ª parte
        let onlyInvites = Data(wire.prefix(sectionsStart(wire) - 4))
        #expect(throws: SessionStateError.short) { try codec.decode(onlyInvites) }
    }

    @Test("C2 (R2, §62.3) — os convites: o grupo PAREADO na 1ª parte → .pairedInInvites; as regras do grupo valem lá (privada de 31 B → .badPrivateLength, a mesma abertura duas vezes → .duplicateOpening)")
    func version07InvitesRules() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        var paired = invitesBody(wire)
        paired.replaceSubrange(groupContactAt ..< groupContactAt + 16, with: contactBytes(w.contactA))
        #expect(throws: SessionStateError.pairedInInvites) { try codec.decode(withInvites(wire, paired)) }
        // o 1º registro do grupo, depois do contato e da flag de pacote (0x00): flag 1 ‖ n 1 ‖ modo 1 ‖ série 4 ‖ tamanho 2 ‖ privada 32
        let rec0 = groupContactAt + 16 + 1 + 1
        var short = invitesBody(wire)
        #expect(short[rec0 + 1 + 4] == 0 && short[rec0 + 1 + 4 + 1] == 32)
        short[rec0 + 1 + 4 + 1] = 31
        #expect(throws: SessionStateError.badPrivateLength) { try codec.decode(withInvites(wire, short)) }
        let rec1 = rec0 + 1 + 4 + 2 + 32
        var dup = invitesBody(wire)
        dup[rec1] = dup[rec0]                  // o mesmo modo
        dup[rec1 + 1 + 3] = dup[rec0 + 1 + 3]  // e o byte baixo da série igual ao do 1º registro
        #expect(throws: SessionStateError.duplicateOpening) { try codec.decode(withInvites(wire, dup)) }
    }

    @Test("C2 (R3, §62.3) — as sessões: o grupo NÃO pareado na 2ª parte → .unpairedInSessions")
    func version07SessionsRules() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        var secs = sections(wire)
        secs[0].replaceSubrange(groupContactAt ..< groupContactAt + 16, with: Data(count: 16))
        #expect(throws: SessionStateError.unpairedInSessions) { try codec.decode(rebuild(wire, secs)) }
    }

    @Test("C3 (§62.3) — a 0x06 gravada pelo código de antes (sbxt_v06_legado.json): as posições de INÍCIO sem contato saem, as demais ficam iguais, o grupo não pareado segue nos groups depois do pareado, e o encode sai 0x07 e relido é ==")
    func migratesV06Blob() throws {
        struct Fixture: Decodable {
            struct Group: Decodable { let id: String; let notAfter: UInt64; let pairedContact: UUID? }
            let blob: String; let entradas: Int; let posicoesSemContato: Int; let sessoes: Int; let series: Int; let grupos: [Group]
        }
        let url = try #require(Bundle.module.url(forResource: "sbxt_v06_legado", withExtension: "json"))
        let fx = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
        let blob = try bytes(fx.blob)
        #expect(blob[4] == SessionStateCodec.version06 && SessionStateCodec.version06 == 0x06 && fx.sessoes == 3)
        let table = flatTable(blob)
        #expect(table.count == fx.entradas && table.filter(\.openingWithoutContact).count == fx.posicoesSemContato,
                "o fixture não é o blob 0x06 com as posições sem contato que o JSON diz")
        let state = try codec.decode(blob)
        #expect(state.table.allPositions.count == fx.entradas - fx.posicoesSemContato, "as posições sem contato não saíram, ou saiu outra")
        let kept = Set(table.filter { !$0.openingWithoutContact }.flatMap(\.labels))
        #expect(Set(state.table.allPositions.flatMap { $0.labels.map(\.label) }) == kept, "as demais posições não ficaram iguais")
        #expect(state.sessions.count == fx.sessoes && state.table.consumedSeries.count == fx.series)
        #expect(state.groups.count == fx.grupos.count)
        for (g, want) in zip(state.groups, fx.grupos) {
            #expect(g.id == Data(base64Encoded: want.id) && g.notAfter == want.notAfter && g.pairedContact == want.pairedContact)
        }
        #expect(state.groups.map { $0.pairedContact != nil } == [true, false], "o grupo não pareado deixou os groups, ou a ordem não é a canônica")
        let rewritten = try codec.encode(state)
        #expect(rewritten[4] == 0x09)
        #expect(try codec.decode(rewritten) == state)
    }

    @Test("C6 (c) — um wire 0x06 (e 0x05) gravado com os grupos em [U, P] (encodeLegacy, o estado montado nessa ordem pelo init) decodifica [P, U]; o re-encode 0x07 relido sai == e byte a byte igual ao re-encode do decodificado")
    func legacyOrderIsPartitioned() throws {
        let w = try TestFixtures.makeSessionState()   // [P, U]
        let backwards = SessionState(groups: Array(w.state.groups.reversed()), sessions: w.state.sessions, table: w.state.table)
        #expect(backwards.groups.map(\.pairedContact) == [nil, w.state.groups[0].pairedContact], "o estado de teste não está em [U, P]")
        for version in [SessionStateCodec.version06, SessionStateCodec.legacyVersion] {
            let wire = try codec.encodeLegacy(backwards, version: version)
            #expect(wire[4] == version)
            let state = try codec.decode(wire)
            #expect(state.groups.map(\.id) == w.state.groups.map(\.id), "o decode do legado não particionou: saiu na ordem do fio")
            let again = try codec.encode(state)
            let reread = try codec.decode(again)
            #expect(reread == state, "o re-encode 0x07 relido não é ==")
            #expect(try codec.encode(reread) == again)
        }
    }

    // ===== §62.5: a parte dos convites — C4, o `decodeInvites` e o encode da parte =====

    /// A 2ª parte da `0x07` (as cinco seções com os pareados), sem o `LP` dela: o que o `decodeInvites` guarda SEM decodificar.
    private func sessionsPart(_ wire: Data) -> Data { wire.subdata(in: sectionsStart(wire) ..< wire.count) }

    @Test("C4 (§62.5) — o decodeInvites não decodifica as sessões: com a 2ª parte trocada por bytes que não são sessões, do mesmo tamanho, devolve os convites e os bytes iguais aos do arquivo (o decode inteiro do mesmo arquivo recusa)")
    func decodeInvitesDoesNotDecodeTheSessions() throws {
        let w = try TestFixtures.makeSessionState()
        let unpaired = try #require(w.state.groups.first { $0.pairedContact == nil })
        let wire = try codec.encode(w.state)
        // determinístico, e não é uma parte de sessões: os 4 primeiros bytes, lidos como o comprimento do LP dos grupos, passam do arquivo
        let garbage = Data((0..<sessionsPart(wire).count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
        var broken = Data(wire.prefix(sectionsStart(wire)))
        broken.append(garbage)
        #expect(throws: SessionStateError.short) { try codec.decode(broken) }   // o controle: quem decodifica as sessões recusa
        let part = try codec.decodeInvites(broken)
        #expect(part.groups == [unpaired], "os convites não são os da 1ª parte")
        #expect(part.sessionBytes == garbage, "os bytes das sessões não vieram como estavam no arquivo")
    }

    @Test("§62.5 — o decodeInvites confere a moldura (R1) e os convites (R2), e só: byte a mais → .trailingData, 2ª parte ausente → .short, grupo PAREADO na 1ª parte → .pairedInInvites, magic → .badMagic, versão 0x08 → .unsupportedVersion; o grupo NÃO pareado na 2ª parte NÃO recusa (R3 é das sessões)")
    func decodeInvitesChecksTheFrameAndTheInvitesOnly() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        var outside = wire; outside.append(0x00)
        #expect(throws: SessionStateError.trailingData) { try codec.decodeInvites(outside) }
        #expect(throws: SessionStateError.short) { try codec.decodeInvites(Data(wire.prefix(sectionsStart(wire) - 4))) }
        var paired = invitesBody(wire)
        paired.replaceSubrange(groupContactAt ..< groupContactAt + 16, with: contactBytes(w.contactA))
        #expect(throws: SessionStateError.pairedInInvites) { try codec.decodeInvites(withInvites(wire, paired)) }
        var magic = wire; magic[0] = 0x00
        #expect(throws: SessionStateError.badMagic) { try codec.decodeInvites(magic) }
        var version = wire; version[4] = 0x0A
        #expect(throws: SessionStateError.unsupportedVersion) { try codec.decodeInvites(version) }
        var secs = sections(wire)
        secs[0].replaceSubrange(groupContactAt ..< groupContactAt + 16, with: Data(count: 16))   // R3 (unpairedInSessions), não do decodeInvites
        _ = try codec.decodeInvites(rebuild(wire, secs))
    }

    @Test("§62.5 — o encode da parte é o arquivo da 0x07: a parte lida de um arquivo e reencodada sai byte a byte igual a ele, e o decode inteiro a lê ==; a parte vazia (sem arquivo) é o estado vazio")
    func partEncodeIsTheStateFile() throws {
        let w = try TestFixtures.makeSessionState()
        let wire = try codec.encode(w.state)
        let part = try codec.decodeInvites(wire)
        #expect(part.sessionBytes == sessionsPart(wire), "os bytes das sessões não são a 2ª parte do arquivo")
        #expect(codec.encode(part) == wire, "o encode da parte não reproduz o arquivo de onde ela foi lida")
        #expect(try codec.decode(codec.encode(part)) == w.state)
        #expect(try codec.decode(codec.encode(SessionInvitesPart())) == SessionState(), "a parte vazia não é o estado vazio")
    }

    @Test("§62.5 — o decodeInvites do legado (0x06 e 0x05, sem partes no arquivo): os convites são os grupos não pareados, o encode da parte é o que a migração inteira grava (decode + encode), e o legado ilegível segue recusando")
    func decodeInvitesOfLegacyBlob() throws {
        let w = try TestFixtures.makeSessionState()
        let unpaired = try #require(w.state.groups.first { $0.pairedContact == nil })
        for version in [SessionStateCodec.version06, SessionStateCodec.legacyVersion] {
            let legacy = try codec.encodeLegacy(w.state, version: version)
            let part = try codec.decodeInvites(legacy)
            #expect(part.groups == [unpaired], "versão \(version): os convites não são os grupos não pareados")
            #expect(codec.encode(part) == (try codec.encode(codec.decode(legacy))), "versão \(version): a parte não é a que a migração inteira grava")
        }
        var broken = try codec.encodeLegacy(w.state, version: SessionStateCodec.version06)
        broken.append(0x00)
        #expect(throws: SessionStateError.trailingData) { try codec.decodeInvites(broken) }
    }

    @Test("§62.5 — os bytes das sessões do decodeInvites nascem em buffer PRÓPRIO, cópia e nunca fatia do plaintext: zerar o plaintext (o que o store faz) não os toca, e o scrub() da parte zera a cópia de verdade")
    func decodeInvitesCopiesTheSessionBytes() throws {
        let wire = try codec.encode(try TestFixtures.makeSessionState().state)
        let want = sessionsPart(wire)
        let raw = UnsafeMutableRawPointer.allocate(byteCount: wire.count, alignment: 1)
        defer { raw.deallocate() }
        wire.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: wire.count) }
        var plain = Data(bytesNoCopy: raw, count: wire.count, deallocator: .none)   // buffer MEU, referência única
        let owned = TestOwnedBuffers()
        var part = try codec.decodeInvites(plain, buffers: owned.make)
        #expect(part.sessionBytes == want)
        #expect(owned.owns(part.sessionBytes), "os bytes das sessões não saíram do provedor de cópias: são uma fatia do plaintext?")
        plain.secureScrub()
        #expect(part.sessionBytes == want, "zerar o plaintext mudou os bytes das sessões: eles aliasavam o buffer")
        part.scrub()
        let copy = try #require(owned.contents.first { $0.count == want.count })
        #expect(copy.allSatisfy { $0 == 0 }, "o scrub da parte não zerou o buffer dos bytes das sessões")
        #expect(part.groups.isEmpty)
    }

    @Test("§62.5 (correção 2 da revisão da U3) — o decodeInvites do legado (0x06 e 0x05) zera as sessões que decodificou só para virar bytes: nenhum buffer que ele pediu guarda a raiz, uma cadeia, a LK, a assinatura do início ou uma chave pulada ao voltar (o controle: o decode inteiro do mesmo legado os deixa nos buffers até o scrub)")
    func decodeInvitesOfLegacyScrubsTheDecodedSessions() throws {
        let state = try TestFixtures.makeSessionState().state
        var secrets = Set<Data>()   // o que o StoredSession.scrub() zera (a privada dk é do CryptoKit: os bytes dela já saem zerados da leitura)
        for s in state.sessions {
            secrets.insert(s.root.rk)
            if let x = s.send?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.chain.ck { secrets.insert(x) }
            if let x = s.recv?.labelKey { secrets.insert(x) }
            if let x = s.pending?.labelKey { secrets.insert(x) }
            if let x = s.startPending?.signature { secrets.insert(x) }
            for k in s.skipped { secrets.insert(k.mk) }
        }
        #expect(secrets.count >= 8, "o fixture não tem segredos bastantes para o teste valer")
        for version in [SessionStateCodec.version06, SessionStateCodec.legacyVersion] {
            let legacy = try codec.encodeLegacy(state, version: version)
            let control = TestOwnedBuffers()
            var whole = try codec.decode(legacy, buffers: control.make)
            #expect(secrets.isSubset(of: Set(control.contents)), "versão \(version): o controle não achou todos os segredos nos buffers: o teste não enxergaria o que sobra")
            whole.scrub()
            let owned = TestOwnedBuffers()
            var part = try codec.decodeInvites(legacy, buffers: owned.make)
            let left = owned.contents.filter { secrets.contains($0) }.count
            #expect(left == 0, "versão \(version): \(left) segredo(s) das sessões decodificadas ficaram num buffer do decodeInvites")
            part.scrub()
        }
    }

    // ===== §62.6: o token do convite sem o registro — C5 =====

    @Test("C5 (§62.6) — o token do convite sem o registro: o inviteToken com as vivas sem a chave KEM de um dos modos (ou com o idChave errado) lança emissionKeyNotLive, e com as três devolve o ChavesDoConvite, nos dois com a parte das sessões igual; o bundleDoConvite das duas sobrecargas, com o mesmo bundle e o mesmo convite, sai byte a byte igual, e é o bundle com o convite")
    func inviteTokenWithoutRegistration() throws {
        let fx = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let bundle = fx.bundle
        let serializer = CanonicalBundleSerializer()
        func viva(_ mode: CryptoMode, id: Data? = nil) -> ChaveViva {
            let pub = bundle.kemPublicKey(mode: mode).rawRepresentation
            return ChaveViva(modo: mode, publica: pub, idChave: id ?? SessionDerivation.keyID(mode: mode, publicKey: pub), introduzidaEm: 1)
        }
        let modes = [CryptoMode.classic, .compact, .quantum]
        let all = modes.map { viva($0) }
        let part = try codec.decodeInvites(codec.encode(try TestFixtures.makeSessionState().state))
        let sessionBytes = part.sessionBytes
        for missing in modes {
            #expect(throws: SessionStateError.emissionKeyNotLive, "sem a chave de \(missing) nas vivas") {
                _ = try part.inviteToken(meuBundle: bundle, chavesVivas: all.filter { $0.modo != missing })
            }
        }
        #expect(throws: SessionStateError.emissionKeyNotLive, "uma viva do modo com OUTRO idChave não basta") {
            _ = try part.inviteToken(meuBundle: bundle, chavesVivas: [viva(.classic), viva(.compact), viva(.quantum, id: Data(repeating: 0xAB, count: 32))])
        }
        #expect(part.sessionBytes == sessionBytes, "o inviteToken que lançou mexeu nos bytes das sessões")
        let token = try part.inviteToken(meuBundle: bundle, chavesVivas: all)
        #expect(part.sessionBytes == sessionBytes, "o inviteToken mexeu nos bytes das sessões")
        // as duas sobrecargas montam o MESMO bundle: o do token que registra (o das sessões legíveis) e o do que não registra
        let prepared = try PreparedInvite(root: fx.root, encodedRoot: serializer.encodeIdentity(fx.fixedRoot), usedInviteID: Invite.noUsedInviteID,
                                          bundle: bundle, now: Date(timeIntervalSince1970: 1_800_000_000))
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let registering = try state.garantirEmissao(meuBundle: bundle, chavesVivas: all, now: Date(timeIntervalSince1970: 1_800_000_000))
        let viaRegistering = try serializer.bundleDoConvite(registering, convite: prepared.invite)
        let viaToken = try serializer.bundleDoConvite(token, convite: prepared.invite)
        #expect(viaToken == viaRegistering, "as duas sobrecargas do bundleDoConvite divergem")
        #expect(try serializer.decode(viaToken).invite == prepared.invite, "o wire não é o bundle com o convite")
    }
}
