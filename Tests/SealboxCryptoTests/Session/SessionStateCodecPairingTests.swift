import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("SBXT 0x08 — o registro de pareamento no estado de sessão (TASK-76, U3): round-trip, a migração do 0x07 gravado pelo código de antes, e o decode que falha")
struct SessionStateCodecPairingTests {
    private let codec = SessionStateCodec()
    private let t0: UInt64 = 1_700_000_000

    // MARK: - o que o teste monta

    /// 25 bytes reconhecíveis: `R[0]` com os 2 bits altos em zero, o resto repetido.
    private func secret(_ tag: UInt8) -> Data { Data([tag & 0x3F]) + Data(repeating: tag, count: 24) }

    private func record(_ tag: UInt8, bound: PairingBond? = nil, peerR: Data? = nil) throws -> PairingRecord {
        PairingRecord(secret: try #require(PairingSecret(bytes: secret(tag))), bound: bound, peerR: peerR)
    }

    private func bond(_ contact: UUID) -> PairingBond {
        PairingBond(peerInviteID: Data(repeating: 0xA1, count: 16), peerCommitment: Data(repeating: 0xB2, count: 32), contact: contact)
    }

    private let peerR = Data([0x05, 1, 2, 3, 4, 5, 6, 7, 8])

    private func group(id: UInt8, paired: UUID? = nil, openings: Int = 1, record: PairingRecord?) throws -> IssuedInviteGroup {
        let ops = try (0..<openings).map { try PendingOpening.make(mode: .compact, series: UInt32($0 + 1)).opening }
        return try IssuedInviteGroup(id: Data(repeating: id, count: 16), notAfter: t0 + 30 * 86_400, usedInviteID: Data(count: 16),
                                     pairedContact: paired, openings: ops, pairing: record)
    }

    private func stateOf(_ groups: [IssuedInviteGroup]) -> SessionState {
        SessionState(groups: groups.filter { $0.pairedContact != nil } + groups.filter { $0.pairedContact == nil }, sessions: [], table: SessionLookupTable())
    }

    private func be32(_ d: Data, _ at: Int) -> Int { Int(d[at]) << 24 | Int(d[at + 1]) << 16 | Int(d[at + 2]) << 8 | Int(d[at + 3]) }

    /// O `LP` da 1ª parte (os convites): onde ela começa (depois do magic, da versão e do `LP`) e quanto mede.
    private func invitesPart(_ wire: Data) -> (at: Int, length: Int) { (9, be32(wire, 5)) }

    /// O blob com a seção dos convites trocada pelo conteúdo dado e o `LP` dela refeito; a 2ª parte fica como estava.
    private func withInvites(_ wire: Data, _ body: Data) -> Data {
        let p = invitesPart(wire)
        return Data(wire.prefix(5)) + BE.u32(UInt32(body.count)) + body + Data(wire.suffix(from: p.at + p.length))
    }

    /// As cinco seções `LP` da 2ª parte (grupos pareados, sessões, chaves, tabela, séries).
    private func sections(_ wire: Data) -> [Data] {
        let p = invitesPart(wire)
        var at = p.at + p.length + 4
        var out: [Data] = []
        for _ in 0..<5 { let len = be32(wire, at); out.append(wire.subdata(in: at + 4 ..< at + 4 + len)); at += 4 + len }
        return out
    }

    private func withSections(_ wire: Data, _ secs: [Data]) -> Data {
        let p = invitesPart(wire)
        var rest = Data()
        for s in secs { rest += BE.u32(UInt32(s.count)) + s }
        return Data(wire.prefix(p.at + p.length)) + BE.u32(UInt32(rest.count)) + rest
    }

    // MARK: - SC-1: o layout e o round-trip

    @Test("SC-1 — o 0x08 leva o registro DEPOIS das aberturas: flag 1 ‖ segredo 25 ‖ flag do vínculo ‖ flag do peerR; round-trip com e sem registro, e o re-encode é o wire")
    func recordLayoutAndRoundTrip() throws {
        let contact = UUID()
        let g = try group(id: 1, record: record(0x11))
        let wire = try codec.encode(stateOf([g]))
        #expect(wire.prefix(4) == Data("SBXT".utf8) && wire[4] == 0x09)
        // magic 4 + versão 1 + LP 4 + contagem 4 = 13; o grupo aberto na 0x09: 58 fixos (57 + flag 1 do pacote ausente) + 1 abertura de 39
        let recordAt = 13 + 58 + 39
        #expect(wire[recordAt] == 0x01 && wire.subdata(in: recordAt + 1 ..< recordAt + 26) == secret(0x11) && wire[recordAt + 26] == 0 && wire[recordAt + 27] == 0)
        #expect(invitesPart(wire).length == 4 + 58 + 39 + 28, "o grupo com o registro só do segredo mede 28 B a mais")
        for state in [stateOf([try group(id: 1, record: nil)]),
                      stateOf([try group(id: 1, record: record(0x11)), try group(id: 2, record: nil)]),
                      stateOf([try group(id: 3, paired: contact, record: record(0x22, bound: bond(contact), peerR: peerR)),
                               try group(id: 1, record: record(0x11)), try group(id: 4, paired: UUID(), record: record(0x33, bound: nil))])] {
            let encoded = try codec.encode(state)
            let back = try codec.decode(encoded)
            #expect(back == state, "o round-trip não devolve o estado")
            #expect(try codec.encode(back) == encoded, "o re-encode não é o wire")
        }
    }

    @Test("SC-1 — o registro cheio do grupo pareado vai na 2ª parte: segredo, vínculo (id 16, compromisso 32, contato 16) e peerR de 9 B")
    func pairedFullRecordBytes() throws {
        let contact = UUID()
        let wire = try codec.encode(stateOf([try group(id: 3, paired: contact, record: record(0x22, bound: bond(contact), peerR: peerR))]))
        let groups = sections(wire)[0]
        let recordAt = 4 + 57 + 39
        var want = Data([0x01]) + secret(0x22) + Data([0x01]) + Data(repeating: 0xA1, count: 16) + Data(repeating: 0xB2, count: 32)
        want += withUnsafeBytes(of: contact.uuid) { Data($0) } + Data([0x01]) + peerR
        #expect(groups.subdata(in: recordAt ..< groups.count) == want)
    }

    // MARK: - SC-1/PR-23: o decode estrito do registro

    @Test("o decode do registro é estrito: flag fora de {0,1} ⇒ badFlag; peerR sem vínculo, vínculo de outro contato, R com os 2 bits altos ⇒ pairingRecordRule; truncado ⇒ short")
    func strictRecordDecode() throws {
        let contact = UUID()
        let full = try group(id: 3, paired: contact, record: record(0x22, bound: bond(contact), peerR: peerR))
        let wire = try codec.encode(stateOf([full]))
        let groupsAt = 4 + 57 + 39   // dentro da 1ª seção das sessões
        func patched(_ edit: (inout Data) -> Void) -> Data {
            var secs = sections(wire); edit(&secs[0]); return withSections(wire, secs)
        }
        let flagAt = groupsAt, boundFlagAt = groupsAt + 26, peerFlagAt = groupsAt + 26 + 1 + 64
        #expect(throws: SessionStateError.badFlag) { _ = try codec.decode(patched { $0[flagAt] = 2 }) }
        #expect(throws: SessionStateError.badFlag) { _ = try codec.decode(patched { $0[boundFlagAt] = 2 }) }
        #expect(throws: SessionStateError.badFlag) { _ = try codec.decode(patched { $0[peerFlagAt] = 2 }) }
        // R com um dos 2 bits altos ligados (I-c)
        #expect(throws: SessionStateError.pairingRecordRule) { _ = try codec.decode(patched { $0[flagAt + 1] = 0x40 }) }
        #expect(throws: SessionStateError.pairingRecordRule) { _ = try codec.decode(patched { $0[flagAt + 1] = 0x80 }) }
        // peerR sem vínculo (I-a): o vínculo some (flag 0 e os 64 B tirados) e o peerR fica
        #expect(throws: SessionStateError.pairingRecordRule) {
            _ = try codec.decode(patched { $0.removeSubrange(boundFlagAt + 1 ..< boundFlagAt + 1 + 64); $0[boundFlagAt] = 0 })
        }
        // o vínculo de outro contato (I-b): os 16 B do contato do vínculo trocados
        #expect(throws: SessionStateError.pairingRecordRule) {
            _ = try codec.decode(patched { $0.replaceSubrange(boundFlagAt + 1 + 48 ..< boundFlagAt + 1 + 64, with: Data(repeating: 0x77, count: 16)) })
        }
        // peerR com um bit alto ligado (I-c)
        #expect(throws: SessionStateError.pairingRecordRule) { _ = try codec.decode(patched { $0[peerFlagAt + 1] = 0x40 }) }
        // truncado no meio do registro: a seção termina antes do fim do vínculo
        #expect(throws: SessionStateError.short) { _ = try codec.decode(patched { $0.removeLast(20) }) }
    }

    @Test("PR-23 — o encode recusa o estado cujo registro viola a invariante (peerR sem vínculo): nada que o decode recusaria chega ao disco")
    func encodeRefusesAnInvalidRecord() throws {
        var g = try group(id: 1, record: record(0x11))
        g.pairing?.peerR = peerR
        #expect(throws: SessionStateError.pairingRecordRule) { _ = try codec.encode(stateOf([g])) }
    }

    // MARK: - SC-2, SC-2b: a migração, com o blob 0x07 gravado pelo código de ANTES (fixture binário)

    private struct V07Fixture: Decodable {
        struct Group: Decodable { let id: String; let notAfter: UInt64; let pairedContact: UUID? }
        let blob: String; let entradas: Int; let sessoes: Int; let series: Int; let grupos: [Group]
    }

    private func v07() throws -> (fixture: V07Fixture, blob: Data) {
        let url = try #require(Bundle.module.url(forResource: "sbxt_v07_legado", withExtension: "json"))
        let fx = try JSONDecoder().decode(V07Fixture.self, from: Data(contentsOf: url))
        return (fx, try #require(Data(base64Encoded: fx.blob)))
    }

    @Test("SC-1/SC-2 — a 0x07 gravada pelo código de antes (sbxt_v07_legado.json) lê com os grupos sem registro, e a próxima gravação sai 0x09 e relê ==")
    func readsV07AndRewritesAs09() throws {
        let (fx, blob) = try v07()
        #expect(blob[4] == SessionStateCodec.version07 && SessionStateCodec.version07 == 0x07 && SessionStateCodec.version == 0x09)
        let state = try codec.decode(blob)
        #expect(state.groups.count == fx.grupos.count && state.groups.count == 2 && state.sessions.count == fx.sessoes && state.table.consumedSeries.count == fx.series)
        #expect(state.table.allPositions.count == fx.entradas)
        for (g, want) in zip(state.groups, fx.grupos) {
            #expect(g.id == Data(base64Encoded: want.id) && g.notAfter == want.notAfter && g.pairedContact == want.pairedContact)
            #expect(g.pairing == nil, "um grupo do 0x07 nasceu com registro")
        }
        #expect(state.groups.map { $0.pairedContact != nil } == [true, false], "o 0x07 tem um grupo pareado e um não pareado")
        let rewritten = try codec.encode(state)
        #expect(rewritten[4] == 0x09)
        #expect(try codec.decode(rewritten) == state)
        #expect(try codec.encode(codec.decode(rewritten)) == rewritten)
    }

    @Test("SC-2b — a migração não regrava as sessões no layout velho: decodeInvites(0x07) ⇒ encode(part) é um 0x09 que o load() completo lê, com as sessões iguais às do encoder do 0x09")
    func decodeInvitesMigratesTheSessionsPart() throws {
        let (_, blob) = try v07()
        let state = try codec.decode(blob)
        let part = try codec.decodeInvites(blob)
        let file = codec.encode(part)
        #expect(file[4] == 0x09, "(i) o cabeçalho do arquivo gravado")
        #expect(try codec.decode(file) == state, "(ii) o load() completo do arquivo gravado devolve o estado do fixture, sem lançar")
        #expect(part.sessionBytes == codec.sessionsBytes(of: state), "(iii) os sessionBytes são os do encoder do 0x08")
        #expect(part.groups == state.groups.filter { $0.pairedContact == nil })
        // o controle: um 0x08 lido por decodeInvites e regravado sem mudar de layout devolve os bytes das sessões idênticos (o ramo do 0x08 segue cru)
        let file08 = try codec.encode(state)
        let part08 = try codec.decodeInvites(file08)
        #expect(part08.sessionBytes == codec.sessionsBytes(of: state) && codec.encode(part08) == file08)
    }

    // MARK: - SC-3: 100 grupos

    @Test("SC-3 — grupos com e sem registro convivem; 100 grupos (metade com o registro cheio) ida e volta, e o registro custa 100 B por grupo cheio (o G-76-codec)")
    func hundredGroupsHalfWithRecords() throws {
        var withRecord: [IssuedInviteGroup] = [], without: [IssuedInviteGroup] = []
        for i in 0..<100 {
            let contact: UUID? = i % 2 == 0 ? UUID() : nil
            let full = try i % 2 == 0 ? record(UInt8(i + 1), bound: contact.map(bond), peerR: peerR) : nil
            withRecord.append(try group(id: UInt8(i + 1), paired: contact, openings: 6, record: full))
            without.append(try group(id: UInt8(i + 1), paired: contact, openings: 6, record: nil))
        }
        let big = stateOf(withRecord), bare = stateOf(without)
        let wire = try codec.encode(big)
        #expect(try codec.decode(wire) == big)
        #expect(wire.count - (try codec.encode(bare)).count == 50 * 100, "o registro cheio (flag + 25 + flag + 64 + flag + 9) custa 100 B a mais que o flag de ausente")
    }

    // MARK: - SC-14: o decode que falha não deixa o segredo do registro

    /// O decode com o provedor do teste: devolve o que ele lançou e os buffers que o provedor entregou.
    private func decodeObserved(_ wire: Data) -> (error: (any Error)?, buffers: [Data], owned: TestOwnedBuffers) {
        let owned = TestOwnedBuffers()
        do { _ = try codec.decode(wire, buffers: owned.make); return (nil, owned.contents, owned) } catch { return (error, owned.contents, owned) }
    }

    private func leaks(_ buffers: [Data], _ secrets: [Data]) -> Bool {
        buffers.contains { b in secrets.contains { b.range(of: $0) != nil } }
    }

    private func twoUnpaired() throws -> (state: SessionState, secrets: [Data]) {
        (stateOf([try group(id: 1, openings: 2, record: record(0x11)), try group(id: 2, openings: 2, record: record(0x22))]), [secret(0x11), secret(0x22)])
    }

    @Test("SC-14 — o controle: no decode que dá certo o teste ENXERGA o segredo nos buffers do provedor (a cópia do grupo), e nenhum erro")
    func controlSeesTheSecret() throws {
        let (state, secrets) = try twoUnpaired()
        let observed = decodeObserved(try codec.encode(state))
        #expect(observed.error == nil)
        #expect(secrets.allSatisfy { s in observed.buffers.contains { $0.range(of: s) != nil } }, "o teste não enxerga o segredo: o provedor não recebeu a cópia do grupo")
        // e o buffer da LEITURA (o 1º de cada registro) sai zerado pelo `defer`: a cópia do grupo é OUTRO buffer do provedor (o desenho A, 76.3.0 g)
        #expect(observed.buffers.filter { $0.count == 25 && $0.allSatisfy { $0 == 0 } }.count == secrets.count, "o buffer da leitura não saiu zerado: o grupo ficou com ele, sem a cópia do provedor")
    }

    @Test("SC-14 D1 (i) — o último grupo da seção truncado, com o primeiro já pronto: nenhum buffer do provedor guarda o segredo (M64)")
    func d1TruncatedLastGroup() throws {
        let (state, secrets) = try twoUnpaired()
        let wire = try codec.encode(state)
        let p = invitesPart(wire)
        let body = wire.subdata(in: p.at ..< p.at + p.length)
        // dentro da abertura do 2º grupo (o 1º está pronto, com a cópia do segredo); e na última flag do registro do 2º (o buffer 1 já lido)
        for cut in [30, 1] {
            let observed = decodeObserved(withInvites(wire, body.dropLast(cut)))
            #expect(observed.error as? SessionStateError == .short, "cortar \(cut) B deveria dar short")
            #expect(!leaks(observed.buffers, secrets), "o corte de \(cut) B deixou o segredo num buffer")
        }
    }

    @Test("SC-14 D1 (ii) — o último grupo com duas aberturas do mesmo (modo, série), registro lido por inteiro: o validate() lança depois da leitura (M77, M77b)")
    func d1DuplicateOpeningAfterTheRecord() throws {
        let (state, secrets) = try twoUnpaired()
        var wire = try codec.encode(state)
        let p = invitesPart(wire)
        // o 2º grupo: 4 (contagem) + 1 grupo inteiro (58 + 2 × 39 + 28); a 2ª abertura dele copia o (modo, série) da 1ª
        let secondGroup = p.at + 4 + (58 + 2 * 39 + 28)
        let first = wire.subdata(in: secondGroup + 58 ..< secondGroup + 58 + 5)
        wire.replaceSubrange(secondGroup + 58 + 39 ..< secondGroup + 58 + 39 + 5, with: first)
        let observed = decodeObserved(wire)
        #expect(observed.error as? SessionStateError == .duplicateOpening)
        #expect(!leaks(observed.buffers, secrets), "o grupo que o init recusou deixou o segredo num buffer")
    }

    @Test("SC-14 D2 — um grupo da 1ª parte com contato (pairedInInvites), depois de lidos: nenhum buffer guarda o segredo (M65)")
    func d2PairedInInvites() throws {
        let (state, secrets) = try twoUnpaired()
        var wire = try codec.encode(state)
        let p = invitesPart(wire)
        wire.replaceSubrange(p.at + 4 + 40 ..< p.at + 4 + 56, with: Data(repeating: 0x01, count: 16))   // o contato do 1º grupo
        let observed = decodeObserved(wire)
        #expect(observed.error as? SessionStateError == .pairedInInvites)
        #expect(!leaks(observed.buffers, secrets))
    }

    @Test("SC-14 D3 — a 2ª parte com grupo sem contato, truncada na seção dos grupos, ou com a seção das sessões truncada: os convites já lidos saem zerados (M66)")
    func d3SecondPartFailures() throws {
        let contact = UUID()
        let state = stateOf([try group(id: 1, record: record(0x11)), try group(id: 5, paired: contact, record: record(0x55))])
        let secrets = [secret(0x11), secret(0x55)]
        let wire = try codec.encode(state)
        var secs = sections(wire)
        // (a) um grupo sem contato na 2ª parte (unpairedInSessions): o contato do grupo pareado zerado
        var a = secs; a[0].replaceSubrange(4 + 40 ..< 4 + 56, with: Data(count: 16))
        var observed = decodeObserved(withSections(wire, a))
        #expect(observed.error as? SessionStateError == .unpairedInSessions)
        #expect(!leaks(observed.buffers, secrets), "unpairedInSessions deixou o segredo")
        // (b) a seção dos grupos da 2ª parte truncada no meio do registro
        var b = secs; b[0] = b[0].dropLast(10)
        observed = decodeObserved(withSections(wire, b))
        #expect(observed.error as? SessionStateError == .short)
        #expect(!leaks(observed.buffers, secrets), "a seção dos grupos truncada deixou o segredo")
        // (c) o caso da decisão: a seção das sessões truncada com o LP dela acertado (D5, quem o prende é o D3)
        secs[1] = Data([0x00, 0x00, 0x00, 0x09])
        observed = decodeObserved(withSections(wire, secs))
        #expect(observed.error != nil)
        #expect(!leaks(observed.buffers, secrets), "a seção das sessões truncada deixou o segredo dos grupos já lidos")
    }

    @Test("SC-14 — R com bit alto ligado em decodePairingRecord: PairingSecret(adopting:) recusa (pairingRecordRule) e zera tanto o buffer de leitura quanto own (F-05)")
    func sc14InvalidHighBitsInRScrubsOwn() throws {
        let (state, secrets) = try twoUnpaired()
        let wire = try codec.encode(state)
        let p = invitesPart(wire)
        // 1º grupo na 1ª parte (0x09): 4 (contagem) + 58 (campos fixos + flag do pacote ausente) + 2 × 39 (aberturas)
        let recordAt = p.at + 4 + 58 + 2 * 39
        let secretLen = PairingSecret.rLength + PairingSecret.nonceLength
        #expect(wire[recordAt] == 0x01 && wire.subdata(in: recordAt + 1 ..< recordAt + 1 + secretLen) == secrets[0],
                "o deslocamento do registro do 1º grupo mudou")
        for highBit: UInt8 in [0x40, 0x80] {
            var badWire = wire
            badWire[recordAt + 1] |= highBit
            var badSecret = secrets[0]
            badSecret[0] |= highBit
            let observed = decodeObserved(badWire)
            #expect(observed.error as? SessionStateError == .pairingRecordRule, "bit alto \(String(highBit, radix: 16)) não deu pairingRecordRule")
            let secretBuffers = observed.buffers.filter { $0.count == secretLen }
            #expect(secretBuffers.count == 2, "esperava 2 buffers de \(secretLen) B (leitura + own) em decodePairingRecord")
            #expect(secretBuffers.allSatisfy { $0.allSatisfy { $0 == 0 } },
                    "own.secureScrub() não zerou fisicamente o buffer adotado no caminho de erro (bit alto \(String(highBit, radix: 16)))")
            #expect(!leaks(observed.buffers, [badSecret]), "o segredo adulterado vazou em claro num buffer do provedor")
        }
    }

    @Test("PlaintextReader.copy(of:) — a cópia sai do provedor, tem o mesmo conteúdo e não move o cursor")
    func readerCopyOfUsesTheProvider() throws {
        let owned = TestOwnedBuffers()
        let source = secret(0x42)
        var reader = PlaintextReader(Data([1, 2, 3]), overread: SessionStateError.short, buffers: owned.make)
        let before = reader.isAtEnd
        let copy = reader.copy(of: source)
        #expect(copy == source && owned.owns(copy) && owned.count == 1 && reader.isAtEnd == before)
        #expect(try reader.readUInt8() == 1, "o cursor andou")
    }
}
