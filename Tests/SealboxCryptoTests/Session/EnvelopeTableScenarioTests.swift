import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Contrato "cenários nomeados de runtime da §19.18.10 (envelope estático)" — os cenários (c), (e), (i) e (q) que vivem no
/// nível de tabela/estado/cifrador (`SealboxCryptoTests`), sem a fachada. Cada teste planta, roda e documenta um bug que a
/// garantia do cenário tem de pegar — o relatório do contrato cola as duas saídas (vermelho com o bug, verde sem).
@Suite("Envelope estático — cenários nomeados da §19.18.10 (tabela/estado)")
struct EnvelopeTableScenarioTests {

    // ===== (c) — consumida por um rótulo, a posição responde "já lida" pelo rótulo da OUTRA chave =====

    @Test("(c) consumida por um rótulo, a posição responde \"já lida\" pelo rótulo da OUTRA chave — CADEIA (c1) e o aceite do primeiro início (c2), §19.18.4")
    func cConsumedBySiblingLabelRespondsAlreadyRead() throws {
        let keyID1 = TestFixtures.sessionKeyID(.compact)
        let keyID2 = Data(repeating: 0xC2, count: 32)

        // (c1) janela de CADEIA registrada; consome pelo Hit achado com o rótulo da chave 1; o rótulo da chave 2, MESMO
        // contador, responde já lida.
        var table = TestFixtures.keyedTable()
        table.addKey(keyID2, mode: .compact)
        var rng = SplitMix64(state: 0x19180C1)
        let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &rng) })
        let (root, aToB0) = SessionRoot.begin(sharedSecret: ss)
        let contact = UUID()
        try table.register(chain: aToB0, session: root.sessionID, contact: contact, mode: .compact, series: 1, now: SessionPair.now)
        let label1 = aToB0.label(form: .chain, keyID: keyID1)
        let label2 = aToB0.label(form: .chain, keyID: keyID2)
        guard case .hit(let hit) = table.find(label1) else { Issue.record("esperava .hit na chave 1"); return }
        var chain = aToB0
        _ = chain.advance(sessionID: root.sessionID)
        table.consume(hit: hit, chain: &chain, labelKey: nil, now: SessionPair.now)
        #expect(table.find(label1) == .alreadyRead, "o próprio rótulo que consumiu também responde já lida")
        #expect(table.find(label2) == .alreadyRead, "(c1) o rótulo da OUTRA chave, mesmo contador consumido, tem de responder já lida")

        // (c2) abertura registrada (INÍCIO): acceptStart pelo rótulo da chave 1; o openingLabel da chave 2, MESMO contador,
        // também responde já lida (a mesma posição, dois rótulos-irmãos).
        var table2 = TestFixtures.keyedTable()
        table2.addKey(keyID2, mode: .compact)
        let publicKey = Data(repeating: 0x09, count: 32)
        table2.registerOpening(contact: contact, mode: .compact, publicKey: publicKey, series: 1, now: SessionPair.now)
        let openLabel1 = SessionDerivation.openingLabel(publicKey: publicKey, counter: 0, keyID: keyID1)
        let openLabel2 = SessionDerivation.openingLabel(publicKey: publicKey, counter: 0, keyID: keyID2)
        let accepted = table2.acceptStart(label: openLabel1, publicKey: publicKey, session: Data(repeating: 0xAA, count: 16), now: SessionPair.now)
        #expect(accepted)
        #expect(table2.find(openLabel2) == .alreadyRead, "(c2) o aceite do primeiro início também tem de responder já lida pelo rótulo da outra chave")
    }

    // ===== (e) — repetições do mesmo início em duas chaves, em qualquer ordem =====

    /// A Bia com um `KeychainEnclaveKeyStore` de verdade (rotacionável — a única forma de ter uma chave ANTIGA retida e uma
    /// NOVA vivas ao mesmo tempo, §19.18.2); a Ana com o `InMemoryKeyStore` dos fixtures (não precisa rotacionar).
    private func makeRotatableBiaStore() -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
    }

    private func allVivas(_ store: KeychainEnclaveKeyStore) throws -> [ChaveViva] {
        try [CryptoMode.classic, .compact, .quantum].flatMap { try store.chavesVivas(modo: $0) }
    }

    @Test("(e) repetições do mesmo início (rodada 0, ainda não reconhecido) em duas chaves — a antiga e a nova, pós-rotação da Bia — em qualquer ordem de leitura: as duas abrem, com o texto certo")
    func eRepeatedStartInTwoKeysAnyOrder() throws {
        func run(m0First: Bool) throws {
            let anaStore = InMemoryKeyStore()
            let anaBundle = try anaStore.generateIdentity(name: "Ana", hardwareMode: .software)
            let biaStore = makeRotatableBiaStore()
            let biaBundle0 = try biaStore.generateIdentity(name: "Bia", hardwareMode: .software)
            let anaOnBia = UUID(), biaOnAna = UUID()
            let openings = [
                IssuedOpening(series: 1, key: .classic(P256.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 2, key: .classic(P256.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 1, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 2, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 1, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
                IssuedOpening(series: 2, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
            ]
            let group = try IssuedInviteGroup(id: Data(repeating: 0x1E, count: 16), notAfter: 1_800_000_000 + 30 * 86_400,
                                              usedInviteID: Data(count: 16), pairedContact: anaOnBia, openings: openings)
            var anaState = SessionState()
            try anaState.reconcileKeys(vivas: SessionPair.vivas(of: anaBundle), now: SessionPair.now)
            var biaState = SessionState(groups: [group], sessions: [], table: SessionLookupTable())
            try biaState.reconcileKeys(vivas: try allVivas(biaStore), now: SessionPair.now)

            let anaCipher = SessionCipher(keyStore: anaStore, myBundle: anaBundle, clock: SessionPair.clock)
            let opening = InviteOpening(key: openings[2].key.publicKey, series: 1)   // compacto, série 1

            // m0 — início selado para a chave ANTIGA da Bia:
            let m0 = try anaCipher.start(SessionPair.body("m0"), to: biaBundle0, contact: biaOnAna, opening: opening, state: &anaState)
            let sid = try #require(anaState.sessions.first).sessionID

            // a Bia rotaciona; a Ana adota o bundle novo (aqui, simplesmente lê o bundle novo do keyStore — o que a fachada faz
            // via o anexo do cert-object, já coberto no cenário (b)); a chave nova entra na tabela da Bia (§19.18.5 ponto 2):
            _ = try biaStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
            let biaBundle1 = try biaStore.currentBundle()
            try biaState.reconcileKeys(vivas: try allVivas(biaStore), now: SessionPair.now)

            // m1 — repetição do início (rodada 0, ainda não reconhecido: `send` emite outro início, §19.17), agora selada
            // para a chave NOVA:
            let m1 = try anaCipher.send(SessionPair.body("m1"), session: sid, recipient: biaBundle1, state: &anaState)

            let biaCipher = SessionCipher(keyStore: biaStore, myBundle: biaBundle1, clock: SessionPair.clock)
            let resolve: (UUID) -> SessionSender? = { $0 == anaOnBia ? SessionSender(bundle: anaBundle, fixedRoot: anaBundle.identityRoot) : nil }

            func open(_ payload: EncryptedPayload) throws -> SessionMessage {
                guard case .message(let m) = try biaCipher.open(payload, state: &biaState, sender: resolve) else {
                    throw SessionPair.NotOpened()
                }
                return m
            }

            if m0First {
                #expect(try open(m0).text.withText { $0 } == "m0", "m0 primeiro (chave antiga)")
                #expect(try open(m1).text.withText { $0 } == "m1", "m1 depois (chave nova)")
            } else {
                #expect(try open(m1).text.withText { $0 } == "m1", "m1 primeiro (chave nova)")
                #expect(try open(m0).text.withText { $0 } == "m0", "m0 depois (chave antiga)")
            }
        }
        try run(m0First: true)
        try run(m0First: false)
    }

    // ===== (i) — as três fases (locate/openOuter/receive) =====

    @Test("(i1) dois leitores da mesma mensagem — o primeiro receive consome; o segundo, sobre o estado já atualizado, dá já lida e não consome de novo (o contador da recepção não anda duas vezes)")
    func i1TwoReadersSameMessageSecondAlreadyRead() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let msg = try p.ana.send("olá", sid)

        // os DOIS leitores fazem locate + openOuter no MESMO estado (a concorrência, §19.18.6 fases A/B sem lock):
        guard case .found(let found) = SessionCipher.locate(msg, state: p.bia.state) else {
            Issue.record("esperava .found"); return
        }
        var inner1 = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))
        var inner2 = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))

        guard case .message = try p.bia.cipher.receive(&inner1, state: &p.bia.state, sender: p.resolver()) else {
            Issue.record("o primeiro receive tinha de consumir a mensagem"); return
        }
        let counterAfterFirst = try #require(p.bia.state.sessions.first).recv?.chain.counter

        #expect(throws: SessionCipherError.alreadyRead) {
            _ = try p.bia.cipher.receive(&inner2, state: &p.bia.state, sender: p.resolver())
        }
        let counterAfterSecond = try #require(p.bia.state.sessions.first).recv?.chain.counter
        #expect(counterAfterSecond == counterAfterFirst, "o contador da recepção não pode andar duas vezes com a mesma mensagem")
    }

    @Test("(i2) entre a fase A e a C a sessão é substituída (supersede) — o receive não consome, e o estado da posição continua .superseded")
    func i2SessionSupersededBetweenAAndC() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let msg = try p.ana.send("olá", sid)
        let label = try p.bia.label(of: msg)

        guard case .found(let found) = SessionCipher.locate(msg, state: p.bia.state) else {
            Issue.record("esperava .found"); return
        }
        var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))

        // entre A e C, outra mensagem (um INÍCIO do outro lado, por exemplo) substituiu a sessão:
        p.bia.state.table.supersede(session: sid, now: SessionPair.now)

        #expect(throws: SessionCipherError.earlierSession) {
            _ = try p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver())
        }
        guard case .earlierSession = p.bia.state.table.find(label) else {
            Issue.record("a posição tinha de continuar .superseded (earlierSession), não consumida"); return
        }
    }

    @Test("(i3) entre a fase A e a C a posição some (removePosition) — o receive devolve .notSession, o mesmo fallback do regime de época")
    func i3PositionRemovedBetweenAAndC() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let msg = try p.ana.send("olá", sid)

        guard case .found(let found) = SessionCipher.locate(msg, state: p.bia.state) else {
            Issue.record("esperava .found"); return
        }
        guard case .hit(let hit) = found.lookup else { Issue.record("esperava .hit"); return }
        var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))

        // entre A e C, a posição sumiu (purga, pânico, restore):
        p.bia.state.table.removePosition(session: sid, round: hit.round, counter: hit.counter)

        let result = try p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver())
        guard case .notSession = result else {
            Issue.record("esperava .notSession (o fallback do regime de época), veio \(result)"); return
        }
    }

    @Test("(i4) entre a fase A e a C o grupo é pareado (não pareado → pareado) — a fase C decide pelo estado de AGORA (a rebusca), não pelo achado da A: o receive abre o INÍCIO como a primeira mensagem de uma sessão")
    func i4GroupPairedBetweenAAndCOpensTheStart() throws {
        var p = try SessionPair.make()
        p.bia.state.groups[0].pairedContact = nil
        p.bia.state.table = SessionPair.keyedTable(p.bia)
        let payload = try p.ana.cipher.start(SessionPair.body("sem par"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)

        // fase A: a abertura ainda não está pareada
        guard case .unpairedOpening = try p.bia.lookup(payload) else { Issue.record("esperava .unpairedOpening na fase A"); return }
        guard case .found(let found) = SessionCipher.locate(payload, state: p.bia.state) else {
            Issue.record("esperava .found"); return
        }
        var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))

        // entre A e C, o grupo é pareado com a Ana (a transição legítima)
        #expect(try p.bia.state.pairGroup(inviteID: p.bia.state.groups[0].id, contact: p.anaOnBia, now: SessionPair.now) == .paired)
        guard case .hit = p.bia.state.table.find(found.label) else {
            Issue.record("depois de pareado o rótulo tinha de ser .hit"); return
        }

        // fase C: o estado de agora manda — abre como início (a rebusca), não cai no regime de época por causa do achado da A
        guard case .message(let m) = try p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver()) else {
            Issue.record("esperava .message"); return
        }
        #expect(m.text.withText { $0 } == "sem par")
        #expect(p.bia.state.sessions.count == 1)
    }

    @Test("(i5) entre a fase A e a C o prazo encerra a sessão (close, §26.1) — o receive lança sessionClosed sem consumir, e a posição continua .closedSession")
    func i5SessionClosedBetweenAAndC() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let msg = try p.ana.send("olá", sid)
        let label = try p.bia.label(of: msg)

        guard case .found(let found) = SessionCipher.locate(msg, state: p.bia.state) else {
            Issue.record("esperava .found"); return
        }
        var inner = try #require(try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)))

        // entre A e C, o `expire` de outra seção crítica encerrou a sessão pelo prazo:
        p.bia.state.table.close(session: sid, now: SessionPair.now)

        #expect(throws: SessionCipherError.sessionClosed) {
            _ = try p.bia.cipher.receive(&inner, state: &p.bia.state, sender: p.resolver())
        }
        guard case .closedSession = p.bia.state.table.find(label) else {
            Issue.record("a posição tinha de continuar .closedSession, não consumida"); return
        }
    }

    @Test("(i6) a fase A distingue o rótulo fora da tabela do rótulo vivo com a camada de fora cortada — os dois com 20 B e o mesmo magic de sessão: `locate` (direto, não o atalho `open`, que mapeia `.damaged` para `.notSession`) dá `.notSession` ao desconhecido e `.damaged` ao vivo")
    func i6LocateTellsUnknownLabelFromDamagedLive() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let msg = try p.ana.send("olá", sid)
        let wire = try #require(Data(base64URLEncoded: msg.text))
        let live = Data(wire.prefix(20))                                  // magic (4 B) + rótulo vivo (8 B) + 8 B de corpo
        var unknown = live
        unknown.replaceSubrange(4..<12, with: Data(repeating: 0x5A, count: 8))   // o mesmo fio, com um rótulo que a tabela não tem
        let before = p.bia.state

        guard case .miss = p.bia.state.table.find(Data(unknown[4..<12])) else { Issue.record("o rótulo plantado tinha de estar fora da tabela"); return }
        guard case .hit = p.bia.state.table.find(Data(live[4..<12])) else { Issue.record("o rótulo vivo tinha de ser .hit"); return }
        guard case .notSession = SessionCipher.locate(EncryptedPayload(text: unknown.base64URLEncodedString()), state: p.bia.state) else {
            Issue.record("rótulo fora da tabela com 20 B tinha de dar .notSession"); return
        }
        guard case .damaged = SessionCipher.locate(EncryptedPayload(text: live.base64URLEncodedString()), state: p.bia.state) else {
            Issue.record("rótulo vivo com o corpo truncado tinha de dar .damaged"); return
        }
        #expect(p.bia.state == before, "a fase A só lê: o estado não muda")
    }

    // ===== (q) — registrar uma chave nova não deriva rótulo onde não há material =====

    /// Uma posição (sessão, rodada, contador, forma) — para localizar antes/depois do `registerKey`.
    private struct Where: Equatable { let session: Data, round: UInt32, counter: UInt32, form: SessionForm }

    private func position(_ w: Where, in table: SessionLookupTable) -> SessionLookupTable.Position? {
        table.allPositions.first { $0.session == w.session && $0.round == w.round && $0.counter == w.counter && $0.form == w.form }
    }

    @Test("(q) registrar uma chave nova não deriva rótulo onde não há material — a CADEIA e a RODADA atuais e o INÍCIO ganham (2 rótulos); a pulada, a recepção anterior e a consumida NÃO ganham (seguem com 1) e respondem pelo rótulo antigo (§19.18.4, o mutante da spec)")
    func qRegisterKeyOnlyWhereThereIsMaterial() throws {
        var (state, contactA, _) = try TestFixtures.makeSessionState()
        let s1 = try #require(state.sessions.first { $0.mode == .quantum && $0.initiatedByMe })   // recv na rodada 1, skipped no contador 3
        let round1CadeiaAtual = Where(session: s1.sessionID, round: 1, counter: 6, form: .chain)   // viva, com material (a recepção anda até aí)
        let round1RodadaAtual = Where(session: s1.sessionID, round: 1, counter: 6, form: .round)
        let pulada = Where(session: s1.sessionID, round: 1, counter: 3, form: .chain)              // §19.16.5: skipped, sem material
        let consumida = Where(session: s1.sessionID, round: 1, counter: 0, form: .chain)

        // (3) a consumida — marca o contador 0 direto na tabela (§19.5b-4):
        state.table.markConsumed(session: s1.sessionID, round: 1, counter: 0, now: SessionPair.now)

        // (2) a "recepção anterior" — uma janela de RODADA de uma época que já passou (round 0), sem relação com o `recv`
        // atual (round 1) do `s1`: `registerKey` só cobre `s.recv.chain.round`, e round 0 fica de fora — exatamente como
        // uma recepção anterior de verdade fica de fora (ela não tem mais material: a `LK` já foi zerada).
        let anteriorLabelKey = Data(repeating: 0x51, count: 32)
        try state.table.registerRoundWindow(labelKey: anteriorLabelKey, round: 0, session: s1.sessionID, contact: contactA,
                                            mode: .quantum, series: s1.series, now: SessionPair.now)
        let recepcaoAnterior = Where(session: s1.sessionID, round: 0, counter: 0, form: .round)

        // o INÍCIO (abertura ainda não usada, série 1 quântica do grupo pareado — makeSessionState não a registrou):
        let openingPub = try #require(state.groups.first?.openings.first { $0.key.publicKey.mode == .quantum && $0.series == 1 })
            .key.publicKey.rawRepresentation
        state.table.registerOpening(contact: contactA, mode: .quantum, publicKey: openingPub, series: 1, now: SessionPair.now)
        let openingLabel0 = SessionDerivation.openingLabel(publicKey: openingPub, counter: 0, keyID: TestFixtures.sessionKeyID(.quantum))

        // as posições ANTES do registro — todas com 1 rótulo (o antigo):
        for w in [round1CadeiaAtual, round1RodadaAtual, pulada, consumida, recepcaoAnterior] {
            #expect(position(w, in: state.table)?.labels.count == 1, "\(w) tinha de nascer com 1 rótulo só (o antigo)")
        }
        #expect(state.table.find(openingLabel0).self != .miss, "a janela de INÍCIO tinha de existir com o rótulo antigo")

        let newKeyID = Data(repeating: 0x71, count: 32)
        try state.registerKey(newKeyID, mode: .quantum, now: SessionPair.now)

        // COM material — ganharam o rótulo da nova (2 rótulos), e o rótulo NOVO acha a mesma posição:
        for (label, w) in [("CADEIA atual", round1CadeiaAtual), ("RODADA atual", round1RodadaAtual)] {
            let p = try #require(position(w, in: state.table), "\(label) sumiu depois do registro")
            #expect(p.labels.count == 2, "\(label) tinha de ganhar o rótulo da chave nova")
            let novo = try #require(p.labels.first { $0.keyID == newKeyID }, "\(label) sem o rótulo da chave nova")
            #expect(state.table.find(novo.label) != .miss, "\(label): o rótulo novo tem de achar a posição")
        }
        let openingLabel0Novo = SessionDerivation.openingLabel(publicKey: openingPub, counter: 0, keyID: newKeyID)
        guard case .hit = state.table.find(openingLabel0Novo) else {
            Issue.record("o INÍCIO tinha de ganhar o rótulo da chave nova"); return
        }
        #expect(position(Where(session: SessionLookupTable.noSession, round: 0, counter: 0, form: .opening), in: state.table)?
            .labels.count == 2, "a posição de INÍCIO tinha de ter 2 rótulos depois do registro")

        // SEM material — continuam com 1 rótulo (o antigo), e a pulada/consumida seguem respondendo por ele:
        for (label, w) in [("pulada", pulada), ("consumida", consumida), ("recepção anterior", recepcaoAnterior)] {
            let p = try #require(position(w, in: state.table), "\(label) sumiu")
            #expect(p.labels.count == 1, "\(label) NÃO podia ganhar rótulo — não há material para derivar")
        }
        let puladaLabel = try #require(position(pulada, in: state.table)?.labels.first).label
        guard case .hit = state.table.find(puladaLabel) else { Issue.record("a pulada tinha de continuar .hit pelo rótulo antigo"); return }
        let consumidaLabel = try #require(position(consumida, in: state.table)?.labels.first).label
        #expect(state.table.find(consumidaLabel) == .alreadyRead, "a consumida tinha de continuar já lida pelo rótulo antigo")
    }
}
