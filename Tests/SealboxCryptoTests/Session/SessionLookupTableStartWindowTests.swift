import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// A janela do início na tabela de busca (criptografia.md §19.17.3). Toda abertura viva registra os rótulos de início dos contadores
/// `0…openingWindow − 1`; o que separa o PRIMEIRO início de uma abertura da POSIÇÃO de uma sessão que já nasceu é o campo `sessão` da entrada — 16
/// zeros, ou preenchido. O primeiro início aceito, em qualquer contador da janela, entrega a janela à sessão e a desliza até
/// `contador + receiveWindow`; os seguintes consomem posição, só no domínio de início, por função direta do contador.
@Suite("SessionLookupTable — a janela do início (§19.17.3)")
struct SessionLookupTableStartWindowTests {
    private let t0 = Date(timeIntervalSince1970: 1_700_000_000)
    private let session = Data(repeating: 0x5E, count: 16)

    /// §19.18.3/§19.18.4: keyID sempre a chave de teste do modo — default `.compact`, o modo das posições da maioria dos testes deste arquivo.
    private func label(_ publicKey: Data, _ counter: UInt32, mode: CryptoMode = .compact) -> Data {
        SessionDerivation.openingLabel(publicKey: publicKey, counter: counter, keyID: TestFixtures.sessionKeyID(mode))
    }

    /// O acerto esperado de uma posição de início: de abertura ainda não usada (sessão zerada) ou de sessão que nasceu.
    private func hit(_ contact: UUID, session: Data = SessionLookupTable.noSession, mode: CryptoMode = .compact, counter: UInt32,
                     series: UInt32 = 1) -> SessionLookupTable.Lookup {
        .hit(.init(session: session, contact: contact, form: .opening, mode: mode, round: 0, counter: counter, series: series,
                   keyID: TestFixtures.sessionKeyID(mode)))
    }

    @Test("registerOpening — a janela 0…`openingWindow` − 1 de cada abertura: cada posição sai .hit de sessão zerada com o contador dela, a primeira fora da janela é .miss, e registrar de novo não reescreve o que já está")
    func registerWindow() {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xA1, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 4, now: t0)
        let opening = SessionDerivation.openingWindow
        for c in UInt32(0)..<opening {
            #expect(table.find(label(pk, c)) == hit(ana, counter: c, series: 4), "contador \(c)")
        }
        #expect(table.find(label(pk, opening)) == .miss)
        #expect(table.allPositions.count == Int(opening))
        #expect(table.allPositions.allSatisfy { $0.session == SessionLookupTable.noSession && $0.round == 0 && $0.state == .live })
        let before = table
        table.registerOpening(contact: UUID(), mode: .compact, publicKey: pk, series: 9, now: t0.addingTimeInterval(60))
        #expect(table == before, "registrar de novo reescreveu posições que já estavam")
    }

    @Test("acceptStart no contador 3 — a posição fica já lida; as outras da janela passam a ser da sessão, vivas; a janela desliza sem buraco até 3 + `receiveWindow` e a seguinte é .miss; a série consumida sobe; e a posição de sessão não sofre o anti-rollback do início")
    func acceptAtThree() {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xB1, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 2, now: t0)
        let later = t0.addingTimeInterval(3600)
        let accepted1 = table.acceptStart(label: label(pk, 3), publicKey: pk, session: session, now: later)
        #expect(accepted1)
        #expect(table.find(label(pk, 3)) == .alreadyRead)
        let opening = SessionDerivation.openingWindow, edge = 3 + SessionDerivation.receiveWindow
        for c in (UInt32(0)...edge) where c != 3 {
            #expect(table.find(label(pk, c)) == hit(ana, session: session, counter: c, series: 2), "contador \(c)")
        }
        #expect(table.find(label(pk, edge + 1)) == .miss)
        #expect(table.allPositions.count == Int(edge) + 1)
        #expect(table.consumedSeries == [.init(contact: ana, mode: .compact): 2])
        // o TTL da posição consumida conta do aceite; as vivas que já estavam guardam o registro delas, e as novas nascem no aceite
        let byCounter = Dictionary(uniqueKeysWithValues: table.allPositions.map { ($0.counter, $0) })
        #expect(byCounter[3]?.state == .consumed && byCounter[3]?.registeredAt == later)
        #expect(byCounter[0]?.registeredAt == t0 && byCounter[opening - 1]?.registeredAt == t0 && byCounter[opening]?.registeredAt == later)
        // série 1 < última consumida 2: uma abertura NÃO usada cai no anti-rollback; a posição da sessão que nasceu, não
        let older = Data(repeating: 0xB2, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: older, series: 1, now: later)
        #expect(table.find(label(older, 0)) == .earlierSession(series: 1))
        var other = TestFixtures.keyedTable()
        other.registerOpening(contact: ana, mode: .compact, publicKey: older, series: 1, now: t0)
        let accepted2 = other.acceptStart(label: label(older, 0), publicKey: older, session: session, now: t0)
        #expect(accepted2)
        other.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 2, now: t0)
        let accepted3 = other.acceptStart(label: label(pk, 0), publicKey: pk, session: Data(repeating: 0x5F, count: 16), now: t0)
        #expect(accepted3)
        #expect(other.find(label(older, 1)) == hit(ana, session: session, counter: 1, series: 1),
                "a posição de uma sessão viva de série menor virou sessão anterior: só a substituição da sessão faz isso")
    }

    @Test("acceptStart no contador 0 e no último da janela (`openingWindow` − 1) — as bordas da janela: aceito o 0, vai até o `receiveWindow`; aceito o último, vai até ele + `receiveWindow`, com os anteriores vivos para as skipped keys")
    func acceptAtEdges() {
        let ana = UUID()
        let pk = Data(repeating: 0xB3, count: 32)
        let lastOpening = SessionDerivation.openingWindow - 1, ahead = SessionDerivation.receiveWindow
        for (c, last): (UInt32, UInt32) in [(0, ahead), (lastOpening, lastOpening + ahead)] {
            var table = TestFixtures.keyedTable()
            table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
            let accepted4 = table.acceptStart(label: label(pk, c), publicKey: pk, session: session, now: t0)
            #expect(accepted4)
            for p in UInt32(0)...last where p != c {
                #expect(table.find(label(pk, p)) == hit(ana, session: session, counter: p), "aceito \(c), posição \(p)")
            }
            #expect(table.find(label(pk, c)) == .alreadyRead && table.find(label(pk, last + 1)) == .miss, "aceito \(c)")
        }
    }

    @Test("acceptStart aposenta a janela INTEIRA das aberturas de série menor do mesmo (contato, modo): as `openingWindow` posições saem .earlierSession")
    func acceptRetiresWholeWindow() {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let s1 = Data(repeating: 0xB4, count: 32), s2 = Data(repeating: 0xB5, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: s1, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .compact, publicKey: s2, series: 2, now: t0)
        let accepted5 = table.acceptStart(label: label(s2, 5), publicKey: s2, session: session, now: t0)
        #expect(accepted5)
        for c in UInt32(0)..<SessionDerivation.openingWindow { #expect(table.find(label(s1, c)) == .earlierSession(series: 1), "contador \(c)") }
        #expect(table.allPositions.filter { $0.state == .superseded }.count == Int(SessionDerivation.openingWindow))
    }

    @Test("acceptStart recusa, sem mudar nada: rótulo que não existe, id de sessão zerado, posição que já é de uma sessão, posição já lida, e entrada que não é de início")
    func acceptRefusals() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xB6, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        let (root, chain) = SessionRoot.begin(sharedSecret: Data(repeating: 9, count: 32))
        try table.register(chain: chain, session: root.sessionID, contact: ana, mode: .compact, series: 1, now: t0)
        var before = table
        let accepted6 = table.acceptStart(label: Data(repeating: 0, count: 8), publicKey: pk, session: session, now: t0)
        #expect(!accepted6)
        let accepted7 = table.acceptStart(label: label(pk, 0), publicKey: pk, session: SessionLookupTable.noSession, now: t0)
        #expect(!accepted7)
        let accepted9 = table.acceptStart(label: chain.label(form: .chain, keyID: TestFixtures.sessionKeyID(.compact)), publicKey: pk, session: session, now: t0)
        #expect(!accepted9)
        #expect(table == before)
        let accepted10 = table.acceptStart(label: label(pk, 2), publicKey: pk, session: session, now: t0)
        #expect(accepted10)
        before = table
        let accepted11 = table.acceptStart(label: label(pk, 2), publicKey: pk, session: session, now: t0)
        #expect(!accepted11, "posição já lida")
        let accepted12 = table.acceptStart(label: label(pk, 4), publicKey: pk, session: Data(repeating: 0x60, count: 16), now: t0)
        #expect(!accepted12, "posição que já é de uma sessão: a abertura só abre UMA sessão")
        #expect(table == before)
    }

    @Test("acceptStart com uma posição nova do deslizamento já ocupada por outra entrada (§19.5b-5) — recusa sem mudar nada: a sessão não nasce sobre o rótulo de outro; com o contador que não alcança a posição ocupada, aceita")
    func acceptRefusesCollision() {
        let ana = UUID()
        let pk = Data(repeating: 0xC3, count: 32)
        var table = TestFixtures.keyedTable()
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        // a posição 2 + `receiveWindow` da janela desta abertura, ocupada por uma entrada de outra sessão (o rótulo, em bytes, é o mesmo
        // que a janela desta abertura desliza para lá — a chave que o marca é a de teste do modo das posições deste teste, .compact)
        let occupied = 2 + SessionDerivation.receiveWindow
        let planted = SessionLookupTable.Position(session: Data(repeating: 0x77, count: 16), contact: UUID(), form: .round,
                                                   mode: .quantum, state: .live, round: 3, counter: 0, series: 9, registeredAt: t0,
                                                   labels: [.init(label: label(pk, occupied), keyID: TestFixtures.sessionKeyID(.compact))])
        table = SessionLookupTable(positions: table.allPositions + [planted], registeredKeys: table.registeredKeys, lastConsumedSeries: [:])
        let before = table
        for c in UInt32(2)...(SessionDerivation.openingWindow - 1) {   // 2 + `receiveWindow` = a ocupada: do contador 2 em diante o deslizamento alcança a posição ocupada
            let accepted13 = table.acceptStart(label: label(pk, c), publicKey: pk, session: session, now: t0)
            #expect(!accepted13, "contador \(c)")
        }
        #expect(table == before, "a recusa por colisão mudou a tabela")
        let accepted14 = table.acceptStart(label: label(pk, 1), publicKey: pk, session: session, now: t0)
        #expect(accepted14, "o contador 1 desliza só até o 1 + receiveWindow")
        #expect(table.find(label(pk, occupied)) == .hit(.init(session: planted.session, contact: planted.contact, form: .round, mode: .quantum,
                                                        round: 3, counter: 0, series: 9, keyID: TestFixtures.sessionKeyID(.compact))),
                "a entrada do outro foi sobrescrita")
    }

    @Test("consumeStartPosition — marca a posição e desliza sem buraco até contador + `receiveWindow`, só no domínio de início; fora de ordem não abre buraco; acerto de sessão zerada ou de outra forma é inerte")
    func consumePosition() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xB8, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        guard case .hit(let unused) = table.find(label(pk, 1)) else { Issue.record("posição 1 fora da janela"); return }
        var before = table
        table.consumeStartPosition(hit: unused, openingPublic: pk, now: t0)
        #expect(table == before, "o acerto de uma abertura ainda não usada consumiu posição: só o acceptStart abre a sessão")
        let accepted15 = table.acceptStart(label: label(pk, 0), publicKey: pk, session: session, now: t0)
        #expect(accepted15)   // janela 1…`receiveWindow`
        guard case .hit(let five) = table.find(label(pk, 5)) else { Issue.record("posição 5 fora da janela"); return }
        table.consumeStartPosition(hit: five, openingPublic: pk, now: t0)
        #expect(table.find(label(pk, 5)) == .alreadyRead)
        let edge = 5 + SessionDerivation.receiveWindow
        for c in (UInt32(1)...edge) where c != 5 {
            #expect(table.find(label(pk, c)) == hit(ana, session: session, counter: c), "contador \(c)")
        }
        #expect(table.find(label(pk, edge + 1)) == .miss)
        guard case .hit(let two) = table.find(label(pk, 2)) else { Issue.record("posição 2 fora da janela"); return }
        table.consumeStartPosition(hit: two, openingPublic: pk, now: t0)
        #expect(table.find(label(pk, 2)) == .alreadyRead && table.find(label(pk, edge + 1)) == .miss, "a posição atrás da borda não desliza")
        #expect(table.allPositions.allSatisfy { $0.form == .opening }, "o início deslizou outro domínio")
        // acerto de RODADA: inerte aqui (o caminho dele é o `consume`)
        try table.registerRoundWindow(labelKey: Data(repeating: 1, count: 32), round: 1, session: session, contact: ana, mode: .compact,
                                      series: 1, now: t0)
        guard case .hit(let round) = table.find(SessionDerivation.roundLabel(lk: Data(repeating: 1, count: 32), counter: 0,
                                                                              keyID: TestFixtures.sessionKeyID(.compact))) else {
            Issue.record("rodada 1 fora da tabela"); return
        }
        before = table
        table.consumeStartPosition(hit: round, openingPublic: pk, now: t0)
        #expect(table == before)
    }

    /// AT6-NEW-01: o deslizamento no topo do `UInt32`. Bugs plantados: (a) o alvo `hit.counter &+ receiveWindow` com o laço `at <= alvo` (o de antes) — no
    /// `UInt32.max − receiveWindow` o alvo é o `UInt32.max`, o `at <= alvo` é sempre verdadeiro e o `&+=` dá a volta ao 0: o teste não termina; (b) a borda com
    /// `&+ 1` — a posição no `UInt32.max` dá borda 0 e o consumo recomeça do 0 (com o alvo de antes, que dá a volta, cria os contadores 0…`receiveWindow − 1`;
    /// com o alvo limitado de agora, anda até o `UInt32.max` e o teste não termina).
    @Test("consumeStartPosition no topo do UInt32 — no `UInt32.max − receiveWindow` desliza até o `UInt32.max` e para; no `UInt32.max` não há borda e nada se cria")
    func consumePositionAtTheTopOfTheCounter() throws {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xC4, count: 32)
        let keyID = TestFixtures.sessionKeyID(.compact)
        let start = UInt32.max - SessionDerivation.receiveWindow
        try table.createPosition(session: session, contact: ana, form: .opening, mode: .compact, round: 0, counter: start, series: 1, now: t0,
                                 labels: [.init(label: label(pk, start), keyID: keyID)])
        guard case .hit(let near) = table.find(label(pk, start)) else { Issue.record("a posição no topo não entrou"); return }
        table.consumeStartPosition(hit: near, openingPublic: pk, now: t0)
        #expect(table.find(label(pk, start)) == .alreadyRead)
        for c in (start + 1)...UInt32.max {
            #expect(table.find(label(pk, c)) == hit(ana, session: session, counter: c), "contador \(c)")
        }
        #expect(table.allPositions.count == Int(SessionDerivation.receiveWindow) + 1, "o deslizamento passou do UInt32.max")
        for c in UInt32(0)..<SessionDerivation.receiveWindow {
            #expect(table.find(label(pk, c)) == .miss, "o contador \(c) nasceu da volta ao 0")
        }
        guard case .hit(let top) = table.find(label(pk, UInt32.max)) else { Issue.record("o UInt32.max não entrou"); return }
        let before = table.allPositions.count
        table.consumeStartPosition(hit: top, openingPublic: pk, now: t0)
        #expect(table.find(label(pk, UInt32.max)) == .alreadyRead)
        #expect(table.allPositions.count == before, "no UInt32.max não há borda, e o consumo criou posição")
        for c in UInt32(0)..<SessionDerivation.receiveWindow {
            #expect(table.find(label(pk, c)) == .miss, "o contador \(c) nasceu da borda que deu a volta")
        }
    }

    @Test("sessão zerada nunca é alvo: markConsumed, removePosition, removeRound e supersede com 16 zeros não tocam as aberturas ainda não usadas; o consume de CADEIA com acerto de início é inerte")
    func zeroedSessionIsNeverATarget() {
        var table = TestFixtures.keyedTable()
        let pk = Data(repeating: 0xB9, count: 32)
        table.registerOpening(contact: UUID(), mode: .compact, publicKey: pk, series: 1, now: t0)
        let before = table
        table.markConsumed(session: SessionLookupTable.noSession, round: 0, counter: 0, now: t0)
        table.removePosition(session: SessionLookupTable.noSession, round: 0, counter: 0)
        table.removeRound(session: SessionLookupTable.noSession, round: 0)
        table.supersede(session: SessionLookupTable.noSession, now: t0)
        guard case .hit(let h) = table.find(label(pk, 0)) else { Issue.record("posição 0 fora da janela"); return }
        var chain = SessionRoot.begin(sharedSecret: Data(repeating: 8, count: 32)).aToB
        table.consume(hit: h, chain: &chain, labelKey: nil, now: t0)
        #expect(table == before)
    }

    @Test("supersede, removeRound e removePosition alcançam as posições de início de uma sessão que nasceu, e não as aberturas ainda não usadas")
    func sessionOperationsReachStartPositions() {
        let ana = UUID()
        let pk = Data(repeating: 0xBA, count: 32), unused = Data(repeating: 0xBB, count: 32)
        var table = TestFixtures.keyedTable()
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .compact, publicKey: unused, series: 1, now: t0)
        let accepted16 = table.acceptStart(label: label(pk, 0), publicKey: pk, session: session, now: t0)
        #expect(accepted16)
        var superseded = table
        superseded.supersede(session: session, now: t0)
        #expect(superseded.find(label(pk, 1)) == .earlierSession(series: 1) && superseded.find(label(pk, 0)) == .alreadyRead)
        #expect(superseded.find(label(unused, 1)) == hit(ana, counter: 1))
        var removed = table
        removed.removePosition(session: session, round: 0, counter: 4)
        #expect(removed.find(label(pk, 4)) == .miss && removed.find(label(pk, 5)) == hit(ana, session: session, counter: 5))
        removed.removeRound(session: session, round: 0)
        #expect(removed.allPositions.allSatisfy { $0.session == SessionLookupTable.noSession } && removed.allPositions.count == Int(SessionDerivation.openingWindow))
    }

    @Test("removeOpening tira só as posições ainda sem sessão da abertura; collides acusa qualquer rótulo da janela já presente")
    func removeAndCollide() {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let pk = Data(repeating: 0xBC, count: 32), used = Data(repeating: 0xBD, count: 32), fresh = Data(repeating: 0xBE, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .compact, publicKey: used, series: 2, now: t0)
        let accepted17 = table.acceptStart(label: label(used, 1), publicKey: used, session: session, now: t0)
        #expect(accepted17)
        #expect(table.collides(openingPublicKey: pk, mode: .compact) && table.collides(openingPublicKey: used, mode: .compact)
                && !table.collides(openingPublicKey: fresh, mode: .compact))
        let entriesOfUsed = table.allPositions.filter { $0.session == session }
        table.removeOpening(publicKey: pk, mode: .compact)
        table.removeOpening(publicKey: used, mode: .compact)
        #expect(table.allPositions == entriesOfUsed, "saiu posição de sessão, ou ficou posição de abertura removida")
        // um único rótulo da janela já presente basta para a colisão
        let only = SessionLookupTable.Position(session: SessionLookupTable.noSession, contact: ana, form: .opening,
                                               mode: .compact, state: .live, round: 0, counter: 6, series: 1, registeredAt: t0,
                                               labels: [.init(label: label(fresh, 6), keyID: TestFixtures.sessionKeyID(.compact))])
        #expect(SessionLookupTable(positions: [only], registeredKeys: [.compact: [TestFixtures.sessionKeyID(.compact)]],
                                   lastConsumedSeries: [:]).collides(openingPublicKey: fresh, mode: .compact))
    }

    @Test("pairGroup com a janela inteira (a garantia do antigo pairOpenings, §62) — as `openingWindow` posições de cada abertura do grupo ganham o contato; a posição de outro contato não muda")
    func pairWholeWindow() throws {
        var state = SessionState(groups: [], sessions: [], table: TestFixtures.keyedTable())
        let ana = UUID(), bia = UUID()
        let mine = try PendingOpening.make(mode: .compact, series: 1), hers = try PendingOpening.make(mode: .compact, series: 1)
        let groupID = Data(repeating: 0xBF, count: 16)
        try state.addInviteGroup(id: groupID, notAfter: 1_800_000_000, usedInviteID: Invite.noUsedInviteID, openings: [mine],
                                 pairedWith: nil, now: t0)
        try state.addReposition(hers, contact: bia, now: t0)
        #expect(try state.pairGroup(inviteID: groupID, contact: ana, now: t0) == .paired)
        for c in UInt32(0)..<SessionDerivation.openingWindow {
            #expect(state.table.find(label(mine.publicKeyBytes, c)) == hit(ana, counter: c)
                    && state.table.find(label(hers.publicKeyBytes, c)) == hit(bia, counter: c), "contador \(c)")
        }
    }

    @Test("widen — a posição ALHEIA num rótulo da janela não é sobrescrita: o contador com rótulo ocupado fica de fora e os outros acima da borda entram (a garantia do T3 g que a migração deixou de exercer na janela de abertura, §62)")
    func widenSkipsAlienLabels() {
        let ana = UUID()
        let pk = Data(repeating: 0xD3, count: 32)
        let keyID = TestFixtures.sessionKeyID(.compact)
        // a janela gravada pela regra de 8: contadores 0…7; uma posição de CADEIA de outra sessão ocupa o rótulo do contador 9
        var positions = (UInt32(0)..<8).map {
            SessionLookupTable.plantedPosition(label: label(pk, $0), keyID: keyID, session: SessionLookupTable.noSession, contact: ana,
                                               form: .opening, mode: .compact, round: 0, counter: $0, series: 1)
        }
        let alienSession = Data(repeating: 0x1A, count: 16)
        let alien = SessionLookupTable.plantedPosition(label: label(pk, 9), keyID: keyID, session: alienSession, contact: UUID(), form: .chain,
                                                       mode: .compact, round: 1, counter: 30, series: 4)
        positions.append(alien)
        var table = SessionLookupTable(positions: positions, registeredKeys: [.compact: [keyID]], lastConsumedSeries: [:])
        table.widen(session: SessionLookupTable.noSession, round: 0, form: .opening, counters: 0...(SessionDerivation.openingWindow - 1)) { c in
            [.init(label: label(pk, c), keyID: keyID)]
        }
        #expect(table.find(label(pk, 8)) == hit(ana, counter: 8), "o contador 8, livre, não entrou")
        #expect(table.find(label(pk, 9)) == .hit(.init(session: alienSession, contact: alien.contact, form: .chain, mode: .compact, round: 1,
                                                       counter: 30, series: 4, keyID: keyID)), "a alheia no contador 9 foi sobrescrita")
        #expect(table.allPositions.count == 10)
    }

    @Test("expire — a janela de uma abertura ainda não usada não expira; a posição de início de uma sessão segue a regra das épocas: com a recepção viva fica do contador em diante e onde há skipped key, e sem ela sai 24 h depois do registro")
    func expireStartPositions() {
        var table = TestFixtures.keyedTable()
        let ana = UUID()
        let unused = Data(repeating: 0xC1, count: 32), pk = Data(repeating: 0xC2, count: 32)
        table.registerOpening(contact: ana, mode: .compact, publicKey: unused, series: 1, now: t0)
        table.registerOpening(contact: ana, mode: .compact, publicKey: pk, series: 1, now: t0)
        let accepted18 = table.acceptStart(label: label(pk, 3), publicKey: pk, session: session, now: t0)
        #expect(accepted18)
        let late = t0.addingTimeInterval(24 * 3600 + 1)
        var live = table
        live.expire(now: late, live: [.init(session: session, round: 0): .init(counter: 4, skipped: [1])])
        #expect(live.find(label(pk, 0)) == .miss && live.find(label(pk, 2)) == .miss, "posição pulada sem skipped key ficou")
        #expect(live.find(label(pk, 1)) == hit(ana, session: session, counter: 1), "a posição com skipped key saiu")
        #expect(live.find(label(pk, 3)) == .miss, "a posição consumida não expirou 24 h depois do consumo")
        for c in UInt32(4)...(3 + SessionDerivation.receiveWindow) { #expect(live.find(label(pk, c)) == hit(ana, session: session, counter: c), "contador \(c)") }
        for c in UInt32(0)..<SessionDerivation.openingWindow { #expect(live.find(label(unused, c)) == hit(ana, counter: c), "abertura não usada, contador \(c)") }
        var dead = table
        dead.expire(now: late, live: [:])
        #expect(dead.allPositions.allSatisfy { $0.session == SessionLookupTable.noSession } && dead.allPositions.count == Int(SessionDerivation.openingWindow))
    }
}
