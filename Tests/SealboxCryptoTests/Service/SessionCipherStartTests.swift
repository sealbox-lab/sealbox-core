import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco C7c — o INÍCIO de sessão pelo cifrador (criptografia.md §19.6, §19.15, §19.16.1, §19.16.5, §19.16.11, §19.17), com KEM
/// real nos três modos e as identidades do `InMemoryKeyStore`: a Ana inicia contra uma abertura da Bia; a Bia abre o início — a
/// assinatura vai DENTRO do cifrado e é conferida depois de abrir (§19.17.4) — e fica devendo o passo. Toda recusa deixa o estado
/// igual, inclusive a colisão no aceite (§19.5b-5): a sessão não nasce e a abertura segue viva. O início que se repete e a janela
/// dele estão em `SessionCipherRepeatedStartTests`.
@Suite("SessionCipher — início (C7c, §19.6/§19.16.11)")
struct SessionCipherStartTests {
    private func body(_ text: String, kind: SessionBodyKind = .attachment) -> SessionBody {
        SessionBody(kind: kind, copy: .blocked, text: Data(text.utf8), repostedOpening: nil, certObject: nil)
    }

    /// Um INÍCIO montado à mão (§19.17.1, §19.17.2), com a `ek_inicial` escolhida pelo teste — o cifrador nunca publicaria uma
    /// inválida —, assinado pela Ana ou por quem o teste mandar. As referências vêm do KEM, da derivação, do TBS e do plaintext do
    /// início, não do `SessionCipher`.
    private func forgedStart(_ p: SessionPair, opening: InviteOpening, ekInitial: Data, signer: InMemoryKeyStore? = nil,
                             signerBundle: KeyBundle? = nil) throws -> EncryptedPayload {
        try StartForge.start(from: signerBundle ?? p.ana.bundle, store: signer ?? p.ana.store, to: p.bia.bundle, opening: opening,
                             ekInitial: ekInitial, body: body("forjado"))
    }

    @Test("ida do INÍCIO nos três modos — a Bia abre, assinado, o corpo que a Ana cifrou, com o contato e o modo do acerto")
    func roundTripAllModes() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let resolve = p.resolver()
            let payload = try p.ana.cipher.start(body("olá \(mode)"), to: p.bia.bundle, contact: p.biaOnAna,
                                                 opening: p.opening(mode, series: 1), state: &p.ana.state)
            guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) else {
                Issue.record("\(mode): não abriu como sessão")
                continue
            }
            #expect(m.text.withText { $0 } == "olá \(mode)", "\(mode)")
            #expect(m.kind == .attachment && m.signed && m.contact == p.anaOnBia && m.mode == mode, "\(mode)")
            #expect(m.sessionID == p.ana.state.sessions.first?.sessionID, "\(mode): as duas pontas não estão na mesma sessão")
        }
    }

    @Test("a Ana depois do INÍCIO — sessão iniciada por ela, envio no contador 1 sem reconhecimento, dk guardada, janela de RODADA 1")
    func anaStateAfterStart() throws {
        var p = try SessionPair.make()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                             state: &p.ana.state)
        let s = try #require(p.ana.state.sessions.first)
        #expect(p.ana.state.sessions.count == 1 && s.initiatedByMe && s.contact == p.biaOnAna && s.mode == .compact && s.series == 1)
        #expect(s.send?.chain.counter == 1 && s.send?.chain.round == 0 && s.send?.acknowledged == false)
        #expect(s.recv == nil && s.dk != nil && s.ekOwed == nil && s.pending == nil && s.root.round == 0)
        // §19.17.5: o início pendente é o que o wire levou — o enc e a ek_inicial do envelope, e a assinatura no tamanho do modo — e a
        // abertura pública é a da Bia
        let wire = try #require(Data(base64URLEncoded: payload.text))
        let envelope = try p.bia.innerEnvelope(payload, as: .opening, mode: .compact)
        #expect(s.startPending?.enc == envelope.enc && s.startPending?.ekInitial == envelope.ekInitial)
        #expect(s.startPending?.signature.count == 64 && s.startPending?.signedBodyHash == nil)
        #expect(s.startOpening == p.opening(.compact, series: 1).key.rawRepresentation)
        #expect(envelope.label == SessionDerivation.openingLabel(publicKey: p.opening(.compact, series: 1).key.rawRepresentation, counter: 0,
                                                              keyID: SessionPair.keyID(p.bia, .compact)))
        let entries = p.ana.state.table.allPositions.filter { $0.session == s.sessionID }
        #expect(entries.count == Int(SessionDerivation.receiveWindow) && entries.allSatisfy { $0.form == .round && $0.round == 1 && $0.state == .live })
        #expect(Set(entries.map(\.counter)) == Set(UInt32(0)..<SessionDerivation.receiveWindow))
    }

    @Test("a Bia depois do INÍCIO — recepção no contador 1, ek devida, a abertura pública guardada, as posições de INÍCIO 1…`receiveWindow` da sessão e a 0 já lida, abertura fora do grupo, série consumida")
    func biaStateAfterStart() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let opening = p.opening(.classic, series: 2)
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna, opening: opening, state: &p.ana.state)
        _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve)
        let s = try #require(p.bia.state.sessions.first)
        #expect(p.bia.state.sessions.count == 1 && !s.initiatedByMe && s.contact == p.anaOnBia && s.mode == .classic && s.series == 2)
        #expect(s.recv?.chain.counter == 1 && s.recv?.chain.round == 0 && s.send == nil && s.dk == nil && s.pending == nil)
        #expect(s.ekOwed?.count == 65 && s.startPending == nil && s.startOpening == opening.key.rawRepresentation && s.skipped.isEmpty)
        let entries = p.bia.state.table.allPositions.filter { $0.session == s.sessionID }
        #expect(entries.count == Int(SessionDerivation.receiveWindow) + 1 && entries.allSatisfy { $0.form == .opening && $0.round == 0 })
        #expect(Set(entries.filter { $0.state == .live }.map(\.counter)) == Set(UInt32(1)...SessionDerivation.receiveWindow))
        #expect(entries.filter { $0.state == .consumed }.map(\.counter) == [0])
        #expect(p.bia.state.table.find(SessionDerivation.openingLabel(publicKey: opening.key.rawRepresentation, counter: 0,
                                                                           keyID: SessionPair.keyID(p.bia, .classic))) == .alreadyRead)
        #expect(p.bia.state.groups[0].openings.count == 4, "a de série 2 sai e a de série 1 do Clássico é aposentada")
        #expect(p.bia.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: p.anaOnBia, mode: .classic)] == 2)
    }

    @Test("o mesmo INÍCIO colado de novo — `alreadyRead`, e o estado da Bia não muda")
    func duplicateStart() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.quantum, series: 1), state: &p.ana.state)
        _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve)
        let before = p.bia.state
        #expect(throws: SessionCipherError.alreadyRead) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("INÍCIO de série menor depois de consumida a maior, no mesmo modo — `earlierSession`, e o estado não muda")
    func lowerSeriesRefused() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let second = try p.ana.cipher.start(body("série 2"), to: p.bia.bundle, contact: p.biaOnAna,
                                            opening: p.opening(.compact, series: 2), state: &p.ana.state)
        let first = try p.ana.cipher.start(body("série 1"), to: p.bia.bundle, contact: p.biaOnAna,
                                           opening: p.opening(.compact, series: 1), state: &p.ana.state)
        _ = try p.bia.cipher.open(second, state: &p.bia.state, sender: resolve)
        let before = p.bia.state
        #expect(throws: SessionCipherError.earlierSession) { _ = try p.bia.cipher.open(first, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("segundo INÍCIO do mesmo lado no mesmo modo — substitui o primeiro, e a posição da sessão velha passa a `earlierSession`")
    func secondStartSupersedes() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let first = try p.ana.cipher.start(body("1"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.quantum, series: 1),
                                           state: &p.ana.state)
        #expect(try p.bia.open(first, sender: resolve).text.withText { $0 } == "1")
        let old = try #require(p.bia.state.sessions.first)
        let oldLabel = SessionDerivation.openingLabel(publicKey: try #require(old.startOpening), counter: 1,
                                                    keyID: SessionPair.keyID(p.bia, .quantum))
        let second = try p.ana.cipher.start(body("2"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.quantum, series: 2),
                                            state: &p.ana.state)
        #expect(try p.bia.open(second, sender: resolve).text.withText { $0 } == "2")   // a sessão nova abre o texto dela
        #expect(p.bia.state.sessions.count == 1 && p.bia.state.sessions.first?.sessionID != old.sessionID)
        #expect(p.bia.state.table.find(oldLabel) == .earlierSession(series: 1))
    }

    @Test("assinatura de dentro que não é do remetente — assinado por outra identidade, o INÍCIO abre o cifrado e a assinatura não confere: `invalidSignature`, o estado não muda, a abertura segue viva, e o início legítimo abre depois (§19.17.4)")
    func signedBySomeoneElse() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let carlaStore = InMemoryKeyStore()
        let carla = try carlaStore.generateIdentity(name: "Carla", hardwareMode: .software)
        let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact))
        // quem leu o convite conhece a abertura pública: encapsula, cifra e assina — com a identidade DELA, dizendo-se a Ana
        let forged = try StartForge.start(from: p.ana.bundle, store: carlaStore, to: p.bia.bundle, opening: p.opening(.compact, series: 1),
                                          ekInitial: ek, body: body("sou a Ana"))
        _ = carla
        let before = p.bia.state
        #expect(throws: SessionCipherError.invalidSignature) { _ = try p.bia.cipher.open(forged, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before, "o início forjado mudou o estado: a abertura foi gasta sem a assinatura conferir")
        let real = try p.ana.cipher.start(body("sou eu"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                          state: &p.ana.state)
        #expect(try p.bia.open(real, sender: resolve).text.withText { $0 } == "sou eu")
    }

    @Test("wire adulterado — um bit no cifrado, no enc ou na ek_inicial: o AEAD não abre (`cannotOpenSession`), o estado não muda, e o íntegro abre depois")
    func tamperedWire() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.compact, series: 1), state: &p.ana.state)
        // o corpo interno do Compacto: enc 32 ‖ ek_inicial 32 ‖ ctLength 4 ‖ cifrado — adulterado DENTRO da camada de fora (§19.18.1)
        for at in [-1, 40, 5] {
            let bad = try p.bia.resealed(payload, mode: .compact) { $0[at < 0 ? $0.endIndex - 1 : at] ^= 0x01 }
            let before = p.bia.state
            #expect(throws: SessionCipherError.cannotOpenSession) {
                _ = try p.bia.cipher.open(bad, state: &p.bia.state, sender: resolve)
            }
            #expect(p.bia.state == before, "byte \(at) do corpo")
        }
        #expect(try p.bia.open(payload, sender: resolve).text.withText { $0 } == "oi")
    }

    @Test("cadeia do remetente que não fecha na raiz fixada — `uncertifiedKey`, e o estado não muda")
    func uncertifiedSender() throws {
        var p = try SessionPair.make()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        let anaBundle = p.ana.bundle, wrongRoot = p.bia.bundle.identityRoot
        let resolve: (UUID) -> SessionSender? = { _ in SessionSender(bundle: anaBundle, fixedRoot: wrongRoot) }
        let before = p.bia.state
        #expect(throws: SessionCipherError.uncertifiedKey) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("certificado do remetente vencido — `expiredSenderCertificate`, e o estado não muda")
    func expiredSender() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        let later = SessionCipher(keyStore: p.bia.store, myBundle: p.bia.bundle, clock: { Date(timeIntervalSince1970: 1_820_000_001) })
        let before = p.bia.state
        #expect(throws: SessionCipherError.expiredSenderCertificate) { _ = try later.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("certificado do remetente na janela de aviso — o INÍCIO abre, como no regime de época: só o vencido é recusado")
    func expiringSoonSenderAccepted() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        let at = Date(timeIntervalSince1970: 1_819_000_000)
        #expect(CertificateChain().validate(p.ana.bundle, fixedRoot: p.ana.bundle.identityRoot, now: at) == .expiringSoon,
                "o instante do teste não está na janela de aviso: o teste passaria pelo motivo errado")
        let soon = SessionCipher(keyStore: p.bia.store, myBundle: p.bia.bundle, clock: { at })
        guard case .message(let m) = try soon.open(payload, state: &p.bia.state, sender: resolve) else {
            Issue.record("o INÍCIO de remetente na janela de aviso não abriu")
            return
        }
        #expect(m.text.withText { $0 } == "oi" && m.signed)
    }

    @Test("controle do INÍCIO montado à mão — com uma `ek_inicial` válida, a Bia abre")
    func forgedStartControl() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact))
        let payload = try forgedStart(p, opening: p.opening(.compact, series: 1), ekInitial: ek)
        guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) else {
            Issue.record("o início montado à mão não abriu: o teste da ordem baixa ficaria verde pelo motivo errado")
            return
        }
        #expect(m.text.withText { $0 } == "forjado")
    }

    @Test("ek_inicial de ordem baixa no Compacto, assinada — `cannotOpenSession`, e o estado não muda (a abertura não é consumida)")
    func lowOrderEkInitial() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try forgedStart(p, opening: p.opening(.compact, series: 1), ekInitial: Data(count: 32))
        let before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("a privada da abertura não está no grupo — `cannotOpenSession`, e o estado não muda")
    func missingOpeningPrivate() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.compact, series: 1), state: &p.ana.state)
        p.bia.state.groups[0].openings.removeAll { $0.key.modeTag == 0x02 && $0.series == 1 }
        let before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("a mesma privada em dois grupos (estado corrompido) — `cannotOpenSession`, e o estado não muda: a abertura de um INÍCIO tem de ser exatamente uma (§19.16.11)")
    func duplicatedOpeningAcrossGroups() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.compact, series: 1), state: &p.ana.state)
        let shared = try #require(p.bia.state.groups[0].openings.first { $0.key.modeTag == 0x02 && $0.series == 1 })
        p.bia.state.groups.append(try IssuedInviteGroup(id: Data(repeating: 0x2B, count: 16), notAfter: 0, usedInviteID: Data(count: 16),
                                                        pairedContact: p.anaOnBia, openings: [shared]))
        let before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("o SBXS (kind 0x04) viaja no INÍCIO — aberto com o kind, assinado")
    func keyShareInStart() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let payload = try p.ana.cipher.start(body("chave", kind: .keyShare), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) else {
            Issue.record("não abriu")
            return
        }
        #expect(m.kind == .keyShare && m.signed)
    }

    @Test("não é sessão — base64url inválido, wire curto e rótulo fora da tabela dão `.notSession`, e o estado não muda")
    func notSession() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let before = p.bia.state
        for text in ["não é base64url!", Data(count: 11).base64URLEncodedString(), Data(repeating: 0x42, count: 64).base64URLEncodedString()] {
            guard case .notSession = try p.bia.cipher.open(EncryptedPayload(text: text), state: &p.bia.state, sender: resolve) else {
                Issue.record("abriu como sessão: \(text.prefix(16))")
                continue
            }
        }
        #expect(p.bia.state == before)
    }

    @Test("colisão plantada numa posição nova da janela do INÍCIO recebido (§19.5b-5) — `cannotOpenSession`, e o estado não muda: nenhuma sessão, a privada da abertura no grupo, a entrada do outro intacta; tirada a colisão, a mesma colagem abre")
    func collisionOnReceivedStart() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let opening = p.opening(.compact, series: 1)
        let payload = try p.ana.cipher.start(body("oi"), to: p.bia.bundle, contact: p.biaOnAna, opening: opening, state: &p.ana.state)
        // o aceite do contador 0 desliza a janela até a posição `receiveWindow`: é o rótulo dela que já está ocupado por outra sessão
        let labelEdge = SessionDerivation.openingLabel(publicKey: opening.key.rawRepresentation, counter: SessionDerivation.receiveWindow,
                                                       keyID: SessionPair.keyID(p.bia, .compact))
        let other = Data(repeating: 0x77, count: 16), otherContact = UUID()
        let planted = SessionLookupTable.plantedPosition(label: labelEdge, keyID: SessionPair.keyID(p.bia, .compact), session: other,
                                                         contact: otherContact, form: .chain, mode: .compact, round: 0, counter: 0,
                                                         series: 9)
        let clean = p.bia.state.table
        p.bia.state.table = clean.planting(planted)
        let before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before, "a recusa por colisão mudou o estado")
        #expect(p.bia.state.sessions.isEmpty && p.bia.state.groups[0].openings.count == 6)
        p.bia.state.table = clean
        #expect(try p.bia.open(payload, sender: resolve).text.withText { $0 } == "oi")
    }

    @Test("abertura de grupo ainda não pareado (derivada pela busca do estado, sem posição na tabela, §62) — o INÍCIO sai cannotOpenSession e o estado não muda")
    func unpairedOpeningIsNotOpened() throws {
        var p = try SessionPair.make()
        p.bia.state.groups[0].pairedContact = nil
        p.bia.state.table = SessionPair.keyedTable(p.bia)
        let payload = try p.ana.cipher.start(SessionPair.body("sem par"), to: p.bia.bundle, contact: p.biaOnAna,
                                             opening: p.opening(.classic, series: 1), state: &p.ana.state)
        #expect(try p.bia.lookup(payload) == .unpairedOpening(mode: .classic, series: 1, counter: 0,
                                                                keyID: SessionPair.keyID(p.bia, .classic)))
        let before = p.bia.state
        let resolve = p.resolver()
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    // ===== D2.3b: o INÍCIO em duas fases e o primeiro início numa abertura de grupo ainda não pareado (§19.11, §19.13, §19.15) =====

    /// A Bia com o grupo das seis aberturas ainda não pareado (o convite por texto, §19.13): a tabela só tem as chaves, e a busca deriva os rótulos (§62).
    private func unpaired(_ p: inout SessionPair) {
        p.bia.state.groups[0].pairedContact = nil
        p.bia.state.table = SessionPair.keyedTable(p.bia)
    }

    private func sender(_ bundle: KeyBundle) -> SessionSender {
        SessionSender(bundle: bundle, fixedRoot: bundle.identityRoot)
    }

    @Test("INÍCIO em duas fases — o commitStart grava a sessão e a janela do passo e devolve o wire do prepareStart, que a Bia abre; com um rótulo da janela já ocupado, recusa cannotOpenSession sem mudar o estado")
    func startInTwoPhases() throws {
        var p = try SessionPair.make()
        var prepared = try p.ana.cipher.prepareStart(body("duas fases"), to: p.bia.bundle, contact: p.biaOnAna,
                                                     opening: p.opening(.compact, series: 1))
        defer { prepared.scrub() }
        #expect(prepared.contact == p.biaOnAna && prepared.mode == .compact && prepared.series == 1)
        let labelKey = prepared.root.nextRoundLabelKey()
        let windowLabel = SessionDerivation.roundLabel(lk: labelKey, counter: 0, keyID: SessionPair.keyID(p.ana, .compact))
        var occupied = p.ana.state
        try occupied.table.registerRoundWindow(labelKey: labelKey, round: 1, session: Data(repeating: 0x0C, count: 16),
                                               contact: p.biaOnAna, mode: .compact, series: 9, now: SessionPair.now)
        let before = occupied
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.ana.cipher.commitStart(&prepared, state: &occupied) }
        #expect(occupied == before, "a colisão mudou o estado")
        let payload = try p.ana.cipher.commitStart(&prepared, state: &p.ana.state)
        #expect(payload == prepared.payload)
        #expect(p.ana.state.sessions.count == 1)
        let s = try #require(p.ana.state.sessions.first)
        #expect(s.contact == p.biaOnAna && s.mode == .compact && s.series == 1 && s.initiatedByMe && s.sessionID == prepared.root.sessionID)
        #expect(p.ana.state.table.find(windowLabel) == .hit(.init(session: prepared.root.sessionID, contact: p.biaOnAna, form: .round,
                                                                  mode: .compact, round: 1, counter: 0, series: 1,
                                                                  keyID: SessionPair.keyID(p.ana, .compact))))
        let m = try p.bia.open(payload, sender: p.resolver())
        #expect(m.text.withText { $0 } == "duas fases" && m.signed && m.sessionID == prepared.root.sessionID)
    }

    @Test("INÍCIO em abertura de grupo não pareado — entre os candidatos vale o que assina: a mensagem sai do contato dele; o grupo e as entradas passam a ser dele; a abertura é consumida, a de série menor aposentada, e a série dele sobe; a mesma colagem dá já lida")
    func unpairedStartPairsBySignature() throws {
        var p = try SessionPair.make()
        unpaired(&p)
        let carla = try InMemoryKeyStore().generateIdentity(name: "Carla", hardwareMode: .software)
        let candidates: [(contact: UUID, sender: SessionSender)] = [(UUID(), sender(carla)), (p.anaOnBia, sender(p.ana.bundle))]
        let payload = try p.ana.cipher.start(body("sem par"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.quantum, series: 2),
                                             state: &p.ana.state)
        guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { candidates }) else {
            Issue.record("o início não abriu"); return
        }
        #expect(m.text.withText { $0 } == "sem par" && m.contact == p.anaOnBia && m.mode == .quantum && m.signed && m.kind == .attachment)
        #expect(p.bia.state.groups.count == 1 && p.bia.state.groups[0].pairedContact == p.anaOnBia)
        #expect(!p.bia.state.groups[0].openings.contains { $0.key.modeTag == 0x03 }, "a consumida ou a de série menor ficou no grupo")
        let classic1 = SessionDerivation.openingLabel(publicKey: p.opening(.classic, series: 1).key.rawRepresentation, counter: 0,
                                                     keyID: SessionPair.keyID(p.bia, .classic))
        #expect(p.bia.state.table.find(classic1) == .hit(.init(session: Data(count: 16), contact: p.anaOnBia, form: .opening, mode: .classic,
                                                               round: 0, counter: 0, series: 1,
                                                               keyID: SessionPair.keyID(p.bia, .classic))))
        #expect(p.bia.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: p.anaOnBia, mode: .quantum)] == 2)
        let s = try #require(p.bia.state.sessions.first)
        #expect(p.bia.state.sessions.count == 1 && s.contact == p.anaOnBia && s.sessionID == m.sessionID && !s.initiatedByMe && s.series == 2)
        #expect(throws: SessionCipherError.alreadyRead) {
            _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { candidates })
        }
    }

    @Test("INÍCIO em abertura de grupo não pareado — nenhum candidato assina: cannotOpenSession, e nada muda (a abertura não se gasta); com o remetente entre os candidatos, a mesma colagem abre")
    func unpairedStartWithoutSigner() throws {
        var p = try SessionPair.make()
        unpaired(&p)
        let carla = try InMemoryKeyStore().generateIdentity(name: "Carla", hardwareMode: .software)
        let carlaOnBia = UUID()
        let payload = try p.ana.cipher.start(body("quem"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                             state: &p.ana.state)
        let before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) {
            _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { [(carlaOnBia, sender(carla))] })
        }
        #expect(p.bia.state == before, "a recusa mudou o estado")
        let both: [(contact: UUID, sender: SessionSender)] = [(carlaOnBia, sender(carla)), (p.anaOnBia, sender(p.ana.bundle))]
        guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { both }) else {
            Issue.record("o início não abriu com o remetente entre os candidatos"); return
        }
        #expect(m.contact == p.anaOnBia && m.text.withText { $0 } == "quem")
    }

    @Test("INÍCIO em abertura de grupo não pareado — o rótulo de outra abertura do grupo já ocupado na tabela (colisão do pareamento, 62.4): cannotOpenSession (nunca o labelCollision cru), e nada muda")
    func unpairedStartPairingCollision() throws {
        var p = try SessionPair.make()
        unpaired(&p)
        // a abertura de série 2 do grupo (que o pareamento registraria) já ocupa a tabela, por outro contato; o INÍCIO vem na de série 1
        p.bia.state.table.registerOpening(contact: UUID(), mode: .classic, publicKey: p.opening(.classic, series: 2).key.rawRepresentation,
                                          series: 9, now: SessionPair.now)
        let payload = try p.ana.cipher.start(body("colide"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.classic, series: 1),
                                             state: &p.ana.state)
        let before = p.bia.state
        let candidates: [(contact: UUID, sender: SessionSender)] = [(p.anaOnBia, sender(p.ana.bundle))]
        #expect(throws: SessionCipherError.cannotOpenSession) {
            _ = try p.bia.cipher.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { candidates })
        }
        #expect(p.bia.state == before, "a colisão do pareamento mudou o estado")
    }

    @Test("INÍCIO na abertura de um convite novo, com o contato já pareado por um antigo — a série consumida da época velha zera: o início de série 1 abre, o grupo velho sai e a sessão nova substitui a anterior do mesmo lado")
    func unpairedStartNewEpochResetsSeries() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let old = try p.ana.cipher.start(body("velha"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.classic, series: 2),
                                         state: &p.ana.state)
        let oldMessage = try p.bia.open(old, sender: resolve)
        #expect(p.bia.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: p.anaOnBia, mode: .classic)] == 2)
        let oldGroup = p.bia.state.groups[0].id
        let six = try PendingOpening.invite()
        let newID = Data(repeating: 0x2B, count: 16)
        try p.bia.state.addInviteGroup(id: newID, notAfter: 1_800_000_000 + 30 * 86_400, usedInviteID: Invite.noUsedInviteID, openings: six,
                                       pairedWith: nil, now: SessionPair.now)
        let payload = try p.ana.cipher.start(body("nova"), to: p.bia.bundle, contact: p.biaOnAna, opening: six[0].inviteOpening,
                                             state: &p.ana.state)
        let candidates: [(contact: UUID, sender: SessionSender)] = [(p.anaOnBia, sender(p.ana.bundle))]
        guard case .message(let m) = try p.bia.cipher.open(payload, state: &p.bia.state, sender: resolve, candidates: { candidates }) else {
            Issue.record("o início da época nova não abriu"); return
        }
        #expect(m.text.withText { $0 } == "nova" && m.contact == p.anaOnBia && m.mode == .classic)
        #expect(p.bia.state.table.consumedSeries[SessionLookupTable.SeriesKey(contact: p.anaOnBia, mode: .classic)] == 1,
                "a série da época velha não zerou")
        #expect(!p.bia.state.groups.contains { $0.id == oldGroup }, "o grupo da época velha ficou")
        #expect(p.bia.state.groups.first { $0.id == newID }?.pairedContact == p.anaOnBia)
        let responders = p.bia.state.sessions.filter { $0.contact == p.anaOnBia && $0.mode == .classic && !$0.initiatedByMe }
        #expect(responders.map(\.sessionID) == [m.sessionID], "a sessão nova não substituiu a anterior do mesmo lado")
        #expect(oldMessage.sessionID != m.sessionID)
    }

    @Test("INÍCIO em abertura de grupo não pareado com o certificado do remetente vencido — a assinatura escolhe o remetente, e a cadeia dele recusa com expiredSenderCertificate, sem mudar nada")
    func unpairedStartExpiredSigner() throws {
        var p = try SessionPair.make()
        unpaired(&p)
        let payload = try p.ana.cipher.start(body("tarde"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.classic, series: 1),
                                             state: &p.ana.state)
        let late = SessionCipher(keyStore: p.bia.store, myBundle: p.bia.bundle, clock: { Date(timeIntervalSince1970: 1_830_000_000) })
        let candidates: [(contact: UUID, sender: SessionSender)] = [(p.anaOnBia, sender(p.ana.bundle))]
        let before = p.bia.state
        #expect(throws: SessionCipherError.expiredSenderCertificate) {
            _ = try late.open(payload, state: &p.bia.state, sender: { _ in nil }, candidates: { candidates })
        }
        #expect(p.bia.state == before, "a recusa mudou o estado")
    }

    @Test("PreparedStart.scrub — zera a raiz, a cadeia A→B e a assinatura do início do preparado nos buffers em que moram: o INÍCIO que a fachada não compromete não deixa segredo")
    func preparedStartScrub() throws {
        let p = try SessionPair.make()
        var prepared = try p.ana.cipher.prepareStart(body("descartado"), to: p.bia.bundle, contact: p.biaOnAna,
                                                     opening: p.opening(.classic, series: 1))
        let rkBuffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        let ckBuffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        let sigBuffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 64, alignment: 1)
        defer { rkBuffer.deallocate(); ckBuffer.deallocate(); sigBuffer.deallocate() }
        #expect(prepared.start.signature.count == 64 && prepared.start.signature.contains { $0 != 0 })
        prepared.start.signature.withUnsafeBytes { sigBuffer.copyMemory(from: $0) }
        prepared.start = StoredSession.StartPending(enc: prepared.start.enc, ekInitial: prepared.start.ekInitial,
                                                    signature: Data(bytesNoCopy: sigBuffer.baseAddress!, count: 64, deallocator: .none),
                                                    signedBodyHash: nil)
        prepared.root.rk.withUnsafeBytes { rkBuffer.copyMemory(from: $0) }
        prepared.aToB.ck.withUnsafeBytes { ckBuffer.copyMemory(from: $0) }
        prepared.root = SessionRoot(rk: Data(bytesNoCopy: rkBuffer.baseAddress!, count: 32, deallocator: .none),
                                    sessionID: prepared.root.sessionID, round: prepared.root.round)
        let chain = prepared.aToB
        prepared.aToB = SessionChain(direction: chain.direction, round: chain.round,
                                     ck: Data(bytesNoCopy: ckBuffer.baseAddress!, count: 32, deallocator: .none),
                                     counter: chain.counter, sessionID: chain.sessionID)
        #expect(rkBuffer.contains { $0 != 0 } && ckBuffer.contains { $0 != 0 })
        prepared.scrub()
        #expect(rkBuffer.allSatisfy { $0 == 0 }, "a raiz do preparado sobreviveu no buffer em que morava")
        #expect(ckBuffer.allSatisfy { $0 == 0 }, "a cadeia do preparado sobreviveu no buffer em que morava")
        #expect(sigBuffer.allSatisfy { $0 == 0 }, "a assinatura do início sobreviveu no buffer em que morava")
    }
}
