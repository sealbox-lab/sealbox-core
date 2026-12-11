import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco C7d — as mensagens de uma sessão viva pelo cifrador (criptografia.md §19.16.2, §19.16.4, §19.16.5, §19.16.6, §19.17.1), com
/// KEM real nos três modos: depois do INÍCIO, a Bia responde com o passo, e os passos alternam. Na rodada 0 toda mensagem é INÍCIO
/// repetido; da rodada 1 em diante, RODADA — a forma CADEIA não é mais emitida, e a recepção dela continua aceita nas épocas que a
/// registram. A rodada da entrada diz o caminho (recepção atual, anterior ou o passo que espero); a janela cobre sem buraco (F6);
/// toda recusa deixa o estado igual; o compromisso zera o que substitui.
@Suite("SessionCipher — CADEIA e RODADA (C7d, §19.16)")
struct SessionCipherChainTests {
    /// O corpo interno de uma mensagem para `to` (a camada de fora aberta com a chave estática dela, §19.18.1).
    private func envelope(_ payload: EncryptedPayload, _ form: SessionForm, _ mode: CryptoMode, to party: SessionPair.Party) throws
        -> SessionEnvelope {
        try party.innerEnvelope(payload, as: form, mode: mode)
    }

    /// A próxima posição do envio da Bia (Clássico, sem padding) na forma CADEIA, montada pela derivação — o rótulo e a MK da cadeia
    /// de envio dela, na rodada 1 —, com o kind escolhido pelo teste. O cifrador não emite mais CADEIA (§19.17.1) e nunca mandaria um
    /// SBXS fora do início; a recepção de CADEIA continua no código, e é ela que este wire exercita.
    /// `firstByte` troca o byte de kind do corpo antes de selar (§61 K4): o corpo de sessão com um kind que não é o dele.
    private func forgedChain(_ p: SessionPair, _ sid: Data, kind: SessionBodyKind, firstByte: UInt8? = nil) throws -> EncryptedPayload {
        var chain = try #require(p.bia.state.sessions.first?.send?.chain)
        #expect(chain.round == 1, "a CADEIA montada à mão é da época do passo 1 da Bia")
        let label = chain.label(form: .chain, keyID: SessionPair.keyID(p.ana, .classic))
        let mk = chain.advance(sessionID: sid)
        let filler = Data([0x00, 0x00])
        let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                                           ekInitial: nil, ciphertext: Data()))
        var plaintext = SessionBodyCodec.encode(SessionPair.body("forjada", kind: kind))
        if let firstByte { plaintext[0] = firstByte }
        let ct = try #require(try AES.GCM.seal(plaintext, using: SymmetricKey(data: mk), authenticating: aad).combined)
        let wire = try StartForge.sealed(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                                         ekInitial: nil, ciphertext: ct), mode: .classic, recipient: p.ana.bundle)
        return EncryptedPayload(text: wire.base64URLEncodedString())
    }

    @Test("ida e volta alternada nos três modos — cada resposta dá um passo, os dois lados abrem, e as rodadas e as raízes batem")
    func alternatingRoundTrip() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let sid = try p.start(mode)
            for i in 1...4 {
                if i % 2 == 1 {
                    let w = try p.bia.send("b\(i)", sid)
                    let got = try p.ana.text(w)
                    #expect(got == "b\(i)", "\(mode), passo \(i)")
                } else {
                    let w = try p.ana.send("a\(i)", sid)
                    let got = try p.bia.text(w)
                    #expect(got == "a\(i)", "\(mode), passo \(i)")
                }
            }
            let a = try #require(p.ana.state.sessions.first), b = try #require(p.bia.state.sessions.first)
            #expect(a.root.round == 4 && b.root.round == 4, "\(mode)")
            #expect(a.root.rk == b.root.rk, "\(mode): as raízes divergiram")
        }
    }

    @Test("rajada da Ana antes do primeiro passo da Bia — INÍCIO repetido na rodada 0, contadores 1…5, e a Bia abre todas em ordem")
    func burstOnRoundZero() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        var wires: [EncryptedPayload] = []
        for i in 1...5 { wires.append(try p.ana.send("a\(i)", sid)) }
        guard case .hit(let hit) = try p.bia.lookup(wires[0]) else {
            Issue.record("a posição 1 da rodada 0 não está na tabela da Bia")
            return
        }
        #expect(hit.form == .opening && hit.session == sid && hit.round == 0 && hit.counter == 1)
        for (i, w) in wires.enumerated() {
            let got = try p.bia.text(w)
            #expect(got == "a\(i + 1)")
        }
        let b = try #require(p.bia.state.sessions.first)
        #expect(b.recv?.chain.counter == 6 && b.recv?.chain.round == 0 && b.skipped.isEmpty && b.previousReceiveRound == nil)
    }

    @Test("E2 — enquanto o passo não é reconhecido, toda mensagem da época é RODADA com o mesmo enc e a mesma ek_nova; reconhecido, a próxima já é o passo seguinte")
    func e2RepeatsStep() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let w1 = try p.bia.send("1", sid)
        let w2 = try p.bia.send("2", sid)
        let e1 = try envelope(w1, .round, .classic, to: p.ana), e2 = try envelope(w2, .round, .classic, to: p.ana)
        #expect(e1.enc == e2.enc && e1.ekNew == e2.ekNew && e1.label != e2.label)
        let b = try #require(p.bia.state.sessions.first)
        #expect(b.send?.chain.round == 1 && b.send?.chain.counter == 2 && b.send?.acknowledged == false && b.pending?.enc == e1.enc)
        _ = try p.ana.text(w1)
        _ = try p.ana.text(w2)
        let w3 = try p.ana.send("3", sid)
        _ = try p.bia.text(w3)
        let acked = try #require(p.bia.state.sessions.first)
        #expect(acked.send?.acknowledged == true && acked.pending == nil && acked.ekOwed != nil && acked.dk == nil)
        let w4 = try p.bia.send("4", sid)
        #expect(try envelope(w4, .round, .classic, to: p.ana).enc != e1.enc)
        #expect(p.bia.state.sessions.first?.send?.chain.round == 3)
    }

    @Test("fora de ordem na janela — a mensagem 3 da rodada 0 antes da 1 e da 2: as duas abrem pelas skipped keys, e a 1 colada de novo dá `alreadyRead` sem mudar o estado")
    func outOfOrderInWindow() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.quantum)
        var w: [EncryptedPayload] = []
        for i in 1...3 { w.append(try p.ana.send("\(i)", sid)) }
        let third = try p.bia.text(w[2])
        #expect(third == "3")
        let b = try #require(p.bia.state.sessions.first)
        #expect(b.skipped.map(\.counter) == [1, 2] && b.recv?.chain.counter == 4)
        let first = try p.bia.text(w[0])
        let second = try p.bia.text(w[1])
        #expect(first == "1" && second == "2")
        #expect(p.bia.state.sessions.first?.skipped.isEmpty == true)
        let before = p.bia.state
        #expect(throws: SessionCipherError.alreadyRead) { _ = try p.bia.cipher.open(w[0], state: &p.bia.state, sender: { _ in nil }) }
        #expect(p.bia.state == before)
    }

    @Test("RODADA perdida e atrasada — a primeira do passo não chega, a segunda funda a época, e a primeira abre quando chega")
    func lostAndLateRound() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let first = try p.bia.send("1", sid)
        let second = try p.bia.send("2", sid)
        let got2 = try p.ana.text(second)
        #expect(got2 == "2")
        let a = try #require(p.ana.state.sessions.first)
        #expect(a.recv?.chain.round == 1 && a.recv?.chain.counter == 2 && a.skipped.map(\.counter) == [0]
                && a.send?.acknowledged == true)
        let got1 = try p.ana.text(first)
        #expect(got1 == "1")
        #expect(p.ana.state.sessions.first?.skipped.isEmpty == true)
    }

    @Test("recepção anterior depois do passo do outro — a mensagem 1 da Ana, rodada 0, chega à Bia depois do passo 2: as posições não lidas viraram skipped keys, e ela abre")
    func previousAfterPeerStep() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let late = try p.ana.send("tardia", sid)
        let step1 = try p.bia.send("b", sid)
        _ = try p.ana.text(step1)
        let step2 = try p.ana.send("a", sid)
        _ = try p.bia.text(step2)
        let b = try #require(p.bia.state.sessions.first)
        #expect(b.previousReceiveRound == 0 && b.recv?.chain.round == 2)
        // as não lidas vão do contador 1 até a borda (`receiveWindow`), dentro do orçamento da rodada (`maxSkippedPerRound`)
        let kept = UInt32(min(Int(SessionDerivation.receiveWindow), StoredSession.maxSkippedPerRound))
        #expect(b.skipped.filter { $0.round == 0 }.map(\.counter) == Array(UInt32(1)...kept))
        let got = try p.bia.text(late)
        #expect(got == "tardia")
        #expect(p.bia.state.sessions.first?.skipped.filter { $0.round == 0 }.map(\.counter) == Array(UInt32(2)...kept))
    }

    @Test("enc adulterado na RODADA do passo — `tampered`, e o estado não muda; a original abre")
    func tamperedEncRefused() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let w = try p.bia.send("b", sid)
        // o 1º byte do corpo interno da RODADA é o do enc (§19.18.1)
        let tampered = try p.ana.resealed(w, mode: .compact) { $0[0] ^= 0x01 }
        let before = p.ana.state
        // o encE adulterado derruba a camada de fora: a mensagem cai no regime de época, e o estado não muda
        var outerBad = try #require(Data(base64URLEncoded: w.text))
        outerBad[14] ^= 0x01
        guard case .notSession = try p.ana.cipher.open(EncryptedPayload(text: outerBad.base64URLEncodedString()), state: &p.ana.state,
                                                       sender: { _ in nil }) else {
            Issue.record("a camada de fora adulterada não caiu no regime de época"); return
        }
        #expect(p.ana.state == before)
        #expect(throws: SessionCipherError.tampered) { _ = try p.ana.cipher.open(tampered, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before)
        let got = try p.ana.text(w)
        #expect(got == "b")
    }

    @Test("a mesma RODADA colada de novo — `alreadyRead`, e o estado não muda")
    func duplicateRound() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.quantum)
        let w = try p.bia.send("r", sid)
        _ = try p.ana.text(w)
        let before = p.ana.state
        #expect(throws: SessionCipherError.alreadyRead) { _ = try p.ana.cipher.open(w, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before)
    }

    @Test("o SBXS (kind 0x04) fora do início — o envio recusa (`keyShareNeedsOpening`), na rodada 0 e depois do passo; numa CADEIA montada à mão, a recepção recusa (`keyShareOutsideOpening`) sem mudar o estado, e o controle com anexo abre")
    func keyShareOutsideStart() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let anaBefore = p.ana.state
        #expect(throws: SessionCipherError.keyShareNeedsOpening) {
            _ = try p.ana.cipher.send(SessionPair.body("k", kind: .keyShare), session: sid, recipient: p.bia.bundle, state: &p.ana.state)
        }
        #expect(p.ana.state == anaBefore)
        let step = try p.bia.send("b", sid)
        _ = try p.ana.text(step)   // a Ana funda a recepção da rodada 1, com a janela de CADEIA dela
        let biaBefore = p.bia.state
        #expect(throws: SessionCipherError.keyShareNeedsOpening) {
            _ = try p.bia.cipher.send(SessionPair.body("k", kind: .keyShare), session: sid, recipient: p.ana.bundle, state: &p.bia.state)
        }
        #expect(p.bia.state == biaBefore)
        let share = try forgedChain(p, sid, kind: .keyShare)
        let before = p.ana.state
        #expect(throws: SessionCipherError.keyShareOutsideOpening) { _ = try p.ana.cipher.open(share, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before)
        let control = try forgedChain(p, sid, kind: .attachment)
        let got = try p.ana.text(control)
        #expect(got == "forjada", "a CADEIA montada à mão não abriu: a recusa acima seria pelo motivo errado")
    }

    @Test("§61 K4 — o kind 0x05 (o do texto permitido do regime de época) num corpo de sessão selado na posição certa da CADEIA é recusado (malformedBody ⇒ malformedPayload na fachada) e o estado da Ana fica igual; o controle com o 0x06 abre e traz a política. Regressão declarada, sem mutante (61.7)")
    func durableTextKindInChainIsRefusedWithoutConsuming() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        let step = try p.bia.send("b", sid)
        _ = try p.ana.text(step)   // a Ana funda a recepção da rodada 1, com a janela de CADEIA dela
        let before = p.ana.state
        let foreign = try forgedChain(p, sid, kind: .attachment, firstByte: 0x05)
        #expect(throws: SessionCipherError.malformedBody) { _ = try p.ana.cipher.open(foreign, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before, "a recusa do kind do outro codec consumiu a posição")
        let control = try forgedChain(p, sid, kind: .attachment, firstByte: 0x06)
        let got = try p.ana.open(control)
        #expect(got.text.withText { $0 } == "forjada" && got.copy == .allowed, "a CADEIA montada à mão não abriu: a recusa acima seria pelo motivo errado")
    }

    @Test("F6 na fundação — a RODADA de contador 3 funda a época: 0, 1 e 2 abrem pelas skipped keys e a de contador 3 + `receiveWindow` é achada; noutra época, a de contador `receiveWindow` − 1 (a ponta da janela do passo) funda e a de 2 × `receiveWindow` − 1 é achada")
    func foundationOutOfOrder() throws {
        let window = Int(SessionDerivation.receiveWindow), edge = window - 1
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        var bia: [EncryptedPayload] = []
        for i in 0...(3 + window) { bia.append(try p.bia.send("b\(i)", sid)) }
        for i in [3, 0, 1, 2, 3 + window] {
            let got = try p.ana.text(bia[i])
            #expect(got == "b\(i)")
        }
        var ana: [EncryptedPayload] = []
        for i in 0...(edge + window) { ana.append(try p.ana.send("a\(i)", sid)) }
        for i in [edge] + Array(0..<edge) + [edge + window] {
            let got = try p.bia.text(ana[i])
            #expect(got == "a\(i)")
        }
    }

    @Test("F6 numa época viva — depois da RODADA 0, a 5 primeiro e depois as 8…12: todas achadas, sem buraco no domínio de RODADA")
    func slideInLiveEpoch() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.classic)
        var w: [EncryptedPayload] = []
        for i in 0...12 { w.append(try p.bia.send("b\(i)", sid)) }
        for i in [0, 5, 8, 9, 10, 11, 12] {
            let got = try p.ana.text(w[i])
            #expect(got == "b\(i)")
        }
        #expect(p.ana.state.sessions.first?.skipped.map(\.counter) == [1, 2, 3, 4, 6, 7])
    }

    @Test("regra de compromisso na memória — o CK da recepção mora num buffer do teste: a recusa não o toca, e o aceite o zera ali")
    func memoryCommitRule() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let w = try p.ana.send("ok", sid)
        let tampered = try p.bia.resealed(w, mode: .compact) { $0[$0.endIndex - 1] ^= 0x01 }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        let chain = try #require(p.bia.state.sessions.first?.recv?.chain)
        chain.ck.withUnsafeBytes { buffer.copyMemory(from: $0) }
        p.bia.state.sessions[0].recv?.chain = SessionChain(direction: chain.direction, round: chain.round,
                                                           ck: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                                                           counter: chain.counter, sessionID: chain.sessionID)
        #expect(throws: SessionCipherError.tampered) { _ = try p.bia.cipher.open(tampered, state: &p.bia.state, sender: { _ in nil }) }
        #expect(buffer.contains { $0 != 0 }, "a recusa tocou o CK do estado")
        let got = try p.bia.text(w)
        #expect(got == "ok")
        #expect(buffer.allSatisfy { $0 == 0 }, "o CK velho da recepção sobreviveu ao aceite no buffer em que morava")
    }

    @Test("os anexos e os campos da mensagem no primeiro INÍCIO, no INÍCIO repetido e em RODADA — a abertura reposta e o cert_object viajam nos três; contato, modo, sessão e kind vêm do acerto; só o primeiro INÍCIO aceito sai assinado")
    func attachmentsAndFieldsOnEveryForm() throws {
        var p = try SessionPair.make()
        let reposted = Data([0x00, 0x00, 0x00, 0x02]) + Data(repeating: 0xAB, count: 33)
        let cert = Data("cert".utf8)
        let body = SessionBody(kind: .attachment, copy: .blocked, text: Data("anexos".utf8), repostedOpening: reposted, certObject: cert)
        let start = try p.ana.cipher.start(body, to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.classic, series: 1),
                                           state: &p.ana.state)
        let resolve = p.resolver()
        let fromStart = try p.bia.open(start, sender: resolve)
        #expect(fromStart.text.withText { $0 } == "anexos" && fromStart.repostedOpening == reposted && fromStart.certObject == cert)
        #expect(fromStart.kind == .attachment && fromStart.signed && fromStart.contact == p.anaOnBia && fromStart.mode == .classic)
        let sid = fromStart.sessionID
        let chain = try p.ana.cipher.send(body, session: sid, recipient: p.bia.bundle, state: &p.ana.state)
        let fromAna = try p.bia.open(chain)
        #expect(fromAna.text.withText { $0 } == "anexos" && fromAna.repostedOpening == reposted && fromAna.certObject == cert)
        #expect(fromAna.kind == .attachment && !fromAna.signed && fromAna.contact == p.anaOnBia && fromAna.mode == .classic
                && fromAna.sessionID == sid)
        let round = try p.bia.cipher.send(body, session: sid, recipient: p.ana.bundle, state: &p.bia.state)
        let fromBia = try p.ana.open(round)
        #expect(fromBia.repostedOpening == reposted && fromBia.certObject == cert)
        #expect(!fromBia.signed && fromBia.contact == p.biaOnAna && fromBia.mode == .classic && fromBia.sessionID == sid)
    }

    @Test("ek_nova de ordem baixa no passo recebido (Compacto) — a operação de prova recusa com cannotOpenSession e o estado não muda; o controle com ek_nova válida abre")
    func lowOrderEkNewOnStep() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        // o passo da Bia, montado à mão pela derivação: só a ek_nova é escolhida pelo teste — o cifrador nunca publicaria uma inválida
        let bia = try #require(p.bia.state.sessions.first)
        let kem = try SessionKEM.encapsulate(to: try SessionKEM.ratchetPublicKey(try #require(bia.ekOwed), mode: .compact))
        var root = bia.root
        let step = root.step(sharedSecret: kem.ss)
        let label = SessionDerivation.roundLabel(lk: step.labelKey, counter: 0, keyID: SessionPair.keyID(p.ana, .compact))
        func forgedStep(ekNew: Data) throws -> EncryptedPayload {
            var chain = step.chain
            let mk = chain.advance(sessionID: sid)
            let filler = Data([0x00, 0x00])
            let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: ekNew, enc: kem.enc,
                                                               ekInitial: nil, ciphertext: Data()))
            let ct = try #require(try AES.GCM.seal(SessionBodyCodec.encode(SessionPair.body("forjado")), using: SymmetricKey(data: mk),
                                                   authenticating: aad).combined)
            let wire = try StartForge.sealed(try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: ekNew,
                                                             enc: kem.enc, ekInitial: nil, ciphertext: ct),
                                             mode: .compact, recipient: p.ana.bundle)
            return EncryptedPayload(text: wire.base64URLEncodedString())
        }
        let bad = try forgedStep(ekNew: Data(count: 32))
        let before = p.ana.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.ana.cipher.open(bad, state: &p.ana.state, sender: { _ in nil }) }
        #expect(p.ana.state == before)
        let good = try forgedStep(ekNew: SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact)))
        let got = try p.ana.text(good)
        #expect(got == "forjado", "o passo montado à mão não abriu: a recusa acima seria pelo motivo errado")
    }

    @Test("últimaAceita — as três recepções gravam o instante do relógio do cifrador: o passo (a 2 primeiro), a viva (a 3) e a skipped key (a 1)")
    func lastAcceptedFollowsClock() throws {
        var p = try SessionPair.make()
        let sid = try p.start(.compact)
        let s1 = try p.bia.send("1", sid)
        let s2 = try p.bia.send("2", sid)
        let s3 = try p.bia.send("3", sid)
        func at(_ t: TimeInterval) -> SessionCipher {
            SessionCipher(keyStore: p.ana.store, myBundle: p.ana.bundle, clock: { Date(timeIntervalSince1970: t) })
        }
        _ = try at(1_800_000_500).open(s2, state: &p.ana.state, sender: { _ in nil })   // funda a época: o passo
        #expect(p.ana.state.sessions.first?.lastAccepted == 1_800_000_500)
        _ = try at(1_800_000_900).open(s3, state: &p.ana.state, sender: { _ in nil })   // contador igual ao da cadeia: a viva
        #expect(p.ana.state.sessions.first?.lastAccepted == 1_800_000_900)
        _ = try at(1_800_001_300).open(s1, state: &p.ana.state, sender: { _ in nil })   // abaixo do contador: a skipped key
        #expect(p.ana.state.sessions.first?.lastAccepted == 1_800_001_300)
        #expect(p.ana.state.sessions.first?.skipped.isEmpty == true, "a 1 não passou pela skipped key")
    }

    @Test("duas sessões no mesmo estado (Clássico e Compacto) — cada acerto abre na sessão dele, nas duas pontas")
    func twoSessionsRoutedByHit() throws {
        var p = try SessionPair.make()
        let classic = try p.start(.classic)
        let compact = try p.start(.compact)
        #expect(p.bia.state.sessions.count == 2 && p.ana.state.sessions.count == 2)
        let c = try p.ana.send("c", classic)
        let k = try p.ana.send("k", compact)
        let mk = try p.bia.open(k)
        let mc = try p.bia.open(c)
        #expect(mk.text.withText { $0 } == "k" && mk.sessionID == compact && mk.mode == .compact)
        #expect(mc.text.withText { $0 } == "c" && mc.sessionID == classic && mc.mode == .classic)
        let rk = try p.bia.send("rk", compact)
        let rc = try p.bia.send("rc", classic)
        let gotC = try p.ana.text(rc)
        let gotK = try p.ana.text(rk)
        #expect(gotC == "rc" && gotK == "rk")
    }

    @Test("o SBXS numa CADEIA ou RODADA é recusado ANTES de qualquer cópia: a chave compartilhada nunca sai do plaintext fora do início (§19.7) — nenhum buffer pedido; o corpo de sessão comum decodifica e copia os três campos (G4, área 1, rodada 8)")
    func keyShareOutsideStartCopiesNothing() throws {
        let share = SessionBodyCodec.encode(SessionBody(kind: .keyShare, copy: .blocked, text: Data(repeating: 0x5C, count: 48), repostedOpening: nil,
                                                        certObject: nil))
        let buffers = TestOwnedBuffers()
        var refused = share
        #expect(throws: SessionCipherError.keyShareOutsideOpening) {
            _ = try SessionCipher.chainBody(from: &refused, mode: .compact, buffers: buffers.make)
        }
        #expect(buffers.count == 0, "a chave compartilhada foi copiada antes da recusa")
        let common = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data("oi".utf8), repostedOpening: nil, certObject: nil))
        let okBuffers = TestOwnedBuffers()
        var accepted = common
        var body = try SessionCipher.chainBody(from: &accepted, mode: .compact, buffers: okBuffers.make)
        #expect(body.kind == .attachment && body.text == Data("oi".utf8) && okBuffers.count == 3)
        body.scrub()
    }
}
