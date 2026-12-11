import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O início autossuficiente (criptografia.md §19.17): enquanto o início não é reconhecido, TODA mensagem da rodada 0 é INÍCIO — o
/// mesmo `enc`, a mesma `ek_inicial` e a mesma assinatura, cada uma no seu contador —, e qualquer uma das `openingWindow` primeiras pode ser a
/// primeira aberta. A primeira aceita decapsula, abre e só então confere a assinatura; as seguintes abrem pela cadeia, sem
/// decapsular nem reconferir. O que se mediu no aparelho em 17/09 (dez mensagens sem abrir a primeira: nenhuma abria) é o primeiro teste.
@Suite("SessionCipher — o início que se repete (§19.17)")
struct SessionCipherRepeatedStartTests {
    /// O peek pelo corpo interno (§19.18.6), no lado da Bia: as fases A e B, e o `peekStartCertObject` sobre o corpo aberto.
    private func peek(_ p: SessionPair, _ payload: EncryptedPayload) throws -> Data? {
        guard case .found(let found) = SessionCipher.locate(payload, state: p.bia.state),
              var inner = try SessionCipher.openOuter(found, with: try p.bia.cipher.staticDecryptor(found)) else { return nil }
        defer { inner.scrub() }
        return p.bia.cipher.peekStartCertObject(inner, state: p.bia.state)
    }

    /// A Ana começa no modo contra a abertura de série 1 da Bia e manda `count` mensagens sem resposta: "m0" … "m(count−1)".
    private func burst(_ p: inout SessionPair, _ mode: CryptoMode, count: Int) throws -> (sid: Data, wires: [EncryptedPayload]) {
        var wires = [try p.ana.cipher.start(SessionPair.body("m0"), to: p.bia.bundle, contact: p.biaOnAna,
                                            opening: p.opening(mode, series: 1), state: &p.ana.state)]
        let sid = try #require(p.ana.state.sessions.first).sessionID
        for i in 1..<count { wires.append(try p.ana.send("m\(i)", sid)) }
        return (sid, wires)
    }

    @Test("o cenário medido em 17/09, na janela de hoje — `openingWindow` + 2 mensagens seguidas e nenhuma aberta: QUALQUER uma das `openingWindow` primeiras abre primeiro, assinada; as outras abrem depois, em qualquer ordem, pela cadeia; fica UMA sessão e UMA abertura gasta (Compacto, todas as `openingWindow`)")
    func anyOfTheFirstEightOpensFirst() throws {
        let opening = Int(SessionDerivation.openingWindow), window = Int(SessionDerivation.receiveWindow), count = opening + 2
        for first in 0..<opening {
            var p = try SessionPair.make()
            let resolve = p.resolver()
            let (sid, wires) = try burst(&p, .compact, count: count)
            let opened = try p.bia.open(wires[first], sender: resolve)
            #expect(opened.text.withText { $0 } == "m\(first)" && opened.signed && opened.sessionID == sid, "primeira = \(first)")
            #expect(opened.contact == p.anaOnBia && opened.mode == .compact)
            let s = try #require(p.bia.state.sessions.first)
            #expect(s.recv?.chain.counter == UInt32(first) + 1 && s.skipped.map(\.counter) == (0..<UInt32(first)).map { $0 })
            #expect(s.skipped.allSatisfy { $0.round == 0 } && s.ekOwed != nil && !s.initiatedByMe)
            // as outras, de trás para a frente: as anteriores pelas skipped keys, as seguintes pela cadeia viva, a janela deslizando
            for i in (0..<count).reversed() where i != first {
                // a de contador i só entra na janela quando ela alcança i (`first` + `receiveWindow` ≥ i); de trás para a frente, a
                // que ainda não alcança espera o fim
                if first + window < i { continue }
                let m = try p.bia.open(wires[i])   // sem resolvedor: o repetido não pede o remetente
                #expect(m.text.withText { $0 } == "m\(i)" && !m.signed && m.sessionID == sid, "primeira = \(first), mensagem \(i)")
            }
            for i in 0..<count where first + window < i { #expect(try p.bia.open(wires[i]).text.withText { $0 } == "m\(i)") }
            #expect(p.bia.state.sessions.count == 1, "primeira = \(first)")
            #expect(p.bia.state.groups[0].openings.count == 5, "primeira = \(first): a abertura de série 1 do Compacto tinha de ser a única gasta")
            #expect(try #require(p.bia.state.sessions.first).skipped.isEmpty && p.bia.state.sessions.first?.recv?.chain.counter == UInt32(count))
        }
    }

    @Test("nos três modos — a quarta mensagem abre primeiro, assinada, e as outras quatro abrem depois; a Bia responde (o passo 1), a Ana abre, e o início pendente dela some")
    func fourthFirstAllModes() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let resolve = p.resolver()
            let (sid, wires) = try burst(&p, mode, count: 5)
            let opened = try p.bia.open(wires[3], sender: resolve)
            #expect(opened.text.withText { $0 } == "m3" && opened.signed, "\(mode)")
            for i in [0, 4, 2, 1] { #expect(try p.bia.text(wires[i]) == "m\(i)", "\(mode), mensagem \(i)") }
            #expect(try #require(p.ana.state.sessions.first).startPending != nil, "\(mode)")
            let reply = try p.bia.send("resposta", sid)
            #expect(try p.ana.text(reply) == "resposta", "\(mode)")
            let ana = try #require(p.ana.state.sessions.first)
            #expect(ana.startPending == nil && ana.startOpening == nil && ana.send?.acknowledged == true && ana.ekOwed != nil, "\(mode)")
        }
    }

    @Test("o INÍCIO repetido no fio — a mesma forma, o mesmo enc e a mesma ek_inicial do primeiro, o rótulo de início do contador dele, e maior que a RODADA de depois do reconhecimento só pela assinatura de dentro")
    func repeatedStartOnTheWire() throws {
        var p = try SessionPair.make()
        let (_, wires) = try burst(&p, .classic, count: 4)
        let publicKey = p.opening(.classic, series: 1).key.rawRepresentation
        let envelopes = try wires.map { try p.bia.innerEnvelope($0, as: .opening, mode: .classic) }
        let keyID = SessionPair.keyID(p.bia, .classic)
        for (i, e) in envelopes.enumerated() {
            #expect(e.label == SessionDerivation.openingLabel(publicKey: publicKey, counter: UInt32(i), keyID: keyID), "mensagem \(i)")
            #expect(e.enc == envelopes[0].enc && e.ekInitial == envelopes[0].ekInitial, "mensagem \(i)")
        }
        #expect(Set(envelopes.map(\.label)).count == 4 && Set(envelopes.map(\.ciphertext)).count == 4)
        let ana = try #require(p.ana.state.sessions.first)
        #expect(ana.send?.chain.counter == 4 && ana.startPending?.enc == envelopes[0].enc)
        #expect(p.ana.state.table.allPositions.allSatisfy { $0.form == .round }, "quem iniciou registrou algo além do passo que espera")
    }


    @Test("do contador `openingWindow` em diante, enquanto o início não é reconhecido, a mensagem é só o cifrado — a forma CADEIA com o rótulo de início do contador: no Quântico as `openingWindow` primeiras têm 6.478 B (INÍCIO, o mesmo enc e a mesma ek_inicial) e a seguinte em diante 302 B, sem enc nem ek e sem decodificar como início; o início segue pendente na Ana (§19.17.1, 18/09)")
    func ninthOnwardIsBareOnTheWire() throws {
        var p = try SessionPair.make()
        let opening = Int(SessionDerivation.openingWindow)
        let (_, wires) = try burst(&p, .quantum, count: opening + 4)
        let publicKey = p.opening(.quantum, series: 1).key.rawRepresentation
        let raw = try wires.map { try #require(Data(base64URLEncoded: $0.text)) }
        let first = try p.bia.innerEnvelope(wires[0], as: .opening, mode: .quantum)
        let keyID = SessionPair.keyID(p.bia, .quantum)
        // §19.18.1: a camada de fora soma, a cada mensagem, o encE (1.120 B no Quântico), o ctELength (4) e a tag do HPKE (16)
        let outer = 1120 + 4 + 16
        var labels: [Data] = []
        for i in 0..<opening {
            let e = try p.bia.innerEnvelope(wires[i], as: .opening, mode: .quantum)
            #expect(raw[i].count == 14 + outer + 1120 + 1216 + 4 + 12 + 4096 + 16, "mensagem \(i)")
            #expect(e.label == SessionDerivation.openingLabel(publicKey: publicKey, counter: UInt32(i), keyID: keyID), "mensagem \(i)")
            #expect(e.enc == first.enc && e.ekInitial == first.ekInitial, "mensagem \(i)")
            labels.append(e.label)
        }
        for i in opening..<(opening + 4) {
            let e = try p.bia.innerEnvelope(wires[i], as: .chain, mode: .quantum)
            #expect(raw[i].count == 14 + outer + 4 + 12 + 256 + 16, "mensagem \(i)")
            #expect(e.label == SessionDerivation.openingLabel(publicKey: publicKey, counter: UInt32(i), keyID: keyID), "mensagem \(i)")
            #expect(e.enc == nil && e.ekInitial == nil && e.ekNew == nil, "mensagem \(i)")
            #expect(throws: SessionEnvelopeError.formMismatch(.opening)) {
                _ = try p.bia.innerEnvelope(wires[i], as: .opening, mode: .quantum)
            }
            labels.append(e.label)
        }
        #expect(Set(labels).count == opening + 4)
        let ana = try #require(p.ana.state.sessions.first)
        #expect(ana.send?.chain.counter == UInt32(opening + 4) && ana.startPending != nil && ana.startOpening != nil)
        #expect(p.ana.state.table.allPositions.allSatisfy { $0.form == .round }, "quem iniciou registrou algo além do passo que espera")
    }

    @Test("do contador `openingWindow` em diante abre depois de QUALQUER das `openingWindow` primeiras, pela cadeia — aberta primeiro a 0 ou a `openingWindow` − 1, as de contador `openingWindow` e `openingWindow` + 1 abrem por uma entrada que a tabela diz ser de início no contador `openingWindow`; a janela desliza pelo domínio de início, o início não foi reconhecido e o INÍCIO atrasado abre depois pela skipped key (§19.17.1, §19.17.3)")
    func ninthOnwardOpensAfterAnyOfTheFirstEight() throws {
        let opening = Int(SessionDerivation.openingWindow)
        for first in [0, opening - 1] {
            var p = try SessionPair.make()
            let (sid, wires) = try burst(&p, .compact, count: opening + 2)
            _ = try p.bia.open(wires[first], sender: p.resolver())
            #expect(try p.bia.lookup(wires[opening]) == .hit(.init(session: sid, contact: p.anaOnBia, form: .opening, mode: .compact, round: 0,
                                                                   counter: UInt32(opening), series: 1,
                                                                   keyID: SessionPair.keyID(p.bia, .compact))), "primeira \(first)")
            #expect(try p.bia.text(wires[opening]) == "m\(opening)", "primeira \(first)")
            #expect(try p.bia.text(wires[opening + 1]) == "m\(opening + 1)", "primeira \(first)")
            let bia = try #require(p.bia.state.sessions.first)
            #expect(bia.recv?.chain.counter == UInt32(opening + 2) && bia.startOpening != nil && bia.skipped.count == opening - 1,
                    "primeira \(first)")
            #expect(try p.bia.lookup(wires[opening + 1]) == .alreadyRead, "primeira \(first)")
            let late = first == 0 ? opening - 1 : 0
            #expect(try p.bia.text(wires[late]) == "m\(late)", "primeira \(first): o INÍCIO atrasado não abriu pela skipped key")
        }
    }

    @Test("na posição `openingWindow` o receptor só aceita a forma do contador — um INÍCIO forjado no contador `openingWindow` (a forma de ontem) não decodifica, é `tampered` (a camada de fora abriu, §19.18.6) e nada muda; a CADEIA com um SBXS é `keyShareOutsideOpening` e nada muda; a CADEIA com um corpo comum abre (§19.17.1, §19.7)")
    func positionEightTakesOnlyTheCounterForm() throws {
        var p = try SessionPair.make()
        let opening = SessionDerivation.openingWindow
        let (_, wires) = try burst(&p, .compact, count: Int(opening))
        _ = try p.bia.open(wires[0], sender: p.resolver())
        let ana = try #require(p.ana.state.sessions.first)
        #expect(ana.send?.chain.counter == opening)
        let before = p.bia.state
        let asStart = try StartForge.repeated(of: ana, body: SessionPair.body("nu"), recipient: p.bia.bundle)
        // a camada de fora abre (é sessão para a Bia) e o corpo não decodifica na forma da posição: a recusa de sessão (§19.18.6)
        #expect(throws: SessionCipherError.tampered) { _ = try p.bia.cipher.open(asStart, state: &p.bia.state, sender: p.resolver()) }
        #expect(p.bia.state == before)
        let share = try StartForge.bare(of: ana, body: SessionPair.body("chave", kind: .keyShare), recipient: p.bia.bundle)
        #expect(throws: SessionCipherError.keyShareOutsideOpening) { _ = try p.bia.open(share) }
        #expect(p.bia.state == before)
        let plain = try StartForge.bare(of: ana, body: SessionPair.body("nu"), recipient: p.bia.bundle)
        #expect(try p.bia.text(plain) == "nu")
        #expect(try #require(p.bia.state.sessions.first).recv?.chain.counter == opening + 1)
    }

    @Test("o padding H10 cobre o plaintext inteiro do início no Quântico — textos de 1 e de 150 B dão o mesmo tamanho de fio, no primeiro INÍCIO e no repetido, e o plaintext é um bucket inteiro; no Compacto, que não tem padding, os tamanhos diferem pelo texto (§19.17.1)")
    func paddingCoversTheStartPlaintext() throws {
        func sizes(_ mode: CryptoMode) throws -> (first: [Int], repeated: [Int]) {
            var first: [Int] = [], repeated: [Int] = []
            for text in ["a", String(repeating: "a", count: 150)] {
                var p = try SessionPair.make()
                let start = try p.ana.cipher.start(SessionPair.body(text), to: p.bia.bundle, contact: p.biaOnAna,
                                                   opening: p.opening(mode, series: 1), state: &p.ana.state)
                let sid = try #require(p.ana.state.sessions.first).sessionID
                let again = try p.ana.send(text, sid)
                first.append(try #require(Data(base64URLEncoded: start.text)).count)
                repeated.append(try #require(Data(base64URLEncoded: again.text)).count)
            }
            return (first, repeated)
        }
        let quantum = try sizes(.quantum)
        #expect(quantum.first[0] == quantum.first[1] && quantum.repeated[0] == quantum.repeated[1] && quantum.first[0] == quantum.repeated[0])
        // 14 B ‖ encE 1.120 ‖ ctELength 4 ‖ [corpo interno: enc 1.120 ‖ ek_inicial 1.216 ‖ ctLength 4 ‖ nonce 12 ‖ plaintext ‖ tag 16] ‖
        // tag 16 (§19.18.1): o plaintext (assinatura 3.309 + corpo) cai no bucket de 4.096, e a camada de fora não acrescenta padding
        #expect(quantum.first[0] == 14 + 1120 + 4 + (1120 + 1216 + 4 + 12 + 4096 + 16) + 16)
        let compact = try sizes(.compact)
        #expect(compact.first[1] - compact.first[0] == 149 && compact.repeated[1] - compact.repeated[0] == 149)
    }

    @Test("uma assinatura por começo, não por mensagem — o começo pede a assinatura de mensagem uma vez e assina uma vez; as nove mensagens seguintes da rodada 0 não pedem nem assinam (§19.17.2)")
    func oneSignaturePerStart() throws {
        var p = try SessionPair.make()
        let counter = SigningCounterKeyStore(p.ana.store)
        let cipher = SessionCipher(keyStore: counter, myBundle: p.ana.bundle, clock: SessionPair.clock)
        var wires = [try cipher.start(SessionPair.body("m0"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                      state: &p.ana.state)]
        #expect(counter.requests == 1 && counter.signatures == 1)
        let sid = try #require(p.ana.state.sessions.first).sessionID
        for i in 1..<10 { wires.append(try cipher.send(SessionPair.body("m\(i)"), session: sid, recipient: p.bia.bundle, state: &p.ana.state)) }
        #expect(counter.requests == 1 && counter.signatures == 1, "uma mensagem da rodada 0 assinou de novo")
        // e a assinatura guardada é a que a Bia confere, em qualquer das mensagens
        #expect(try p.bia.open(wires[6], sender: p.resolver()).signed)
    }

    @Test("o repetido não decapsula nem reconfere — depois do primeiro aceito a privada da abertura já saiu do grupo, o resolvedor do remetente não é consultado e o certificado dele pode ter vencido: a mensagem seguinte abre assim mesmo")
    func repeatedNeitherDecapsulatesNorVerifies() throws {
        var p = try SessionPair.make()
        let (_, wires) = try burst(&p, .classic, count: 3)
        _ = try p.bia.open(wires[1], sender: p.resolver())
        #expect(!p.bia.state.groups[0].openings.contains { $0.key.modeTag == 0x01 && $0.series == 1 },
                "a privada da abertura sobreviveu ao primeiro início")
        var asked = false
        let late = SessionCipher(keyStore: p.bia.store, myBundle: p.bia.bundle, clock: { Date(timeIntervalSince1970: 1_830_000_000) })
        guard case .message(let m) = try late.open(wires[2], state: &p.bia.state, sender: { _ in asked = true; return nil }) else {
            Issue.record("o repetido não abriu"); return
        }
        #expect(m.text.withText { $0 } == "m2" && !m.signed && !asked)
        guard case .message(let skipped) = try late.open(wires[0], state: &p.bia.state, sender: { _ in asked = true; return nil }) else {
            Issue.record("o repetido da skipped key não abriu"); return
        }
        #expect(skipped.text.withText { $0 } == "m0" && !skipped.signed && !asked)
    }

    @Test("início forjado por quem leu o convite — em qualquer contador da janela, assinado por outra identidade: `invalidSignature`, nada muda, a abertura não se gasta, e a rajada legítima abre depois, fora de ordem")
    func forgedStartDoesNotBurnTheOpening() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let carlaStore = InMemoryKeyStore()
        _ = try carlaStore.generateIdentity(name: "Carla", hardwareMode: .software)
        let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact))
        let before = p.bia.state
        for counter: UInt32 in [0, 3, SessionDerivation.openingWindow - 1] {
            let forged = try StartForge.start(from: p.ana.bundle, store: carlaStore, to: p.bia.bundle, opening: p.opening(.compact, series: 1),
                                              ekInitial: ek, body: SessionPair.body("forjado"), counter: counter)
            #expect(throws: SessionCipherError.invalidSignature) { _ = try p.bia.cipher.open(forged, state: &p.bia.state, sender: resolve) }
            #expect(p.bia.state == before, "contador \(counter)")
        }
        let (_, wires) = try burst(&p, .compact, count: 4)
        #expect(try p.bia.open(wires[2], sender: resolve).signed)
        for i in [3, 0, 1] { #expect(try p.bia.text(wires[i]) == "m\(i)") }
    }

    @Test("a assinatura amarra o começo — a assinatura legítima da Ana, reaproveitada num início com OUTRO enc contra a mesma abertura, não confere: `invalidSignature`, e nada muda (§19.17.2: o enc está no TBS)")
    func signatureBindsTheEncapsulation() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        _ = try burst(&p, .compact, count: 1)
        let ana = try #require(p.ana.state.sessions.first)
        let start = try #require(ana.startPending)
        // o atacante encapsula de novo contra a abertura pública (conhece a MK do começo DELE) e cola a assinatura que viu da Ana
        let opening = p.opening(.compact, series: 1)
        let kem = try SessionKEM.encapsulate(to: opening.key)
        var begun = SessionRoot.begin(sharedSecret: kem.ss)
        let mk = begun.aToB.advance(sessionID: begun.root.sessionID)
        let replayed = try StartForge.wire(mode: .compact, openingPublic: opening.key.rawRepresentation, counter: 0, enc: kem.enc,
                                           ekInitial: start.ekInitial, signature: start.signature, signedBodyHash: nil,
                                           encodedBody: SessionBodyCodec.encode(SessionPair.body("reaproveitada")), mk: mk,
                                           recipient: p.bia.bundle)
        let before = p.bia.state
        #expect(throws: SessionCipherError.invalidSignature) { _ = try p.bia.cipher.open(replayed, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
    }

    @Test("INÍCIO repetido com o enc ou a ek_inicial trocados no fio — os dois estão na AAD: `tampered`, o estado não muda, e o íntegro abre em seguida (§19.17.3)")
    func repeatedWithSwappedFields() throws {
        var p = try SessionPair.make()
        let (_, wires) = try burst(&p, .compact, count: 2)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        // corpo interno do Compacto: enc 32 ‖ ek_inicial 32 ‖ ctLength 4 ‖ cifrado — quem não tem a MK só pode mexer no que está
        // fora do cifrado de dentro; a camada de fora é selada de novo para a Bia, para a adulteração chegar à de dentro (§19.18.1)
        for at in [0, 31, 32, 63] {
            let bad = try p.bia.resealed(wires[1], mode: .compact) { $0[at] ^= 0x01 }
            let before = p.bia.state
            #expect(throws: SessionCipherError.tampered) { _ = try p.bia.open(bad) }
            #expect(p.bia.state == before, "byte \(at)")
        }
        #expect(try p.bia.text(wires[1]) == "m1")
    }

    @Test("além da janela sem nada aberto — a primeira fora da janela, a seguinte e a quarta depois dela (contadores `openingWindow`, +1 e +3) não estão na tabela (`.notSession`: a fachada tenta o regime de época), e a varredura diz quantas faltam: o contador de cada uma; um blob alheio não é de conversa nenhuma (§19.17.7)")
    func aheadOfTheOpeningWindow() throws {
        var p = try SessionPair.make()
        let opening = Int(SessionDerivation.openingWindow)
        let (_, wires) = try burst(&p, .compact, count: opening + 4)
        let before = p.bia.state
        for (index, missing): (Int, UInt32) in [(opening, UInt32(opening)), (opening + 1, UInt32(opening + 1)), (opening + 3, UInt32(opening + 3))] {
            guard case .notSession = try p.bia.cipher.open(wires[index], state: &p.bia.state, sender: p.resolver()) else {
                Issue.record("a mensagem \(index) abriu sem estar na janela"); continue
            }
            #expect(SessionCipher.ahead(wires[index], state: p.bia.state) == missing, "mensagem \(index)")
        }
        for i in 0..<opening { #expect(SessionCipher.ahead(wires[i], state: p.bia.state) == nil, "a \(i) está na janela: a varredura não é o caminho dela") }
        let alien = EncryptedPayload(text: (Data("SBX1".utf8) + Data(repeating: 0x5A, count: 200)).base64URLEncodedString())
        #expect(SessionCipher.ahead(alien, state: p.bia.state) == nil)
        #expect(SessionCipher.ahead(EncryptedPayload(text: "não é base64url!"), state: p.bia.state) == nil)
        #expect(p.bia.state == before, "a varredura mudou o estado")
    }

    @Test("além da janela com a sessão viva — aberta a primeira (janela 1…`receiveWindow`), a de contador `receiveWindow` + 3 está `receiveWindow` + 2 à frente do contador atual; aberta a de contador `receiveWindow`, a janela desliza e a de `receiveWindow` + 3 abre")
    func aheadOfTheLiveWindow() throws {
        let window = Int(SessionDerivation.receiveWindow), far = window + 3
        var p = try SessionPair.make()
        let (_, wires) = try burst(&p, .compact, count: far + 1)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        guard case .notSession = try p.bia.cipher.open(wires[far], state: &p.bia.state, sender: p.resolver()) else {
            Issue.record("o contador \(far) abriu com a janela em 1…\(window)"); return
        }
        #expect(SessionCipher.ahead(wires[far], state: p.bia.state) == UInt32(far - 1))
        #expect(try p.bia.text(wires[window]) == "m\(window)")   // pula 1…`receiveWindow` − 1, dentro do orçamento
        #expect(try p.bia.lookup(wires[far]) != .miss, "a janela não deslizou até \(2 * window)")
    }

    @Test("a varredura cobre o passo que espero — quem iniciou e ainda não abriu nada da resposta: a RODADA do passo 1 no contador `receiveWindow` + 1 está `receiveWindow` + 1 à frente")
    func aheadOfTheExpectedStep() throws {
        var p = try SessionPair.make()
        let (sid, wires) = try burst(&p, .compact, count: 1)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        var replies: [EncryptedPayload] = []
        let outside = Int(SessionDerivation.receiveWindow) + 1   // o contador fora da janela de RODADA do passo esperado
        for i in 0...outside { replies.append(try p.bia.send("r\(i)", sid)) }
        guard case .notSession = try p.ana.cipher.open(replies[outside], state: &p.ana.state, sender: { _ in nil }) else {
            Issue.record("a resposta de fora abriu fora da janela do passo"); return
        }
        #expect(SessionCipher.ahead(replies[outside], state: p.ana.state) == UInt32(outside))
        #expect(SessionCipher.ahead(replies[3], state: p.ana.state) == nil, "a quarta está na janela do passo")
    }

    @Test("orçamento de skipped keys na rodada 0 — aberta a 0 e depois a de contador `openingWindow` (`openingWindow` − 1 puladas), a de `maxSkippedPerRound` + 3 estouraria (pendentes + 2 > `maxSkippedPerRound`): `outOfOrder`, o estado não muda; a de `maxSkippedPerRound` + 2, na fronteira, abre")
    func budgetInRoundZero() throws {
        let opening = Int(SessionDerivation.openingWindow), budget = StoredSession.maxSkippedPerRound
        var p = try SessionPair.make()
        let (_, wires) = try burst(&p, .compact, count: budget + 4)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        _ = try p.bia.open(wires[opening])
        #expect(try #require(p.bia.state.sessions.first).skipped.count == opening - 1)
        let before = p.bia.state
        #expect(throws: SessionCipherError.outOfOrder) { _ = try p.bia.open(wires[budget + 3]) }
        #expect(p.bia.state == before)
        #expect(try p.bia.text(wires[budget + 2]) == "m\(budget + 2)")
    }

    @Test("o SBXS só no contador 0 de um começo — abre primeiro, assinado, com o hash do corpo no TBS; aberto DEPOIS de outra mensagem do mesmo começo, abre pela skipped key com o hash conferindo; e as mensagens seguintes levam o mesmo hash (§19.17.2)")
    func keyShareAtCounterZero() throws {
        for shareFirst in [true, false] {
            var p = try SessionPair.make()
            let resolve = p.resolver()
            let share = try p.ana.cipher.start(SessionPair.body("chave", kind: .keyShare), to: p.bia.bundle, contact: p.biaOnAna,
                                               opening: p.opening(.compact, series: 1), state: &p.ana.state)
            let sid = try #require(p.ana.state.sessions.first).sessionID
            let hash = try #require(p.ana.state.sessions.first?.startPending?.signedBodyHash)
            #expect(hash == Data(SHA3_256.hash(data: SessionBodyCodec.encode(SessionPair.body("chave", kind: .keyShare)))))
            let next = try p.ana.send("depois", sid)
            if shareFirst {
                let m = try p.bia.open(share, sender: resolve)
                #expect(m.kind == .keyShare && m.signed && m.text.withText { $0 } == "chave")
                #expect(try p.bia.text(next) == "depois")
            } else {
                #expect(try p.bia.open(next, sender: resolve).signed, "o repetido de um começo com SBXS não conferiu: o hash não viajou nele")
                let m = try p.bia.open(share)
                #expect(m.kind == .keyShare && !m.signed && m.text.withText { $0 } == "chave")
            }
        }
    }

    @Test("o SBXS fora do lugar é recusado sem mudar nada — num INÍCIO repetido (contador 1), no contador 0 com o hash ausente, e no contador 0 com outro hash: `keyShareOutsideOpening`; e o envio recusa cifrar um SBXS numa sessão viva (`keyShareNeedsOpening`)")
    func keyShareOutOfPlace() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact))
        let share = SessionPair.body("chave", kind: .keyShare)
        for hash in [StartForge.Hash.absent, .value(Data(repeating: 0x11, count: 32))] {
            let forged = try StartForge.start(from: p.ana.bundle, store: p.ana.store, to: p.bia.bundle, opening: p.opening(.compact, series: 1),
                                              ekInitial: ek, body: share, hash: hash)
            let before = p.bia.state
            #expect(throws: SessionCipherError.keyShareOutsideOpening) { _ = try p.bia.cipher.open(forged, state: &p.bia.state, sender: resolve) }
            #expect(p.bia.state == before)
        }
        let late = try StartForge.start(from: p.ana.bundle, store: p.ana.store, to: p.bia.bundle, opening: p.opening(.compact, series: 1),
                                        ekInitial: ek, body: share, counter: 1)
        var before = p.bia.state
        #expect(throws: SessionCipherError.keyShareOutsideOpening) { _ = try p.bia.cipher.open(late, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
        // numa sessão viva: o repetido com SBXS, montado do estado da Ana (quem tem a MK é um dos dois)
        let (sid, wires) = try burst(&p, .classic, count: 1)
        _ = try p.bia.open(wires[0], sender: resolve)
        let ana = try #require(p.ana.state.sessions.first { $0.sessionID == sid })
        before = p.bia.state
        #expect(throws: SessionCipherError.keyShareOutsideOpening) { _ = try p.bia.open(try StartForge.repeated(of: ana, body: share, recipient: p.bia.bundle)) }
        #expect(p.bia.state == before)
        #expect(try p.bia.text(try StartForge.repeated(of: ana, body: SessionPair.body("m1"), recipient: p.bia.bundle)) == "m1", "o controle com anexo não abriu")
        let anaBefore = p.ana.state
        #expect(throws: SessionCipherError.keyShareNeedsOpening) { _ = try p.ana.cipher.send(share, session: sid, recipient: p.bia.bundle, state: &p.ana.state) }
        #expect(p.ana.state == anaBefore)
    }

    @Test("plaintext que não é o de um início — cifrado com a MK certa, mas sem os dois LP da frente: no primeiro início `cannotOpenSession` (a recusa do início, sem distinguir o motivo); num repetido, `malformedBody`; nada muda")
    func malformedStartPlaintext() throws {
        var p = try SessionPair.make()
        let resolve = p.resolver()
        let opening = p.opening(.compact, series: 1)
        let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: .compact))
        func bare(counter: UInt32, enc: Data, mk: Data) throws -> EncryptedPayload {
            let label = SessionDerivation.openingLabel(publicKey: opening.key.rawRepresentation, counter: counter,
                                                       keyID: SessionPair.keyID(p.bia, .compact))
            let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .opening, label: label, filler: Data(count: 2), ekNew: nil, enc: enc,
                                                               ekInitial: ek, ciphertext: Data()))
            // o corpo nu, como numa RODADA: sem a assinatura e sem o hash na frente
            let ct = try #require(try AES.GCM.seal(SessionBodyCodec.encode(SessionPair.body("nu")), using: SymmetricKey(data: mk),
                                                   authenticating: aad).combined)
            let wire = try StartForge.sealed(try SessionEnvelope(form: .opening, label: label, filler: Data(count: 2), ekNew: nil,
                                                                         enc: enc, ekInitial: ek, ciphertext: ct), mode: .compact,
                                             recipient: p.bia.bundle)
            return EncryptedPayload(text: wire.base64URLEncodedString())
        }
        let kem = try SessionKEM.encapsulate(to: opening.key)
        var begun = SessionRoot.begin(sharedSecret: kem.ss)
        let first = try bare(counter: 0, enc: kem.enc, mk: begun.aToB.advance(sessionID: begun.root.sessionID))
        var before = p.bia.state
        #expect(throws: SessionCipherError.cannotOpenSession) { _ = try p.bia.cipher.open(first, state: &p.bia.state, sender: resolve) }
        #expect(p.bia.state == before)
        // num repetido: a sessão viva da Ana, com a ek_inicial e o enc DELA na AAD
        let (_, wires) = try burst(&p, .compact, count: 1)
        _ = try p.bia.open(wires[0], sender: resolve)
        let ana = try #require(p.ana.state.sessions.first)
        var chain = try #require(ana.send).chain
        let start = try #require(ana.startPending)
        let label = SessionDerivation.openingLabel(publicKey: opening.key.rawRepresentation, counter: 1, keyID: SessionPair.keyID(p.bia, .compact))
        let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .opening, label: label, filler: Data(count: 2), ekNew: nil, enc: start.enc,
                                                           ekInitial: start.ekInitial, ciphertext: Data()))
        let ct = try #require(try AES.GCM.seal(SessionBodyCodec.encode(SessionPair.body("nu")),
                                               using: SymmetricKey(data: chain.advance(sessionID: ana.sessionID)), authenticating: aad).combined)
        let repeated = EncryptedPayload(text: try StartForge.sealed(
            try SessionEnvelope(form: .opening, label: label, filler: Data(count: 2), ekNew: nil, enc: start.enc, ekInitial: start.ekInitial,
                            ciphertext: ct), mode: .compact, recipient: p.bia.bundle).base64URLEncodedString())
        before = p.bia.state
        #expect(throws: SessionCipherError.malformedBody) { _ = try p.bia.open(repeated) }
        #expect(p.bia.state == before)
    }

    @Test("o reconhecimento — o passo 1 da Bia chega: o início pendente da Ana é zerado no buffer em que morava e some com a abertura pública, e a próxima mensagem dela é RODADA (o passo 2), não INÍCIO")
    func acknowledgementScrubsThePendingStart() throws {
        var p = try SessionPair.make()
        let (sid, wires) = try burst(&p, .compact, count: 2)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        let reply = try p.bia.send("resposta", sid)
        let index = try #require(p.ana.state.sessions.firstIndex { $0.sessionID == sid })
        let pending = try #require(p.ana.state.sessions[index].startPending)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 64, alignment: 1)
        defer { buffer.deallocate() }
        pending.signature.withUnsafeBytes { buffer.copyMemory(from: $0) }
        p.ana.state.sessions[index].startPending = .init(enc: pending.enc, ekInitial: pending.ekInitial,
                                                         signature: Data(bytesNoCopy: buffer.baseAddress!, count: 64, deallocator: .none),
                                                         signedBodyHash: nil)
        #expect(buffer.contains { $0 != 0 })
        #expect(try p.ana.text(reply) == "resposta")
        #expect(buffer.allSatisfy { $0 == 0 }, "a assinatura do início reconhecido sobreviveu no buffer em que morava")
        let ana = try #require(p.ana.state.sessions.first)
        #expect(ana.startPending == nil && ana.startOpening == nil)
        let next = try p.ana.send("passo 2", sid)
        guard case .hit(let hit) = try p.bia.lookup(next) else { Issue.record("o passo 2 não está na janela da Bia"); return }
        #expect(hit.form == .round && hit.round == 2)
        #expect(try p.bia.text(next) == "passo 2")
    }

    @Test("o outro pode seguir mandando INÍCIO até receber o meu passo — depois de a Bia dar o passo 1, a Ana (que não o recebeu) manda mais INÍCIO e a Bia abre; aplicado o passo 2 da Ana, a abertura pública da Bia sai, as posições não lidas até a borda viram skipped keys e o INÍCIO atrasado abre por elas")
    func startsKeepArrivingUntilTheStepTwo() throws {
        var p = try SessionPair.make()
        let (sid, wires) = try burst(&p, .compact, count: 3)
        _ = try p.bia.open(wires[0], sender: p.resolver())
        let reply = try p.bia.send("resposta", sid)
        let more = try p.ana.send("m3", sid)   // a Ana ainda não abriu a resposta: continua INÍCIO
        #expect(try p.bia.lookup(more) == .hit(.init(session: sid, contact: p.anaOnBia, form: .opening, mode: .compact, round: 0,
                                                     counter: 3, series: 1,
                                                             keyID: SessionPair.keyID(p.bia, .compact))))
        #expect(try p.bia.text(more) == "m3")
        #expect(try #require(p.bia.state.sessions.first).startOpening != nil)
        #expect(try p.ana.text(reply) == "resposta")
        let stepTwo = try p.ana.send("passo 2", sid)
        #expect(try p.bia.text(stepTwo) == "passo 2")
        let bia = try #require(p.bia.state.sessions.first)
        #expect(bia.startOpening == nil && bia.previousReceiveRound == 0 && bia.recv?.chain.round == 2)
        // a borda é o 3 + `receiveWindow`; o orçamento que sobra é `maxSkippedPerRound` − 2, porque as puladas 1 e 2 já gastaram duas
        let unread = min(Int(SessionDerivation.receiveWindow), StoredSession.maxSkippedPerRound - 2)
        #expect(Set(bia.skipped.filter { $0.round == 0 }.map(\.counter)) == Set([1, 2] + Array(UInt32(4)...UInt32(3 + unread))),
                "as posições 1 e 2 (puladas) e 4…\(3 + unread) (não lidas até a borda, dentro do orçamento) tinham de virar skipped keys")
        #expect(try p.bia.text(wires[2]) == "m2", "o INÍCIO atrasado da rodada 0 não abriu pela skipped key")
        #expect(try p.bia.text(wires[1]) == "m1")
    }

    @Test("grupo ainda não pareado — a terceira mensagem do começo chega primeiro: o remetente sai da assinatura de dentro, o grupo pareia com ele, e as outras abrem depois pela cadeia")
    func unpairedGroupAnyFirst() throws {
        var p = try SessionPair.make()
        p.bia.state.groups[0].pairedContact = nil
        p.bia.state.table = SessionPair.keyedTable(p.bia)
        let (sid, wires) = try burst(&p, .classic, count: 4)
        #expect(try p.bia.lookup(wires[2]) == .unpairedOpening(mode: .classic, series: 1, counter: 2,
                                                                      keyID: SessionPair.keyID(p.bia, .classic)))
        let carla = try InMemoryKeyStore().generateIdentity(name: "Carla", hardwareMode: .software)
        let candidates: [(contact: UUID, sender: SessionSender)] = [
            (UUID(), SessionSender(bundle: carla, fixedRoot: carla.identityRoot)),
            (p.anaOnBia, SessionSender(bundle: p.ana.bundle, fixedRoot: p.ana.bundle.identityRoot)),
        ]
        guard case .message(let m) = try p.bia.cipher.open(wires[2], state: &p.bia.state, sender: { _ in nil }, candidates: { candidates }) else {
            Issue.record("a terceira não abriu"); return
        }
        #expect(m.text.withText { $0 } == "m2" && m.signed && m.contact == p.anaOnBia && m.sessionID == sid)
        #expect(p.bia.state.groups[0].pairedContact == p.anaOnBia)
        for i in [0, 3, 1] { #expect(try p.bia.text(wires[i]) == "m\(i)") }
    }

    @Test("peekStartCertObject em qualquer contador da janela — o cert-object de um primeiro início é lido sem gravar também quando a mensagem que chega primeiro não é a do contador 0; num repetido de sessão viva, nil")
    func peekAtAnyCounter() throws {
        var p = try SessionPair.make()
        let certObject = CanonicalBundleSerializer().certObject(p.ana.bundle)
        let withCert = SessionBody(kind: .attachment, copy: .blocked, text: Data("com anexo".utf8), repostedOpening: nil, certObject: certObject)
        _ = try p.ana.cipher.start(SessionPair.body("m0"), to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(.compact, series: 1),
                                   state: &p.ana.state)
        let sid = try #require(p.ana.state.sessions.first).sessionID
        let second = try p.ana.cipher.send(withCert, session: sid, recipient: p.bia.bundle, state: &p.ana.state)
        let before = p.bia.state
        #expect(try peek(p, second) == certObject)
        #expect(p.bia.state == before)
        _ = try p.bia.open(second, sender: p.resolver())
        let third = try p.ana.cipher.send(withCert, session: sid, recipient: p.bia.bundle, state: &p.ana.state)
        #expect(try peek(p, third) == nil)
    }

    @Test("o SBXS fora do lugar no plaintext do início (contador ≥ 1, ou o h que não bate no contador 0) é recusado ANTES de qualquer cópia: nem a assinatura nem a chave compartilhada saem do plaintext — nenhum buffer pedido; no contador 0 com o h certo, decodifica (G4, área 1, rodada 9)")
    func keyShareOutOfPlaceInStartCopiesNothing() throws {
        let body = SessionBodyCodec.encode(SessionBody(kind: .keyShare, copy: .blocked, text: Data(repeating: 0x5C, count: 48), repostedOpening: nil,
                                                       certObject: nil))
        let hash = Data(SHA3_256.hash(data: body)), sig = Data(repeating: 0xAB, count: 64)
        for (counter, signedHash) in [(UInt32(1), hash), (0, Data(repeating: 0x01, count: 32)), (0, nil)] as [(UInt32, Data?)] {
            var plaintext = SessionStartPlaintext.encode(signature: sig, signedBodyHash: signedHash, body: body)
            let buffers = TestOwnedBuffers()
            #expect(throws: SessionCipherError.keyShareOutsideOpening) {
                _ = try SessionCipher.startBody(from: &plaintext, mode: .compact, counter: counter, buffers: buffers.make)
            }
            #expect(buffers.count == 0, "contador \(counter): copiado antes da recusa do SBXS")
        }
        var ok = SessionStartPlaintext.encode(signature: sig, signedBodyHash: hash, body: body)
        let buffers = TestOwnedBuffers()
        var parsed = try SessionCipher.startBody(from: &ok, mode: .compact, counter: 0, buffers: buffers.make)
        #expect(parsed.body.kind == .keyShare && parsed.bodyHash == hash && buffers.count == 5)
        parsed.signature.secureScrub()
        parsed.body.scrub()
    }
}
