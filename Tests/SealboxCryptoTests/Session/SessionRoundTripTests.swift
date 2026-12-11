import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — item 7: round-trip ponta a ponta da sessão 1:1 (criptografia.md §19.3–§19.5b).
/// Ana e Bia em memória, `ss_abertura` compartilhado; Ana inicia (forma `opening`, rodada 0,
/// A→B) → 3 mensagens de cadeia → Bia dá o passo da rodada 1 com KEM de verdade (`kemStep`, §19.16.1) → 3 B→A
/// → 3 A→B. O receptor acha CADA mensagem **só pela tabela** (`find` → `.hit`), monta a AAD
/// com `SessionEnvelopeCodec.aad`, deriva a `MK` pelo `hit.counter`, abre com AES-GCM, e
/// **só então** `consume`. Nos 3 modos. Mais: a 5ª mensagem entregue antes da 4ª abre (skipped
/// key); a primeira fora da janela é `.miss`.
///
/// DECISÃO TOMADA (este bloco): o `ct` do wire = `nonce(12) ‖ ciphertext ‖ tag(16)` — o padrão
/// do `SBXV`/`SBXG` (`AES.GCM.SealedBox.combined`); o nonce viaja nos 12 primeiros bytes do
/// `ciphertext` do envelope, e o `ctLength` mede os 3.
///
/// Sem a camada de fora (§19.18.1): o que se prova aqui é a tabela, a cadeia e a camada de dentro; o "wire" do teste é o
/// cabeçalho seguido do corpo interno, e a camada de fora tem os testes dela (`SessionOuterLayerTests`, o `SessionCipher`).
@Suite("SessionRoundTrip (D1, §19.3–§19.5b) — round-trip ponta a ponta")
struct SessionRoundTripTests {
    private let codec = SessionEnvelopeCodec()
    private let anaContact = UUID()
    private let biaContact = UUID()

    /// Deriva a `MK` para o contador `counter` a partir da cadeia de recepção. O `ck` de
    /// `counter` é o `ck` **antes** do `advance` que produz a `MK`. Mensagem em ordem: parte do
    /// contador atual da cópia (a `recvChain` só avança na leitura). Fora de ordem (contador
    /// menor que o atual): parte do zero (`recvChainZero`) — o kit guarda skipped keys só no D2.
    private func mkFor(ep: Endpoint, counter: UInt32) -> Data {
        let base = counter < ep.recvChain.counter ? ep.recvChainZero : ep.recvChain
        var c = base
        while c.counter < counter { _ = c.advance(sessionID: ep.sessionID) }
        return c.advance(sessionID: ep.sessionID)
    }

    /// Cifra o plaintext com AES-GCM; o `ct` do wire = `nonce(12) ‖ ciphertext ‖ tag(16)`.
    private func seal(_ plaintext: Data, mk: Data, aad: Data) -> Data {
        let key = SymmetricKey(data: mk)
        let box = try! AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(), authenticating: aad)
        guard let combined = box.combined else { fatalError("AES.GCM.combined nil") }
        return combined
    }

    /// Abre o `ct` (`nonce ‖ ciphertext ‖ tag`) com AES-GCM.
    private func open(_ ct: Data, mk: Data, aad: Data) throws -> Data {
        let key = SymmetricKey(data: mk)
        let box = try AES.GCM.SealedBox(combined: ct)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    /// Estado de uma ponta (Ana ou Bia) na simulação. `sendChain` é a cadeia de envio (a que
    /// avança no `send`); `recvChain` é a de recepção (a que o `receive` usa para derivar a
    /// `MK` — é a mesma `CK` que o remetente usou na sua `sendChain`, §19.5).
    /// A chave estática de teste (§19.18.2): este teste exercita a tabela e o codec, sem a camada de fora.
    private static let keyID = Data(repeating: 0x5B, count: 32)

    private struct Endpoint {
        let sessionID: Data
        let contact: UUID
        let series: UInt32
        var sendChain: SessionChain
        var recvChain: SessionChain
        /// Cópia da cadeia de recepção no contador 0, para mensagem FORA DE ORDEM (contador
        /// menor que o atual): o kit guarda skipped keys só no D2 — aqui o teste deriva direto do zero.
        let recvChainZero: SessionChain
        var table = SessionLookupTable()
    }

    /// Falha do teste: o `find` não deu `.hit` (rótulo fora da janela).
    struct LookupFail: Error, Equatable {
        let lookup: SessionLookupTable.Lookup
        init(_ lookup: SessionLookupTable.Lookup) { self.lookup = lookup }
    }

    /// Monta o envelope, deriva a `MK` da cadeia de envio (e avança o contador), cifra o
    /// plaintext com AES-GCM e serializa o wire. O rótulo é o da cadeia **antes** do
    /// `advance` — o contador atual é o que a tabela pré-computou no `register`.
    private func send(_ ep: inout Endpoint, form: SessionForm, plaintext: Data, mode: CryptoMode,
                      ekNew: Data? = nil, enc: Data? = nil, ekInitial: Data? = nil) throws -> Data {
        let label = ep.sendChain.label(form: form, keyID: Self.keyID)   // §19.18.3: a chave estática de quem recebe
        let filler = try SecureRandom.system.bytes(2)
        let mk = ep.sendChain.advance(sessionID: ep.sessionID)
        var mkScrub = mk
        defer { mkScrub.secureScrub() }
        let envelope = try SessionEnvelope(form: form, label: label, filler: filler, ekNew: ekNew,
                                       enc: enc, ekInitial: ekInitial, ciphertext: Data())
        let aad = SessionEnvelopeCodec.aad(envelope)
        let ct = seal(plaintext, mk: mk, aad: aad)
        let env = try SessionEnvelope(form: form, label: label, filler: filler, ekNew: ekNew,
                                  enc: enc, ekInitial: ekInitial, ciphertext: ct)
        return SessionOuterLayer.header(label: label, filler: filler) + (try codec.encodeBody(env, mode: mode))
    }

    /// Recebe: **busca exata na tabela** (o rótulo é o que informa a forma, §19.3), decode da
    /// forma lida da tabela, AAD do envelope, `MK` derivada da cadeia de **recepção** no
    /// `hit.counter`, AES-GCM, e `consume` **só depois** do open autenticar (§19.5b-8).
    private func receive(_ wire: Data, into ep: inout Endpoint, mode: CryptoMode) throws -> Data {
        let label = wire.subdata(in: 4..<12)
        let lookup = ep.table.find(label)
        guard case .hit(let hit) = lookup else {
            throw LookupFail(lookup)
        }
        let envelope = try codec.decodeBody(Data(wire.dropFirst(14)), label: label, filler: wire.subdata(in: 12..<14), as: hit.form,
                                            mode: mode)
        let aad = SessionEnvelopeCodec.aad(envelope)
        let mk = mkFor(ep: ep, counter: hit.counter)
        var mkScrub = mk
        defer { mkScrub.secureScrub() }
        let plaintext = try open(envelope.ciphertext, mk: mk, aad: aad)
        // a cadeia de recepção acompanha o que foi lido (§19.5): avança até hit.counter+1, scrubando
        // cada CK que deixa para trás. Mensagem fora de ordem (contador < atual) não avança nada.
        while ep.recvChain.counter <= hit.counter { _ = ep.recvChain.advance(sessionID: ep.sessionID) }
        ep.table.consume(hit: hit, chain: &ep.recvChain, labelKey: nil, now: Date())   // só a forma CADEIA viaja aqui
        return plaintext
    }

    /// Cria Ana e Bia sobre o `ss_abertura` compartilhado (§19.16.1): cada uma deriva `RK₀` e a cadeia A→B da rodada 0 pelo
    /// `SessionRoot.begin`; Bia dá o passo da rodada 1 com KEM de verdade (`kemStep`) e cada ponta aplica o passo com o
    /// próprio `ss` — sem segredo de rodada simulado, que foi o que escondeu as lacunas da §19.16. Cada tabela registra a
    /// cadeia de RECEPÇÃO.
    private func endpoints(ss: Data, mode: CryptoMode) throws -> (ana: Endpoint, bia: Endpoint) {
        let anaBegun = SessionRoot.begin(sharedSecret: ss)
        let biaBegun = SessionRoot.begin(sharedSecret: ss)
        var anaRoot = anaBegun.root
        var biaRoot = biaBegun.root
        let secrets = try kemStep(mode: mode)
        let anaBToA = anaRoot.step(sharedSecret: secrets.ana).chain
        let biaBToA = biaRoot.step(sharedSecret: secrets.bia).chain
        #expect(anaRoot == biaRoot, "as duas pontas aplicaram o mesmo passo")
        var ana = Endpoint(sessionID: anaRoot.sessionID, contact: anaContact, series: 1,
                           sendChain: anaBegun.aToB, recvChain: anaBToA, recvChainZero: anaBToA)
        var bia = Endpoint(sessionID: biaRoot.sessionID, contact: biaContact, series: 1,
                           sendChain: biaBToA, recvChain: biaBegun.aToB, recvChainZero: biaBegun.aToB)
        // §19.18.4: a chave estática de teste registrada nas duas tabelas (sem chave, não há rótulo)
        ana.table.addKey(Self.keyID, mode: .quantum)
        bia.table.addKey(Self.keyID, mode: .quantum)
        try ana.table.register(chain: ana.recvChain, session: ana.sessionID, contact: ana.contact,
                               mode: .quantum, series: ana.series, now: Date())
        try bia.table.register(chain: bia.recvChain, session: bia.sessionID, contact: bia.contact,
                               mode: .quantum, series: bia.series, now: Date())
        return (ana, bia)
    }

    /// O passo da rodada 1 com KEM de verdade, no modo (§19.16.1): Ana tem o par de ratchet; Bia encapsula contra a
    /// pública e Ana decapsula — no Clássico e no Compacto, o DH efêmero do modo. Devolve o `ss` de cada ponta.
    private func kemStep(mode: CryptoMode) throws -> (bia: Data, ana: Data) {
        switch mode {
        case .classic:
            let ratchet = P256.KeyAgreement.PrivateKey(), ephemeral = P256.KeyAgreement.PrivateKey()
            return (try ephemeral.sharedSecretFromKeyAgreement(with: ratchet.publicKey).withUnsafeBytes { Data($0) },
                    try ratchet.sharedSecretFromKeyAgreement(with: ephemeral.publicKey).withUnsafeBytes { Data($0) })
        case .compact:
            let ratchet = Curve25519.KeyAgreement.PrivateKey(), ephemeral = Curve25519.KeyAgreement.PrivateKey()
            return (try ephemeral.sharedSecretFromKeyAgreement(with: ratchet.publicKey).withUnsafeBytes { Data($0) },
                    try ratchet.sharedSecretFromKeyAgreement(with: ephemeral.publicKey).withUnsafeBytes { Data($0) })
        case .quantum:
            let ratchet = try XWingMLKEM768X25519.PrivateKey()
            let encapsulation = try ratchet.publicKey.encapsulate()
            return (encapsulation.sharedSecret.withUnsafeBytes { Data($0) },
                    try ratchet.decapsulate(encapsulation.encapsulated).withUnsafeBytes { Data($0) })
        }
    }

    // ===== round-trip nos 3 modos =====

    @Test("round-trip nos 3 modos — 3 A→B, Bia responde (RK₁), 3 B→A, 3 A→B")
    func roundTripAllModes() throws {
        for mode: CryptoMode in [.quantum, .classic, .compact] {
            let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
            var (ana, bia) = try endpoints(ss: ss, mode: mode)

            // Ana inicia a conversa: 3 mensagens de cadeia A→B (roda 0, nascida do ss_abertura).
            for i in 0..<3 {
                let wire = try send(&ana, form: .chain, plaintext: Data("ana-\(i)".utf8), mode: mode)
                let pt = try receive(wire, into: &bia, mode: mode)
                #expect(pt == Data("ana-\(i)".utf8), "modo \(mode) A→B msg \(i)")
            }
            // Bia responde na cadeia B→A da rodada 1, nascida do passo com KEM real: 3 B→A.
            for i in 0..<3 {
                let wire = try send(&bia, form: .chain, plaintext: Data("bia-\(i)".utf8), mode: mode)
                let pt = try receive(wire, into: &ana, mode: mode)
                #expect(pt == Data("bia-\(i)".utf8), "modo \(mode) B→A msg \(i)")
            }
            // Ana continua: mais 3 A→B na mesma rodada.
            for i in 0..<3 {
                let wire = try send(&ana, form: .chain, plaintext: Data("ana2-\(i)".utf8), mode: mode)
                let pt = try receive(wire, into: &bia, mode: mode)
                #expect(pt == Data("ana2-\(i)".utf8), "modo \(mode) A→B rodada msg \(i)")
            }
        }
    }

    // ===== skipped key: a 5ª mensagem entregue antes da 4ª abre =====

    @Test("skipped key — a 5ª mensagem entregue antes da 4ª abre (`maxSkippedPerRound` por cadeia, TTL 24h)")
    func skippedKey() throws {
        let mode: CryptoMode = .classic
        let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        var (ana, bia) = try endpoints(ss: ss, mode: mode)

        // Ana envia 5 mensagens; Bia recebe a 5ª (contador 4) ANTES da 4ª (contador 3).
        // A 5ª abre direto — o rótulo do contador 4 está na janela de `receiveWindow`.
        var wires: [Data] = []
        for i in 0..<5 {
            wires.append(try send(&ana, form: .chain, plaintext: Data("sk-\(i)".utf8), mode: mode))
        }
        let pt5 = try receive(wires[4], into: &bia, mode: mode)
        #expect(pt5 == Data("sk-4".utf8), "a 5ª (contador 4) abre primeiro")
        // e a 4ª (contador 3), entregue depois, também abre — skipped key.
        let pt4 = try receive(wires[3], into: &bia, mode: mode)
        #expect(pt4 == Data("sk-3".utf8), "a 4ª (contador 3) abre depois (skipped key)")
    }

    // ===== a primeira fora da janela é .miss =====

    @Test("além da janela — depois de `receiveWindow` recebidas, a seguinte (contador `receiveWindow`) abre e a primeira fora da janela (contador 2 × `receiveWindow`) é .miss")
    func ninthMessageIsMiss() throws {
        let mode: CryptoMode = .classic
        let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        var (ana, bia) = try endpoints(ss: ss, mode: mode)
        let window = Int(SessionDerivation.receiveWindow)

        // Ana envia `receiveWindow` mensagens (contadores 0…window − 1) e Bia recebe todas.
        var wires: [Data] = []
        for i in 0..<window {
            wires.append(try send(&ana, form: .chain, plaintext: Data("t-\(i)".utf8), mode: mode))
        }
        for i in 0..<window {
            let pt = try receive(wires[i], into: &bia, mode: mode)
            #expect(pt == Data("t-\(i)".utf8), "a msg \(i) abre")
        }
        // Ana segue enviando os contadores window…2 × window − 1 e Bia NÃO recebe nenhum:
        // a janela não avança sem leitura.
        for i in window..<(2 * window) {
            wires.append(try send(&ana, form: .chain, plaintext: Data("t-\(i)".utf8), mode: mode))
        }
        // o contador `receiveWindow` É a primeira da janela: o consume do contador window − 1 a inseriu — .hit.
        #expect(bia.table.find(wires[window].subdata(in: 4..<12)) != .miss, "o contador \(window) é .hit")
        // o contador 2 × window está window + 1 à frente do último consumido (window − 1): fora da janela, .miss.
        let wireOut = try send(&ana, form: .chain, plaintext: Data("t-\(2 * window)".utf8), mode: mode)
        #expect(bia.table.find(wireOut.subdata(in: 4..<12)) == .miss, "o contador \(2 * window) é .miss")
    }

    // ===== REVISOR (14/09, com a janela de 8): o verde do teste acima NÃO cobre a garantia. Com a cadeia de recepção
    // parada no contador 0, o `consume` deriva TODO rótulo novo a partir de CK₀ avançado `receiveWindow` vezes — ou
    // seja, sempre a chave do contador `receiveWindow`. O teste da janela que só olhasse esse contador o veria certo por
    // acidente. Este teste olha o seguinte, `receiveWindow` + 1: o rótulo real sai da CK dele, e a tabela precisa tê-lo.
    // FALHA enquanto o `receive` não avançar `recvChain` até hit.counter+1 (§19.5, cadeia de recepção).
    @Test("REVISOR — a de contador `receiveWindow` + 1 também é .hit: o rótulo inserido pelo consume vem da CK certa")
    func tenthMessageLabelComesFromTheRightChainKey() throws {
        let mode: CryptoMode = .classic
        let window = Int(SessionDerivation.receiveWindow)
        let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        var (ana, bia) = try endpoints(ss: ss, mode: mode)
        var wires: [Data] = []
        for i in 0..<(window + 2) { wires.append(try send(&ana, form: .chain, plaintext: Data("t-\(i)".utf8), mode: mode)) }
        // consome 0…`receiveWindow` − 1 ⇒ o `consume` insere `receiveWindow`…2 × `receiveWindow` − 1
        for i in 0..<window { _ = try receive(wires[i], into: &bia, mode: mode) }
        #expect(bia.table.find(wires[window].subdata(in: 4..<12)) != .miss, "contador `receiveWindow` é .hit")
        #expect(bia.table.find(wires[window + 1].subdata(in: 4..<12)) != .miss,
                "contador `receiveWindow` + 1 é .hit — só se o consume usou a CK dele")
        // e ela ABRE de verdade (a MK vem da cadeia certa):
        let pt = try receive(wires[window + 1], into: &bia, mode: mode)
        #expect(pt == Data("t-\(window + 1)".utf8), "a de contador `receiveWindow` + 1 abre")
    }

    @Test("fora de ordem — depois de consumir o 3 com a cadeia em 5, o contador 11 continua na janela e abre")
    func windowStaysRightAfterOutOfOrder() throws {
        let mode: CryptoMode = .classic
        let ss = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        var (ana, bia) = try endpoints(ss: ss, mode: mode)
        var wires: [Data] = []
        for i in 0..<12 { wires.append(try send(&ana, form: .chain, plaintext: Data("f-\(i)".utf8), mode: mode)) }
        for i in [0, 1, 2, 4, 3, 5, 6, 7, 8, 9, 10] { _ = try receive(wires[i], into: &bia, mode: mode) }
        #expect(bia.table.find(wires[11].subdata(in: 4..<12)) != .miss, "contador 11 na janela: lidas até a 10, ela está dentro de 10 + `receiveWindow`")
        let pt = try receive(wires[11], into: &bia, mode: mode)
        #expect(pt == Data("f-11".utf8), "a 12ª abre")
    }
}
