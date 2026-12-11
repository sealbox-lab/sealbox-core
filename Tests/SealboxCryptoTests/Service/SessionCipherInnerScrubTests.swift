import CryptoKit
import Foundation
import LocalAuthentication
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O corpo interno que a camada de fora abre (§19.18.6, fase B) é segredo nosso, e o `open` o zera na volta, em todo caminho; as
/// cópias que os decodes tiram dele (o envelope, o corpo com o texto) também. A garantia se mede na memória em que cada coisa mora,
/// pela cadeia inteira (`open` → `receive` → `withInnerEnvelope`, que o recebe por valor, → cada recepção): o decifrador estático dos
/// testes devolve o corpo sobre memória do teste (`TestOwnedBuffers`), e o cifrador tira dela as cópias dos decodes (o `buffers`
/// dele). Depois do `open`, cada buffer lê zero — ou é, byte a byte, um campo PÚBLICO que o estado guarda de propósito (o `enc` e a
/// `ek` da mensagem, que a sessão mantém; o cert-object) — e nenhum tem o texto. Ler zero só é possível se a coisa foi escrita lá E
/// zerada lá: a cópia que o `scrub` atingisse por engano (o COW) deixaria o conteúdo; a que nunca chegasse lá, o padrão 0xEE. Os
/// textos têm mais de 14 bytes: até esse tamanho o `Data` mora no próprio valor e não chega à memória do teste — o texto curto se
/// mede na pilha (`StackScrubFacadeTests`).
///
/// Os sete caminhos que abrem o corpo interno (G4, área 1, rodadas 11 e 12): o INÍCIO pareado, o passo (RODADA), a recepção viva, a
/// fora de ordem (skipped key), o INÍCIO de grupo não pareado, a recusa depois de a camada de fora abrir, e a segunda decodificação
/// do resgate do cert-object (`peekStartCertObject`).
@Suite("SessionCipher — o corpo interno e as cópias dos decodes, zerados na memória em que moram (§19.18.6)")
struct SessionCipherInnerScrubTests {
    /// O `KeyStore` de uma ponta com a camada de fora aberta pelo `OwnedOuter`; o resto é o dela.
    private final class OwnedOuterKeyStore: KeyStore {
        let inner: InMemoryKeyStore
        let owned = TestOwnedBuffers()
        let tamper: Bool
        init(_ inner: InMemoryKeyStore, tamper: Bool = false) { self.inner = inner; self.tamper = tamper }

        func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
            try inner.generateIdentity(name: name, hardwareMode: hardwareMode)
        }
        /// A abertura de verdade, com o corpo aberto copiado para a memória do teste (e, se pedido, com o último byte trocado: o cifrado
        /// de dentro não autentica, a recusa depois de a camada de fora abrir). As duas etapas (TASK-134): a leitura lança; a abertura volta no `Result`.
        func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
            switch try inner.hpkeOpen(forMode: mode, request, context: context) {
            case .failure(let error): return .failure(error)
            case .success(var real):
                defer { real.secureScrub() }
                if tamper { real[real.count - 1] ^= 0x01 }
                var body = owned.make(real.count)
                body.withUnsafeMutableBytes { real.copyBytes(to: $0) }
                return .success(body)
            }
        }
        func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing { try inner.messageSigningOperations(forMode: mode) }
        func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning { try inner.identityCertifier(context: context) }
        func operationCertificate() throws -> Data { try inner.operationCertificate() }
        func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial { try inner.exportableForBackup(context: context) }
    }

    /// Uma ponta que abre com o corpo interno E as cópias dos decodes sobre a memória do teste.
    private func measuring(_ party: SessionPair.Party, tamper: Bool = false) -> (store: OwnedOuterKeyStore, cipher: SessionCipher) {
        let store = OwnedOuterKeyStore(party.store, tamper: tamper)
        let owned = store.owned
        return (store, SessionCipher(keyStore: store, myBundle: party.bundle, clock: SessionPair.clock, buffers: { owned.make($0) }))
    }

    /// Os campos públicos do corpo interno que a sessão guarda de propósito (o `enc` e as `ek`), lidos pelo caminho comum.
    private func publicFields(_ party: SessionPair.Party, _ payload: EncryptedPayload, _ form: SessionForm, _ mode: CryptoMode) throws
        -> [Data] {
        let e = try party.innerEnvelope(payload, as: form, mode: mode)
        return [e.enc, e.ekNew, e.ekInitial].compactMap { $0 }
    }

    private func has(_ d: Data, _ needle: Data) -> Bool {
        guard !needle.isEmpty, d.count >= needle.count else { return false }
        return (0...(d.count - needle.count)).contains { d[d.startIndex + $0 ..< d.startIndex + $0 + needle.count] == needle }
    }

    /// A camada de fora abriu pelo decifrador do teste; cada buffer lê zero ou é um campo público guardado; nenhum tem o texto.
    private func expectScrubbed(_ store: OwnedOuterKeyStore, text: String, keeping allowed: [Data], _ what: String) {
        #expect(store.owned.count >= 2, "\(what): a camada de fora ou o decode não passaram pela memória do teste")
        for c in store.owned.contents {
            #expect(!has(c, Data(text.utf8)), "\(what): o texto ficou num buffer de \(c.count) B")
            #expect(c.allSatisfy { $0 == 0 } || allowed.contains(c), "\(what): cópia de \(c.count) B não zerada (\(c.prefix(8).map { $0 }))")
        }
    }

    private func sender(_ bundle: KeyBundle) -> SessionSender { SessionSender(bundle: bundle, fixedRoot: bundle.identityRoot) }

    @Test("INÍCIO e RODADA abertos nos três modos — o corpo interno e cada cópia dos decodes saem zerados da memória em que moram")
    func openedBodyScrubbedInPlace() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let start = try p.ana.cipher.start(SessionPair.body("início aberto, texto longo"), to: p.bia.bundle, contact: p.biaOnAna,
                                               opening: p.opening(mode, series: 1), state: &p.ana.state)
            let keptStart = try publicFields(p.bia, start, .opening, mode)
            let bia = measuring(p.bia)
            guard case .message(let m) = try bia.cipher.open(start, state: &p.bia.state, sender: p.resolver()) else {
                Issue.record("\(mode): o início não abriu")
                continue
            }
            #expect(m.text.withText { $0 } == "início aberto, texto longo", "\(mode)")
            expectScrubbed(bia.store, text: "início aberto, texto longo", keeping: keptStart, "\(mode), início")
            let reply = try p.bia.send("passo aberto, texto longo", m.sessionID)
            let keptStep = try publicFields(p.ana, reply, .round, mode)
            let ana = measuring(p.ana)
            guard case .message(let r) = try ana.cipher.open(reply, state: &p.ana.state, sender: { _ in nil }) else {
                Issue.record("\(mode): o passo não abriu")
                continue
            }
            #expect(r.text.withText { $0 } == "passo aberto, texto longo", "\(mode)")
            expectScrubbed(ana.store, text: "passo aberto, texto longo", keeping: keptStep, "\(mode), rodada")
            withExtendedLifetime((bia.store, ana.store, p)) {}
        }
    }

    @Test("a recepção viva e a fora de ordem (skipped key), nos três modos — o corpo interno e as cópias saem zerados")
    func liveAndSkippedScrubbedInPlace() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let sid = try p.start(mode)
            let b1 = try p.bia.send("primeira, texto longo", sid), b2 = try p.bia.send("pulada, texto longo", sid), b3 = try p.bia.send("viva, texto bem longo", sid)
            _ = try p.ana.open(b1)   // o passo
            let keptLive = try publicFields(p.ana, b3, .round, mode)
            let live = measuring(p.ana)
            guard case .message(let l) = try live.cipher.open(b3, state: &p.ana.state, sender: { _ in nil }) else {
                Issue.record("\(mode): a viva não abriu")
                continue
            }
            #expect(l.text.withText { $0 } == "viva, texto bem longo", "\(mode)")
            expectScrubbed(live.store, text: "viva, texto bem longo", keeping: keptLive, "\(mode), viva")
            #expect(p.ana.state.sessions.first?.skipped.count == 1, "\(mode): a 2 não ficou como skipped key")
            let keptSkipped = try publicFields(p.ana, b2, .round, mode)
            let skipped = measuring(p.ana)
            guard case .message(let s) = try skipped.cipher.open(b2, state: &p.ana.state, sender: { _ in nil }) else {
                Issue.record("\(mode): a pulada não abriu")
                continue
            }
            #expect(s.text.withText { $0 } == "pulada, texto longo", "\(mode)")
            expectScrubbed(skipped.store, text: "pulada, texto longo", keeping: keptSkipped, "\(mode), fora de ordem")
            withExtendedLifetime((live.store, skipped.store, p)) {}
        }
    }

    @Test("INÍCIO de grupo não pareado, entre candidatos, nos três modos — o corpo interno e as cópias saem zerados")
    func unpairedStartScrubbedInPlace() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            p.bia.state.groups[0].pairedContact = nil
            p.bia.state.table = SessionPair.keyedTable(p.bia)
            let start = try p.ana.cipher.start(SessionPair.body("sem par, texto longo"), to: p.bia.bundle, contact: p.biaOnAna,
                                               opening: p.opening(mode, series: 2), state: &p.ana.state)
            let kept = try publicFields(p.bia, start, .opening, mode)
            let bia = measuring(p.bia)
            let candidates = [(contact: p.anaOnBia, sender: sender(p.ana.bundle))]
            guard case .message(let m) = try bia.cipher.open(start, state: &p.bia.state, sender: { _ in nil }, candidates: { candidates })
            else {
                Issue.record("\(mode): o início não pareado não abriu")
                continue
            }
            #expect(m.text.withText { $0 } == "sem par, texto longo" && m.contact == p.anaOnBia, "\(mode)")
            expectScrubbed(bia.store, text: "sem par, texto longo", keeping: kept, "\(mode), não pareado")
            withExtendedLifetime((bia.store, p)) {}
        }
    }

    @Test("a camada de fora abre e a de dentro não autentica — a recusa também zera o corpo interno e as cópias, nos três modos")
    func refusedBodyScrubbedInPlace() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let sid = try p.start(mode)
            let reply = try p.bia.send("recusada, texto longo", sid)
            let ana = measuring(p.ana, tamper: true)
            #expect(throws: SessionCipherError.tampered, "\(mode)") {
                _ = try ana.cipher.open(reply, state: &p.ana.state, sender: { _ in nil })
            }
            expectScrubbed(ana.store, text: "recusada, texto longo", keeping: [], "\(mode), recusa")
            withExtendedLifetime((ana.store, p)) {}
        }
    }

    @Test("o resgate do cert-object (peekStartCertObject, a segunda decodificação do mesmo corpo) — lido, e o corpo e as cópias zerados")
    func peekedBodyScrubbedInPlace() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            let certObject = CanonicalBundleSerializer().certObject(p.ana.bundle)
            let withCert = SessionBody(kind: .attachment, copy: .blocked, text: Data("com anexo, texto longo".utf8), repostedOpening: nil, certObject: certObject)
            let start = try p.ana.cipher.start(withCert, to: p.bia.bundle, contact: p.biaOnAna, opening: p.opening(mode, series: 1),
                                               state: &p.ana.state)
            let kept = try publicFields(p.bia, start, .opening, mode) + [certObject]
            let bia = measuring(p.bia)
            guard case .found(let found) = SessionCipher.locate(start, state: p.bia.state),
                  var inner = try SessionCipher.openOuter(found, with: try bia.cipher.staticDecryptor(found)) else {
                Issue.record("\(mode): a camada de fora não abriu")
                continue
            }
            let peeked = bia.cipher.peekStartCertObject(inner, state: p.bia.state)
            inner.scrub()   // o que a fachada faz na volta (o `defer` do `decryptSession`)
            #expect(peeked == certObject, "\(mode)")
            expectScrubbed(bia.store, text: "com anexo, texto longo", keeping: kept, "\(mode), resgate")
            withExtendedLifetime((bia.store, p)) {}
        }
    }
}
