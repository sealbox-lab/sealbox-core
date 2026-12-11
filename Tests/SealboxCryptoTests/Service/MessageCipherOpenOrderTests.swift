import Testing
import Foundation
import CryptoKit
import LocalAuthentication
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O custo de abrir ANTES de autenticar (TASK-130, spec §5.1, D1 aceita), provado por CONTAGEM: a assinatura vai dentro do cifrado, então
/// uma mensagem bem formada para uma chave minha é aberta antes de qualquer conferência — **exatamente uma** leitura da privada KEM e uma
/// abertura, e nenhuma no `authenticate`; e o que se decide pelo fio em claro (o decode estrito, o `flags`, a `recipientEpoch` acima da
/// minha, o 0x03 para uma identidade Hardware) fecha com **zero** leituras. A fronteira é o `KeyStore.hpkeOpen(forMode:_:context:)`, nas
/// duas etapas dele (TASK-134): a leitura da privada KEM, que lança, e a abertura, que volta no `Result`. O dublê é só `KeyStore` (não
/// `RotatableKeyStore`), então o cifrador segue o caminho da chave corrente (`MessageCipher.swift`, o `else` do `as? RotatableKeyStore`).
/// O que este teste NÃO cobre: as gravações e as adoções da fachada (contatos, rotação) — são da U5a, no `decryptDurable`.
@Suite("MessageCipher — a abertura antes da assinatura: 1 leitura da KEM numa forja, 0 no que o fio decide (TASK-130, T-forja-custo, T-zero)")
struct MessageCipherOpenOrderTests {
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)

    /// O `KeyStore` de uma ponta que conta as leituras da privada KEM e as aberturas, e devolve o plaintext aberto sobre a memória do
    /// teste (`TestOwnedBuffers`): depois do `open`, o buffer tem de ler zero (o cifrador zera o plaintext do AEAD em que ele mora).
    private final class OpenCountingKeyStore: KeyStore {
        let inner: InMemoryKeyStore
        let owned = TestOwnedBuffers()
        private(set) var privateReads = 0
        private(set) var opens = 0
        init(_ inner: InMemoryKeyStore) { self.inner = inner }

        func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
            try inner.generateIdentity(name: name, hardwareMode: hardwareMode)
        }
        /// As duas etapas (TASK-134): a leitura da privada conta e lança o que lançar; a abertura conta, e o plaintext aberto vai para a memória do teste.
        func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
            privateReads += 1
            let outcome = try inner.hpkeOpen(forMode: mode, request, context: context)
            opens += 1
            switch consume outcome {
            case .failure(let error): return .failure(error)
            case .success(var real):
                defer { real.secureScrub() }
                var plaintext = owned.make(real.count)
                plaintext.withUnsafeMutableBytes { real.copyBytes(to: $0) }
                return .success(plaintext)
            }
        }
        func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing { try inner.messageSigningOperations(forMode: mode) }
        func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning { try inner.identityCertifier(context: context) }
        func operationCertificate() throws -> Data { try inner.operationCertificate() }
        func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial { try inner.exportableForBackup(context: context) }
    }

    private func party(_ name: String, _ mode: HardwareMode = .software) throws -> (store: InMemoryKeyStore, bundle: KeyBundle) {
        let store = InMemoryKeyStore()
        return (store, try store.generateIdentity(name: name, hardwareMode: mode))
    }

    private func sender(_ p: (store: InMemoryKeyStore, bundle: KeyBundle)) -> MessageCipher {
        MessageCipher(keyStore: p.store, myBundle: p.bundle, clock: { Self.now })
    }

    /// A Alice que recebe, com o chaveiro que conta; devolve o cifrador e o contador.
    private func counting(_ alice: (store: InMemoryKeyStore, bundle: KeyBundle)) -> (cipher: MessageCipher, store: OpenCountingKeyStore) {
        let store = OpenCountingKeyStore(alice.store)
        return (MessageCipher(keyStore: store, myBundle: alice.bundle, clock: { Self.now }), store)
    }

    private func id(_ bundle: KeyBundle) -> UUID {
        Contact.deterministicID(forEncodedRoot: CanonicalBundleSerializer().encodeIdentity(bundle.identityRoot))
    }

    /// A mesma mensagem com o cabeçalho trocado (o forjador sem chave nenhuma): o `Payload` recodificado com outra `recipientEpoch`.
    private func withRecipientEpoch(_ payload: EncryptedPayload, _ epoch: UInt32) throws -> EncryptedPayload {
        let p = try SBX1Codec().decode(try #require(Data(base64URLEncoded: payload.text)))
        let forged = try Payload(version: p.version, flags: p.flags, recipientEpoch: epoch, encapsulated: p.encapsulated,
                                 ciphertext: p.ciphertext, hardwareEnvelope: p.hardwareEnvelope)
        return EncryptedPayload(text: SBX1Codec().encode(forged).base64URLEncodedString())
    }

    @Test("T-forja-custo — a forja com o AEAD válido para mim e a assinatura de outro: o open lê a KEM exatamente 1 vez e abre 1 vez, o authenticate não lê nada e dá invalidSignature; o plaintext aberto e o interno ficam zerados")
    func forgeryCostsExactlyOneRead() throws {
        let bob = try party("Bob"), carol = try party("Carol"), alice = try party("Alice")
        let fromCarol = try sender(carol).encrypt("sou a Carol me passando pelo Bob", to: alice.bundle, mode: .quantum)
        let (cipher, store) = counting(alice)
        var opened = try cipher.open(fromCarol)
        #expect(store.privateReads == 1)
        #expect(store.opens == 1)
        #expect(throws: MessageCipherError.invalidSignature) {
            _ = try opened.authenticate(expecting: id(bob.bundle), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        }
        #expect(store.privateReads == 1)   // o authenticate não usa chave privada nenhuma
        #expect(store.opens == 1)
        // o plaintext do AEAD, na memória em que mora: lê zero (escrito lá E zerado lá; o que nunca chegasse lá leria 0xEE)
        #expect(store.owned.count == 1)
        for c in store.owned.contents { #expect(!c.isEmpty && c.allSatisfy { $0 == 0 }) }
        // o interno guardado no OpenedEpochMessage: o `scrub` zera o corpo no buffer em que ele mora
        #expect(!opened.inner.body.isEmpty && !opened.inner.body.allSatisfy { $0 == 0 })
        opened.scrub()
        #expect(opened.inner.body.allSatisfy { $0 == 0 })
    }

    /// O que se decide pelo fio em claro, antes de qualquer chave.
    enum ClearCase: String, CaseIterable, Sendable {
        case truncated, reservedFlags, recipientEpochAhead, downgradeToHardware
    }

    @Test("T-zero — o fio malformado, o flags ≠ 0, a recipientEpoch acima da minha e o 0x03 para uma identidade Hardware: o erro do fio e ZERO leituras da privada KEM e ZERO aberturas",
          arguments: ClearCase.allCases)
    func clearDecisionsReadNothing(_ c: ClearCase) throws {
        let bob = try party("Bob")
        let alice = c == .downgradeToHardware ? try party("Alice", .hardware) : try party("Alice")
        let payload: EncryptedPayload
        let expected: MessageCipherError
        switch c {
        case .truncated:
            var w = try #require(Data(base64URLEncoded: try sender(bob).encrypt("curta", to: alice.bundle, mode: .quantum).text))
            w.removeLast()
            payload = EncryptedPayload(text: w.base64URLEncodedString())
            expected = .malformedPayload
        case .reservedFlags:
            var w = try #require(Data(base64URLEncoded: try sender(bob).encrypt("flags", to: alice.bundle, mode: .quantum).text))
            w[5] = 0x01
            payload = EncryptedPayload(text: w.base64URLEncodedString())
            expected = .malformedPayload
        case .recipientEpochAhead:
            let good = try sender(bob).encrypt("adiantada", to: alice.bundle, mode: .quantum)
            payload = try withRecipientEpoch(good, alice.bundle.certEpoch + 1)
            expected = .recipientEpochAhead
        case .downgradeToHardware:
            // o bundle da Alice como um remetente que o visse Software (as mesmas chaves, sem a kemQuantumHW): sai 0x03 PERFEITO
            let a = alice.bundle
            let asSoftware = try KeyBundle(kemClassic: a.kemClassic, kemCompact: a.kemCompact, kemQuantum: a.kemQuantum,
                                           signClassic: a.signClassic, signQuantum: a.signQuantum, kemQuantumHW: nil,
                                           identityRoot: a.identityRoot, certificate: a.certificate, name: a.name, hardwareMode: .software,
                                           certEpoch: a.certEpoch, notAfter: a.notAfter, invite: a.invite)
            payload = try sender(bob).encrypt("sem a camada SEP", to: asSoftware, mode: .quantum)
            #expect(try #require(Data(base64URLEncoded: payload.text))[4] == 0x03)
            expected = .downgradeRejected
        }
        let (cipher, store) = counting(alice)
        #expect(throws: expected) { _ = try cipher.open(payload) }
        #expect(store.privateReads == 0)
        #expect(store.opens == 0)
    }

    @Test("o par positivo: a mensagem válida do Bob abre com 1 leitura e 1 abertura e autentica como o Bob; o contador não fica verde por acidente")
    func validMessageOpens() throws {
        let bob = try party("Bob"), alice = try party("Alice")
        let good = try sender(bob).encrypt("abre", to: alice.bundle, mode: .quantum)
        let (cipher, store) = counting(alice)
        var opened = try cipher.open(good)
        defer { opened.scrub() }
        let (proven, message) = try opened.authenticate(expecting: id(bob.bundle), bundle: bob.bundle, fixedRoot: bob.bundle.identityRoot)
        message.text.withText { #expect($0 == "abre") }
        #expect(proven.contactID == id(bob.bundle))
        #expect(store.privateReads == 1)
        #expect(store.opens == 1)
    }

    /// Quantos envelopes do view once por forma e modo o T-queda produz (spec §5.2, §9.2: ≥ 1.000).
    private static let perForm = 1_000

    /// O `OpenCountingKeyStore` sobre o chaveiro de uma ponta do `SessionPair` (chaves em software, `InMemoryKeyStore`, como os testes de sessão).
    private func counting(_ party: SessionPair.Party) -> (cipher: MessageCipher, store: OpenCountingKeyStore) {
        counting((store: party.store, bundle: party.bundle))
    }

    /// Lido como época, o envelope tem de cair no decode estrito (o fio) e no `open` como `malformedPayload`, sem ler a KEM.
    private func expectFallsAsMalformed(_ payload: EncryptedPayload, into cipher: MessageCipher, _ label: String) throws {
        let wire = try #require(Data(base64URLEncoded: payload.text))
        #expect(wire.prefix(4) == SBX1Codec.magic, "\(label): o view once usa o MESMO magic (§5.2): sem ele, o teste não mede nada")
        #expect(throws: (any Error).self, "\(label): o decode novo aceitou um envelope do view once") { _ = try SBX1Codec().decode(wire) }
        #expect(throws: MessageCipherError.malformedPayload, "\(label)") { _ = try cipher.open(payload) }
    }

    @Test("T-queda (§5.2) — todo envelope do view once que o kit produz (INÍCIO, CADEIA, RODADA, nos três modos, ≥ 1.000 por forma) lido como época dá malformedPayload no decode novo, com ZERO leituras da privada KEM e ZERO aberturas")
    func viewOnceEnvelopesNeverReachTheKEM() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            var p = try SessionPair.make()
            // INÍCIO: cada um de um estado da Ana antes de qualquer início (o mesmo convite; nenhum gasta o do outro)
            let (toBia, biaReads) = counting(p.bia)
            let fresh = p.ana.state
            for i in 0..<Self.perForm {
                var state = fresh
                let start = try p.ana.cipher.start(SessionPair.body("início \(i)"), to: p.bia.bundle, contact: p.biaOnAna,
                                                   opening: p.opening(mode, series: 1), state: &state)
                try expectFallsAsMalformed(start, into: toBia, "\(mode) INÍCIO \(i)")
            }
            // a sessão de verdade: a Bia abre o início da Ana
            let sid = try p.start(mode)
            // CADEIA: a Ana segue na rodada 0 sem reconhecimento; do contador `openingWindow` em diante a forma é CADEIA (`SessionCipher.send`)
            var chains = 0
            while chains < Self.perForm {
                let counter = try #require(p.ana.state.sessions.first?.send?.chain.counter)
                #expect(p.ana.state.sessions.first?.startPending != nil, "\(mode): a Ana tem de seguir na rodada 0")
                let payload = try p.ana.send("cadeia \(counter)", sid)
                guard counter >= SessionDerivation.openingWindow else { continue }   // ainda INÍCIO repetido
                try expectFallsAsMalformed(payload, into: toBia, "\(mode) CADEIA \(counter)")
                chains += 1
            }
            // RODADA: a Bia deve o passo (a `ek_inicial` da Ana); sem início pendente, toda mensagem dela é RODADA
            let (toAna, anaReads) = counting(p.ana)
            for i in 0..<Self.perForm {
                let payload = try p.bia.send("rodada \(i)", sid)
                let session = try #require(p.bia.state.sessions.first)
                #expect(session.startPending == nil && session.pending != nil, "\(mode): a Bia tem de estar na RODADA")
                try expectFallsAsMalformed(payload, into: toAna, "\(mode) RODADA \(i)")
            }
            #expect(biaReads.privateReads == 0 && biaReads.opens == 0, "\(mode): INÍCIO/CADEIA leram a KEM")
            #expect(anaReads.privateReads == 0 && anaReads.opens == 0, "\(mode): RODADA leu a KEM")
        }
    }
}
