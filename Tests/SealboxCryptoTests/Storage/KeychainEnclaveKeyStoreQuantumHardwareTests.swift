import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.3e — `openQuantumHardware` (a decifração ATÔMICA do 0x04, §7) no `KeychainEnclaveKeyStore`
/// REAL com dublês injetados. N36 INTEGRADO: (a) ordem-inversa completa decapsula→envelope→X-Wing;
/// (c) a camada externa falha ANTES de tocar o X-Wing — provado pelo que NÃO foi lido do
/// itemStore; atenção-1 (10/06): UM LAContext nos DOIS gates (item-read + chave). O atômico com
/// biometria REAL é device — N36-d, Fase 7.
@Suite("openQuantumHardware — N36 integrado (F3.3e, dublês)")
struct KeychainEnclaveKeyStoreQuantumHardwareTests {

    private func makeHW() throws -> (store: KeychainEnclaveKeyStore, items: InMemoryKeychainItemStore,
                                     factory: SoftwareOperationKeyFactory, bundle: KeyBundle) {
        let items = InMemoryKeychainItemStore()
        let factory = SoftwareOperationKeyFactory()
        let store = KeychainEnclaveKeyStore(itemStore: items, keyFactory: factory,
                                            lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        let bundle = try store.generateIdentity(name: "Alice", hardwareMode: .hardware)
        return (store, items, factory, bundle)
    }

    /// Remetente manual (o `MessageCipher` 0x04 é F3.4): HPKE-X-Wing → encapsula kemQuantumHW →
    /// envelope.seal — exatamente o "Cifrar" do §7 0x04.
    private func sealForRecipient(_ bundle: KeyBundle, plaintext: Data, aad: Data) throws
        -> (encXWing: Data, encSEP: Data, outerCT: Data) {
        let (encXW, ctHPKE) = try HPKEKEMEncryption(publicKey: bundle.kemQuantum).seal(
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
            plaintext: plaintext, info: HPKEParameters.info, authenticating: aad)
        let encap = try bundle.kemQuantumHW!.encapsulate()
        let outer = try QuantumHardwareEnvelope().seal(ctHPKE, ss: encap.sharedSecret,
                                                       enc: encap.encapsulated, aad: aad)
        return (encXW, encap.encapsulated, outer)
    }

    @Test("N36-a integrado — seal manual do remetente → openQuantumHardware → plaintext byte-a-byte")
    func roundTrip() throws {
        let (store, _, _, bundle) = try makeHW()
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 1)
        let pt = Data("camada dupla 🔐".utf8)
        let s = try sealForRecipient(bundle, plaintext: pt, aad: aad)
        let opened = try store.openQuantumHardware(encXWing: s.encXWing, encSEP: s.encSEP,
                                                   outerCT: s.outerCT, aad: aad, atEpoch: 1, context: .absent)
        #expect(opened == pt)
    }

    @Test("N36-c ordem-inversa — enc_sep adulterado: envelope falha E o X-Wing NUNCA é lido do store")
    func outerFailsBeforeXWing() throws {
        let (store, items, _, bundle) = try makeHW()
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 1)
        let s = try sealForRecipient(bundle, plaintext: Data("x".utf8), aad: aad)
        var badEncSEP = s.encSEP; badEncSEP[10] ^= 0xFF
        let readsBefore = items.copyQueries.count
        #expect(throws: QuantumHardwareEnvelopeError.openFailed) {
            _ = try store.openQuantumHardware(encXWing: s.encXWing, encSEP: badEncSEP,
                                              outerCT: s.outerCT, aad: aad, atEpoch: 1, context: .absent)
        }
        let newReads = items.copyQueries.dropFirst(readsBefore).compactMap {
            $0[kSecAttrAccount as String] as? String
        }
        #expect(!newReads.contains(KeychainEnclaveKeyStore.xwingSeedAccount))   // ordem-inversa respeitada
    }

    @Test("atenção-1 — UM ato: o MESMO número de série nas leituras do itemStore e na fábrica (2 gates, 1 prompt)")
    func singleContextBothGates() throws {
        let (store, items, factory, bundle) = try makeHW()
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 1)
        let s = try sealForRecipient(bundle, plaintext: Data("um contexto".utf8), aad: aad)
        let readsBefore = items.copyQueries.count
        let ctxBefore = factory.capturedContexts.count
        _ = try store.openQuantumHardware(encXWing: s.encXWing, encSEP: s.encSEP,
                                          outerCT: s.outerCT, aad: aad, atEpoch: 1, context: .absent)

        let factoryCtxs = factory.capturedContexts.dropFirst(ctxBefore).compactMap { $0 }
        #expect(factoryCtxs.count == 1)
        let queryCtxs = items.copySerials.dropFirst(readsBefore).compactMap { $0 }
        #expect(queryCtxs.count == 2)   // blob da kemQuantumHW + seed do X-Wing, ambos sob o passe do ato
        for q in queryCtxs { #expect(q == factoryCtxs.first) }   // o MESMO ato nos 2 gates
    }

    /// TASK-136, o mutante M3 («o 0x04 abre o próprio contexto mesmo recebendo um»): o ato único passa o contexto que já abriu a SUK; o 0x04
    /// tem de usar ELE nas duas leituras e na fábrica, sem abrir outro nem descartá-lo (quem descarta é o dono do ato, `AuthContextScope`).
    /// A costura é a do armazenamento real (`KeychainEnclaveKeyStore.openQuantumHardware(…, context:)`), sem a fachada: o caso (d) do
    /// `UnlockAndOpenFaceIDCountTests` sobreviveu ao M3 no bloco de 19/11. O que o simulador não prova: que o Secure Enclave aceite o contexto
    /// já avaliado na chave do 0x04 sem pedir de novo (o G136-1, no iPhone).
    @Test("TASK-136 (M3) — o contexto RECEBIDO: as duas leituras do 0x04 e a fábrica usam ELE; nenhum contexto próprio nasce, e o recebido não é descartado aqui")
    func receivedContextIsTheOnlyOne() throws {
        let (store, items, factory, bundle) = try makeHW()
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 1)
        let s = try sealForRecipient(bundle, plaintext: Data("o contexto do ato".utf8), aad: aad)
        let book = AuthBook()
        let readsBefore = items.copyQueries.count
        let ctxBefore = factory.capturedContexts.count
        let seen = try AuthContextScope.run(.counted(by: book)) { grant in   // o ato do teste: passe presente, com número de série
            let opened = try store.openQuantumHardware(encXWing: s.encXWing, encSEP: s.encSEP,
                                                       outerCT: s.outerCT, aad: aad, atEpoch: 1, context: grant)
            return (opened: opened, serial: grant.serial, closedInside: book.closedSerials)
        }
        #expect(seen.opened == Data("o contexto do ato".utf8))
        let act = try #require(seen.serial)

        let factoryCtxs = factory.capturedContexts.dropFirst(ctxBefore)
        #expect(factoryCtxs.count == 1 && factoryCtxs.allSatisfy { $0 == act },
                "a fábrica do 0x04 não recebeu o contexto do ato: o 0x04 abriu o próprio (o M3)")
        let queryCtxs = items.copySerials.dropFirst(readsBefore).compactMap { $0 }
        #expect(queryCtxs.count == 2 && queryCtxs.allSatisfy { $0 == act },
                "as leituras do 0x04 não foram as duas sob o contexto do ato: o 0x04 abriu o próprio (o M3)")
        #expect(seen.closedInside.isEmpty && book.entries == [.opened(act, nil), .closed(act)],
                "o ato recebido fechou antes do fim, ou o livro viu outro ato: o dono do ato é quem o fecha, uma vez")
    }

    @Test("atEpoch ≠ corrente → .epochUnavailable (falha fechada; KEMs retidas = Fase 4)")
    func epochGuard() throws {
        let (store, _, _, bundle) = try makeHW()
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 9)
        let s = try sealForRecipient(bundle, plaintext: Data("x".utf8), aad: aad)
        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(9)) {
            _ = try store.openQuantumHardware(encXWing: s.encXWing, encSEP: s.encSEP,
                                              outerCT: s.outerCT, aad: aad, atEpoch: 9, context: .absent)
        }
    }
}
