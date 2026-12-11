import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.3d — `KeychainEnclaveKeyStore` core, com os DOIS dublês injetados (itemStore em memória +
/// fábrica software — probe F3.0: nem Keychain nem chave-SEP-com-AC rodam no runner). O que se
/// testa aqui é TODA a orquestração real: geração, persistência, reconstrução de handles do
/// material persistido, AC do dono nos segredos, exportable. O SecItem*/SEP literais: Fase 5
/// orgânica + Fase 7 formal (§8.2).
@Suite("KeychainEnclaveKeyStore — core (F3.3d, dublês)")
struct KeychainEnclaveKeyStoreTests {
    private func make(certEpoch: UInt32 = 1) -> (store: KeychainEnclaveKeyStore, items: InMemoryKeychainItemStore, factory: SoftwareOperationKeyFactory) {
        let items = InMemoryKeychainItemStore()
        let factory = SoftwareOperationKeyFactory()
        let store = KeychainEnclaveKeyStore(itemStore: items, keyFactory: factory,
                                            lock: InMemoryAppGroupFileSystem(), certEpoch: certEpoch, notAfter: 1_820_000_000)
        return (store, items, factory)
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("generateIdentity SW/HW — bundle válido (cadeia .valid) e a persistência SOBREVIVE à instância")
    func generateAndPersist() throws {
        for mode in [HardwareMode.software, .hardware] {
            let (store, items, factory) = make()
            let bundle = try store.generateIdentity(name: "Eu", hardwareMode: mode)
            #expect(bundle.hardwareMode == mode)
            #expect((bundle.kemQuantumHW != nil) == (mode == .hardware))
            #expect(CertificateChain().validate(bundle, fixedRoot: bundle.identityRoot, now: now) == .valid)

            // Reconstrução de OUTRA instância sobre o MESMO itemStore: os handles têm de funcionar
            // (é a prova de persistência sem expor API nova — o que o app fará a cada boot).
            let rebooted = KeychainEnclaveKeyStore(itemStore: items, keyFactory: factory,
                                                   lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
            #expect(try rebooted.operationCertificate() == bundle.certificate)
        }
    }

    @Test("round-trip de MENSAGEM nos 3 modos (SW): MessageCipher sobre DOIS KeychainEnclaveKeyStore")
    func messageRoundTrip() throws {
        let bob = make(), alice = make()
        let bobBundle = try bob.store.generateIdentity(name: "Bob", hardwareMode: .software)
        let aliceBundle = try alice.store.generateIdentity(name: "Alice", hardwareMode: .software)
        let bobCipher = MessageCipher(keyStore: bob.store, myBundle: bobBundle, clock: { Date(timeIntervalSince1970: 1_800_000_000) })
        let aliceCipher = MessageCipher(keyStore: alice.store, myBundle: aliceBundle, clock: { Date(timeIntervalSince1970: 1_800_000_000) })
        for mode in [CryptoMode.classic, .compact, .quantum] {
            let payload = try bobCipher.encrypt("via Keychain real-shape 🔐", to: aliceBundle, mode: mode)
            var opened = try aliceCipher.open(payload)
            defer { opened.scrub() }
            let bobID = Contact.deterministicID(forEncodedRoot: CanonicalBundleSerializer().encodeIdentity(bobBundle.identityRoot))
            let decrypted = try opened.authenticate(expecting: bobID, bundle: bobBundle, fixedRoot: bobBundle.identityRoot).1
            decrypted.text.withText { #expect($0 == "via Keychain real-shape 🔐") }
            #expect(decrypted.modeUsed == mode)
        }
    }

    @Test("AC do dono nos SEGREDOS persistidos; públicos (bundle/índice de rotação) sem AC biométrico")
    func accessControlOnSecrets() throws {
        let (store, items, _) = make()
        _ = try store.generateIdentity(name: "Eu", hardwareMode: .hardware)
        _ = try store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)   // os retained.* também entram
        // Públicos POR DESENHO: o bundle (vai no QR) e o índice de rotação (metadado de épocas,
        // zero material — e lido p/ resolver epoch ANTES de qualquer LAContext). Todo o resto = AC.
        let publicAccounts = [KeychainEnclaveKeyStore.bundleAccount, KeychainEnclaveKeyStore.rotationIndexAccount]
        for attrs in items.addedAttributes {
            let account = attrs[kSecAttrAccount as String] as? String ?? "?"
            let hasAC = attrs[kSecAttrAccessControl as String] != nil
            if publicAccounts.contains(account) {
                #expect(!hasAC, "'\(account)' é público — AC biométrico bloquearia o uso sem gate")
                #expect(attrs[kSecAttrAccessible as String] != nil)
            } else {
                #expect(hasAC, "segredo '\(account)' persistido SEM o AC do dono único")
            }
        }
        #expect(items.addedAttributes.contains { ($0[kSecAttrAccount as String] as? String)?.hasPrefix("retained.") == true })
    }

    @Test("falha fechada: handles antes do generate → .noIdentity; 2º generate NÃO sobrescreve")
    func failsClosed() throws {
        let (store, _, _) = make()
        #expect(throws: KeychainEnclaveKeyStoreError.noIdentity) { _ = try store.operationCertificate() }
        #expect(throws: KeychainEnclaveKeyStoreError.noIdentity) { _ = try store.messageSigningOperations(forMode: .compact) }
        _ = try store.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(throws: KeychainEnclaveKeyStoreError.self) {
            _ = try store.generateIdentity(name: "Eu2", hardwareMode: .software)   // identidade não se sobrescreve
        }
    }

    @Test("a consulta de existência da identidade (a guarda que impede o 2º generate e o restore por cima) pede um return key: sem NENHUM o SecItemCopyMatching real devolve errSecParam (device 11/07, d45c54e), e a guarda nunca veria a identidade no aparelho")
    func identityExistsQueryCarriesAReturnKey() throws {
        let (store, items, _) = make()
        _ = try store.generateIdentity(name: "Eu", hardwareMode: .software)
        #expect(throws: KeychainEnclaveKeyStoreError.self) {
            _ = try store.generateIdentity(name: "Eu2", hardwareMode: .software)
        }
        let existsQueries = items.copyQueries.filter {
            ($0[kSecAttrService as String] as? String) == KeychainEnclaveKeyStore.service &&
            ($0[kSecAttrAccount as String] as? String) == KeychainEnclaveKeyStore.bundleAccount &&
            ($0[kSecReturnData as String] as? Bool) != true
        }
        #expect(!existsQueries.isEmpty, "a guarda consulta a existência do bundle sem ler o data")
        for q in existsQueries {
            #expect((q[kSecReturnAttributes as String] as? Bool) == true,
                    "sem NENHUM return key o SecItemCopyMatching real devolve errSecParam — attributes é o return key da existência")
        }
    }

    @Test("exportableForBackup — públicas RECONSTRUÍDAS do export batem o bundle; HW: signQuantum/kemHW fora")
    func exportable() throws {
        let swEnv = make()
        let swBundle = try swEnv.store.generateIdentity(name: "Eu", hardwareMode: .software)
        let e = try swEnv.store.exportableForBackup(context: .absent)
        #expect(e.signQuantumPriv != nil)
        #expect(e.certEpoch == swBundle.certEpoch)
        // round-trip do material: privada reconstruída do export → pública == a do bundle
        let xwSeed = e.kemQuantumPriv.withUnsafeBytes { Data($0) }
        let xw = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: xwSeed, publicKey: nil)
        #expect(xw.publicKey.rawRepresentation == swBundle.kemQuantum.rawRepresentation)
        let edRaw = e.signClassicoPriv.withUnsafeBytes { Data($0) }
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: edRaw)
        #expect(ed.publicKey.rawRepresentation == swBundle.signClassic.rawRepresentation)
        let rootData = e.identityRootPriv.withUnsafeBytes { Data($0) }
        #expect(rootData.count == 64)   // mldsaSeed(32) ‖ edSeed(32) — continuidade da identidade

        let hwEnv = make()
        _ = try hwEnv.store.generateIdentity(name: "Eu", hardwareMode: .hardware)
        let eHW = try hwEnv.store.exportableForBackup(context: .absent)
        #expect(eHW.signQuantumPriv == nil)   // ML-DSA-op no SEP NUNCA exporta (§6)
    }
}
