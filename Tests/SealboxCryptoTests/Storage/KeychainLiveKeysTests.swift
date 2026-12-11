import Testing
import Foundation
import Security
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §19.18.2 — as chaves KEM estáticas vivas de cada modo (`chavesVivas`): a corrente (se a janela dela não é vazia) e as retidas
/// com a pública guardada no índice, sem biometria; o `idChave` de cada uma, calculado igual por quem envia (pelo bundle) e por
/// quem recebe (por aqui).
@Suite("KeychainEnclaveKeyStore — chavesVivas e o idChave (§19.18.2)")
struct KeychainLiveKeysTests {
    typealias Observing = KeychainIndexLockTests.ObservingItemStore
    private static let modes: [CryptoMode] = [.classic, .compact, .quantum]

    private func make() throws -> (keyStore: KeychainEnclaveKeyStore, items: Observing) {
        let lock = InMemoryAppGroupFileSystem()
        let items = Observing(lock: lock)
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        return (keyStore, items)
    }

    /// O `idChave` que quem envia calcula, pelo bundle gravado do destinatário (§19.18.2).
    private func senderKeyID(_ bundle: KeyBundle, _ mode: CryptoMode) -> Data {
        SessionDerivation.keyID(mode: mode, publicKey: bundle.kemPublicKey(mode: mode).rawRepresentation)
    }

    @Test("identidade nova: uma chave viva por modo, e o idChave dela é o que quem envia calcula pelo bundle (KAT cruzado)")
    func freshIdentity() throws {
        let (keyStore, _) = try make()
        let bundle = try keyStore.currentBundle()
        for mode in Self.modes {
            let live = try keyStore.chavesVivas(modo: mode)
            #expect(live.count == 1, "\(mode)")
            #expect(live.first?.idChave == senderKeyID(bundle, mode), "\(mode)")
            #expect(live.first?.publica == bundle.kemPublicKey(mode: mode).rawRepresentation, "\(mode)")
        }
        // a P-256 entra comprimida (33 B), nunca na x963 (65 B) que a sessão usa no envelope
        #expect(try keyStore.chavesVivas(modo: .classic).first?.publica.count == 33)
    }

    @Test("depois de rotacionar a Compacta: duas vivas no Compacto (a nova e a retida, com a pública antiga); os outros modos iguais")
    func afterRotation() throws {
        let (keyStore, _) = try make()
        let before = try keyStore.currentBundle()
        let classicBefore = try keyStore.chavesVivas(modo: .classic)
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let after = try keyStore.currentBundle()
        let compact = try keyStore.chavesVivas(modo: .compact)
        #expect(Set(compact.map(\.idChave)) == [senderKeyID(before, .compact), senderKeyID(after, .compact)])
        #expect(try keyStore.chavesVivas(modo: .classic) == classicBefore)
        // cada viva abre o que foi selado para a pública dela, pela faixa dela
        for viva in compact {
            let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: viva.publica)
            var sender = try HPKE.Sender(recipientKey: pub, ciphersuite: HPKEParameters.ciphersuite(for: .compact), info: Data("i".utf8))
            let ct = try sender.seal(Data("m".utf8), authenticating: Data())
            let dec = try keyStore.hpkeOperations(forMode: .compact, atEpoch: viva.introduzidaEm)
            #expect(try dec.open(ciphersuite: HPKEParameters.ciphersuite(for: .compact), encapsulatedKey: sender.encapsulatedKey,
                                 ciphertext: ct, info: Data("i".utf8), authenticating: Data()) == Data("m".utf8))
        }
    }

    @Test("rotacionar só a assinatura não muda as chaves vivas de nenhum modo (§19.18.2)")
    func signatureRotationKeepsLiveKeys() throws {
        let (keyStore, _) = try make()
        let before = try Self.modes.map { try keyStore.chavesVivas(modo: $0) }
        _ = try keyStore.rotate([.signClassic, .signQuantum], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(try Self.modes.map { try keyStore.chavesVivas(modo: $0) } == before)
    }

    @Test("a rotação parada entre o commit e o bundle: a corrente nova ainda não é viva (janela vazia); a retida é a chave publicada")
    func stoppedBeforeBundle() throws {
        let (keyStore, items) = try make()
        let published = try keyStore.currentBundle()
        items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
        #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        let live = try keyStore.chavesVivas(modo: .compact)
        #expect(live.map(\.idChave) == [senderKeyID(published, .compact)])
    }

    @Test("restore: Compacto e Quantum voltam com o mesmo idChave (e as retidas também); o Clássico é regenerado, idChave novo")
    func afterRestore() throws {
        let (source, _) = try make()
        _ = try source.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let material = try source.exportableForBackup(context: .absent)
        let target = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                             lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try target.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: {})
        #expect(Set(try target.chavesVivas(modo: .compact).map(\.idChave)) == Set(try source.chavesVivas(modo: .compact).map(\.idChave)))
        #expect(try target.chavesVivas(modo: .quantum).map(\.idChave) == (try source.chavesVivas(modo: .quantum).map(\.idChave)))
        #expect(try target.chavesVivas(modo: .classic).map(\.idChave) != (try source.chavesVivas(modo: .classic).map(\.idChave)))
    }

    @Test("retida de um índice gravado antes da §19.18 (sem a pública): não entra nas vivas (declarado)")
    func legacyRetainedWithoutPublic() throws {
        let (keyStore, items) = try make()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let (status, result) = items.copyMatching([kSecClass as String: kSecClassGenericPassword,
                                                   kSecAttrService as String: KeychainEnclaveKeyStore.service,
                                                   kSecAttrAccount as String: KeychainEnclaveKeyStore.rotationIndexAccount,
                                                   kSecReturnData as String: true], under: .absent)
        #expect(status == errSecSuccess)
        let raw = try #require(result.take())
        var json = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
        var retained = try #require(json["retained"] as? [[String: Any]])
        for i in retained.indices { retained[i].removeValue(forKey: "publicKey") }
        json["retained"] = retained
        _ = items.update([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                          kSecAttrAccount as String: KeychainEnclaveKeyStore.rotationIndexAccount],
                         [kSecValueData as String: try JSONSerialization.data(withJSONObject: json)], under: .absent)
        #expect(try keyStore.chavesVivas(modo: .compact).count == 1)   // só a corrente
    }

    @Test("chavesVivas não pede biometria: não lê item secreto nenhum")
    func noSecretRead() throws {
        let (keyStore, items) = try make()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let before = items.secretReads.count
        for mode in Self.modes { _ = try keyStore.chavesVivas(modo: mode) }
        #expect(items.secretReads.count == before)
    }
}
