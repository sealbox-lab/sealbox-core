import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-114, U7 (spec v4.1 §4.6, árbitro (b)): renomear e reemitir só ATUALIZAM o bundle. O gesto do pânico apaga o bundle antes de
/// esperar o lock (U1); o escritor que regrava o bundle depois disso não pode recriá-lo — só o commit da criação e do restore cria.
@Suite("KeychainEnclaveKeyStore — renomear e reemitir só atualizam o bundle (TASK-114, U7)")
struct KeychainBundleUpdateOnlyTests {
    /// O Keychain em memória que, ARMADO, apaga o bundle no instante em que chega o 1º `add` ou `update` da conta dele (o pânico
    /// que corre entre a leitura do bundle e a regravação), e então encaminha a escrita. No molde do `ReadHookKeychainItemStore`.
    final class BundleVanishingItemStore: KeychainItemStore {
        let inner = InMemoryKeychainItemStore()
        var armed = false
        private func vanishIfArmed(_ query: [String: Any]) {
            guard armed, (query[kSecAttrAccount as String] as? String) == KeychainEnclaveKeyStore.bundleAccount else { return }
            armed = false
            _ = inner.delete(SecretItemAttributes.baseQuery(service: KeychainEnclaveKeyStore.service,
                                                            account: KeychainEnclaveKeyStore.bundleAccount))
        }
        func add(_ attributes: [String: Any]) -> OSStatus {
            vanishIfArmed(attributes)
            return inner.add(attributes)
        }
        func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
            vanishIfArmed(query)
            return inner.update(query, attributesToUpdate, under: context)
        }
        func delete(_ query: [String: Any]) -> OSStatus { inner.delete(query) }
        func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) { inner.copyMatching(query, under: context) }
        func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(query) }
    }

    private func make() throws -> (keyStore: KeychainEnclaveKeyStore, items: BundleVanishingItemStore) {
        let items = BundleVanishingItemStore()
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: InMemoryAppGroupFileSystem(),
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        return (keyStore, items)
    }

    @Test("renomear contra o bundle apagado no meio: persistenceFailed(-25300), e o bundle não renasce")
    func renameDoesNotRecreateTheBundle() throws {
        let (keyStore, items) = try make()
        items.armed = true
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecItemNotFound)) { try keyStore.renameIdentity(to: "Novo") }
        #expect(!items.armed, "o gancho não disparou: a regravação do bundle não chegou")
        #expect(throws: KeychainEnclaveKeyStoreError.noIdentity) { _ = try keyStore.currentBundle() }
    }

    @Test("reemitir contra o bundle apagado no meio: persistenceFailed(-25300), e o bundle não renasce")
    func reissueDoesNotRecreateTheBundle() throws {
        let (keyStore, items) = try make()
        items.armed = true
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecItemNotFound)) {
            _ = try keyStore.reissueCertificate(notAfter: 1_830_000_000, context: .absent, renewedAt: 0)
        }
        #expect(!items.armed, "o gancho não disparou: a regravação do bundle não chegou")
        #expect(throws: KeychainEnclaveKeyStoreError.noIdentity) { _ = try keyStore.currentBundle() }
    }
}
