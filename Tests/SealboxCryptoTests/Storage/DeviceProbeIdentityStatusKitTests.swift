#if DEBUG
import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-112, a sonda do G58-3 (card 23, só DEBUG): `deviceProbeIdentityBundleStatus` devolve o status CRU da MESMA consulta de existência do bundle
/// que a guarda estrita `requireNoIdentity` faz (as duas passam por `identityBundleStatus`), e só consulta: o Keychain fica como estava. O que o iOS
/// devolve com o aparelho trancado é o que a sonda mede no aparelho; aqui a fixture prova que a sonda vê o que a guarda vê.
@Suite("TASK-112 — a sonda do G58-3: o status cru da consulta da guarda (DEBUG)")
struct DeviceProbeIdentityStatusKitTests {
    private func make(items: any KeychainItemStore) -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: InMemoryAppGroupFileSystem(),
                                certEpoch: 1, notAfter: 1_820_000_000)
    }

    @Test("sem identidade: -25300 (errSecItemNotFound), o status com que a guarda deixa criar")
    func absentIdentityIsNotFound() {
        #expect(make(items: InMemoryKeychainItemStore()).deviceProbeIdentityBundleStatus() == errSecItemNotFound)
    }

    @Test("com a identidade: errSecSuccess; e a consulta não muda o Keychain (só consulta)")
    func presentIdentityIsSuccessAndNothingChanges() throws {
        let items = InMemoryKeychainItemStore()
        let ks = make(items: items)
        _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        let before = items.inventory
        #expect(ks.deviceProbeIdentityBundleStatus() == errSecSuccess)
        #expect(items.inventory == before)
    }

    @Test("o status que o Keychain devolve à conta do bundle chega cru à sonda E à guarda: o -25308 da sonda é o persistenceFailed(-25308) do requireNoIdentity")
    func theProbeSeesWhatTheGuardSees() throws {
        let hook = ReadHookKeychainItemStore(inner: InMemoryKeychainItemStore(), account: KeychainEnclaveKeyStore.bundleAccount)
        hook.failWith = errSecInteractionNotAllowed
        let ks = make(items: hook)
        #expect(ks.deviceProbeIdentityBundleStatus() == errSecInteractionNotAllowed)
        #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(errSecInteractionNotAllowed)) {
            _ = try ks.generateIdentity(name: "Ana", hardwareMode: .software)
        }
    }
}
#endif
