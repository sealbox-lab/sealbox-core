import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// M1 re-mutação — o sobrevivente [4] `SessionKeyProvider.swift:81`, ROR `==` → `!=` (o 2º `==`:
/// `deleted == errSecItemNotFound`). O mutante passa um erro qualquer como se fosse sucesso.
@Suite("RemutacaoM1SessionKeyProvider — a deleção que falha na migração lança, não devolve a chave")
struct RemutacaoM1SessionKeyProviderTests {
    private static let service = "io.sealbox.session.v1"

    private func randomKey32() -> Data { SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }

    @Test("R4 — migração com o apagar do item antigo recusado (errSecIO): lança keychainFailed(errSecIO)")
    func migrationDeleteRefusedThrows() throws {
        let inner = InMemoryKeychainItemStore()
        _ = inner.add([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: Self.service,
                       kSecAttrAccount as String: SessionKeyProvider.metadataAccountBase,   // o item ANTIGO, com a K_old
                       kSecValueData as String: randomKey32()])

        let hook = ReadHookKeychainItemStore(inner: inner, account: SessionKeyProvider.metadataAccountBase)
        hook.failDeleteWith = errSecIO   // o Keychain que recusa (o burn sem sinal): a deleção devolve errSecIO sem apagar
        let unlock = SessionUnlock(itemStore: hook, beforeFetch: {})

        // O original lança keychainFailed(errSecIO); o mutante [4] faz o erro passar como sucesso e devolve a chave.
        #expect(throws: SessionKeyProvider.Failure.keychainFailed(errSecIO)) {
            _ = try SessionKeyProvider(itemStore: hook, unlock: unlock).metadataKey()
        }
    }

    @Test("R4 — migração com o apagar do item antigo bem-sucedido: devolve a chave (não lança)")
    func migrationDeleteSucceedsReturnsKey() throws {
        let inner = InMemoryKeychainItemStore()
        _ = inner.add([kSecClass as String: kSecClassGenericPassword,
                       kSecAttrService as String: Self.service,
                       kSecAttrAccount as String: SessionKeyProvider.metadataAccountBase,   // o item ANTIGO, com a K_old
                       kSecValueData as String: randomKey32()])

        let unlock = SessionUnlock(itemStore: inner, beforeFetch: {})

        // O original segue a migração e devolve a chave re-embrulhada; o mutante [4] lança no sucesso (errSecSuccess).
        let key = try SessionKeyProvider(itemStore: inner, unlock: unlock).metadataKey()
        #expect(key.bitCount == 256)

        // O item antigo saiu do Keychain e a `.wrapped` gravada na migração segue abrindo depois.
        #expect(inner.copyMatching(SecretItemAttributes.query(service: Self.service, account: SessionKeyProvider.metadataAccountBase, returnData: false), under: .absent).status == errSecItemNotFound,
                "R4: o item antigo da migração ficou no Keychain")
        let later = try SessionKeyProvider(itemStore: inner, unlock: SessionUnlock(itemStore: inner, beforeFetch: {})).metadataKey()
        #expect(later.withUnsafeBytes { Data($0) } == key.withUnsafeBytes { Data($0) })
    }
}
