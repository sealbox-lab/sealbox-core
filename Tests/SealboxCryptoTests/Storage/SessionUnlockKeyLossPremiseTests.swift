import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-119, U0 (spec-t119-parede-sem-saida.md §4.1, §11): a trava da premissa da prova positiva. O `corruptedKey` da abertura da sessão só
/// nasce de leituras que deram `errSecSuccess` (a SUK presente e malformada, ou a `.wrapped` que a SUK de agora não abre); toda leitura que
/// FALHA sai como `keychainFailed(status)` e não muda item nenhum. A parede vai usar o `corruptedKey` como prova de que a chave que abria as
/// chaves guardadas não existe mais: se um dia uma leitura que falhou virar `corruptedKey`, a parede levaria ao apagar por uma leitura que
/// falhou. Passa hoje (é a premissa, não o comportamento novo); o RED é o dos mutantes M0a, M0b e M0c do item do Mac.
@Suite("TASK-119 U0 — o corruptedKey da sessão só nasce de leitura que deu certo")
struct SessionUnlockKeyLossPremiseTests {
    private static let sukAccount = "session.unlock"   // `SessionUnlock.account` é privado; o literal se repete como nos testes vizinhos
    private static let wrappedAccount = "metadata.key.wrapped"

    /// Um dublê com a SUK e a `.wrapped` gravadas por uma abertura completa; o provider devolvido é NOVO (cache frio, SUK fria).
    private func world(hookAccount: String) throws -> (items: InMemoryKeychainItemStore, hook: ReadHookKeychainItemStore, provider: SessionKeyProvider) {
        let items = InMemoryKeychainItemStore()
        _ = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey()
        try #require(read(items, Self.sukAccount) != nil && read(items, Self.wrappedAccount) != nil, "a abertura não gravou a SUK e a .wrapped")
        let hook = ReadHookKeychainItemStore(inner: items, account: hookAccount)
        return (items, hook, SessionKeyProvider(itemStore: hook, unlock: SessionUnlock(itemStore: hook, beforeFetch: {})))
    }

    /// O valor guardado de uma conta do serviço da sessão, lido direto do dublê de dentro (nil = ausente).
    private func read(_ items: InMemoryKeychainItemStore, _ account: String) -> Data? {
        let (status, result) = items.copyMatching(SecretItemAttributes.query(service: SessionUnlock.service, account: account), under: .absent)
        return status == errSecSuccess ? result.take() : nil
    }

    /// A fotografia do que importa: o inventário inteiro e o valor da SUK e da `.wrapped`.
    private func snapshot(_ items: InMemoryKeychainItemStore) -> ([InMemoryKeychainItemStore.InventoryEntry], Data?, Data?) {
        (items.inventory, read(items, Self.sukAccount), read(items, Self.wrappedAccount))
    }

    /// TASK-139 (`spec-t139-chave-de-sessao-sem-orfaos.md` §5): o censo da SUK vê a `.wrapped` antes do `add`, a quieta confirma a ausência, e nada se cunha (`sessionKeyLost`); antes, a SUK nova nascia e a
    /// abertura dava `corruptedKey`.
    @Test("(a) a SUK sumiu com a .wrapped de pé: nada se cunha")
    func vanishedSukMintsNothing() throws {
        let (items, _, provider) = try world(hookAccount: Self.sukAccount)
        let oldWrapped = try #require(read(items, Self.wrappedAccount))
        try #require(items.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: Self.sukAccount)) == errSecSuccess)

        #expect(throws: SessionUnlock.Failure.sessionKeyLost) { _ = try provider.metadataKey() }
        #expect(read(items, Self.sukAccount) == nil, "uma SUK nova foi gravada")
        #expect(read(items, Self.wrappedAccount) == oldWrapped, "a .wrapped velha mudou")
    }

    @Test("(b) a SUK trocada por outros 32 B: corruptedKey")
    func replacedSukGivesCorruptedKey() throws {
        let (items, _, provider) = try world(hookAccount: Self.sukAccount)
        let other = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try #require(items.update(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: Self.sukAccount),
                                  [kSecValueData as String: other], under: .absent) == errSecSuccess, "a SUK não foi trocada: o cenário não aconteceu")

        #expect(throws: SessionUnlock.Failure.corruptedKey) { _ = try provider.metadataKey() }
    }

    @Test("(c) a leitura da SUK que falha (Face ID cancelada, rosto recusado, aparelho trancado): keychainFailed(status), nunca corruptedKey, nenhum item muda",
          arguments: [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed])
    func failedSukReadIsNotProof(status: OSStatus) throws {
        let (items, hook, provider) = try world(hookAccount: Self.sukAccount)
        let before = snapshot(items)
        hook.failWith = status

        #expect(throws: SessionUnlock.Failure.keychainFailed(status)) { _ = try provider.metadataKey() }
        let after = snapshot(items)
        #expect(after.0 == before.0 && after.1 == before.1 && after.2 == before.2, "um item mudou depois de uma leitura que falhou")
    }

    @Test("(d) o ramo (a′): a leitura da SUK diz «ausente» com a SUK ainda lá dentro — a consulta quieta diz «presente» (-25308): keychainFailed(errSecInteractionNotAllowed), nunca sessionKeyLost, nenhum item muda")
    func notFoundWithSukStillThereIsNotProof() throws {
        let (items, hook, provider) = try world(hookAccount: Self.sukAccount)
        let before = snapshot(items)
        hook.failWith = errSecItemNotFound
        hook.quietWith = errSecInteractionNotAllowed   // TASK-139 v1.1: a quieta diz «presente» (o -25308, `KeychainItemStore.swift`, `copyMatchingQuiet`)

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { _ = try provider.metadataKey() }
        let after = snapshot(items)
        #expect(after.0 == before.0 && after.1 == before.1 && after.2 == before.2, "um item mudou no ramo (a′)")
    }

    @Test("(e) a leitura da .wrapped que falha: keychainFailed(status), nunca corruptedKey, nenhum item muda",
          arguments: [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed])
    func failedWrappedReadIsNotProof(status: OSStatus) throws {
        let (items, hook, provider) = try world(hookAccount: Self.wrappedAccount)
        let before = snapshot(items)
        hook.failWith = status

        #expect(throws: SessionUnlock.Failure.keychainFailed(status)) { _ = try provider.metadataKey() }
        let after = snapshot(items)
        #expect(after.0 == before.0 && after.1 == before.1 && after.2 == before.2, "um item mudou depois de uma leitura da .wrapped que falhou")
    }
}
