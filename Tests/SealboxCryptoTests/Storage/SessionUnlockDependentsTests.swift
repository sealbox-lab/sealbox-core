import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-139, U1 (`spec-t139-chave-de-sessao-sem-orfaos.md` v1.1, §2, §5: T1–T5, T7, T8): a SUK só nasce sobre um serviço sem embrulho dela. Com a
/// leitura «ausente» e algum embrulho de pé (`<base>.wrapped` ou `<base>.rot.<id>` das bases de metadados e de rascunhos), `key()` não grava nada e
/// pergunta à consulta quieta se a SUK existe: `sessionKeyLost` só com a ausência confirmada; outro status da quieta sobe como `keychainFailed(status)`.
/// O censo que falha também não cunha (fail-closed). Toda SUK daqui nasce pela forma de teste `SessionUnlock(itemStore:beforeFetch:)`, que liga o censo
/// real (`SessionKeyProvider.hasSessionWrapped(in:)` sobre o `KeychainAttributeStore` do próprio `itemStore`); nenhum teste escreve o `dependents:`. O
/// estado nasce de uma abertura real (o molde de `SessionUnlockKeyLossPremiseTests`), e a SUK sai pelo apagar direto no dublê de dentro.
@Suite("TASK-139 U1 — a SUK nova nunca nasce ao lado do que a antiga embrulhava")
struct SessionUnlockDependentsTests {
    private static let sukAccount = "session.unlock"   // `SessionUnlock.account` é privado; o literal se repete como nos testes vizinhos
    private static let wrappedAccount = "metadata.key.wrapped"

    /// O valor guardado de uma conta do serviço da sessão, lido direto do dublê (nil = ausente).
    private func read(_ items: InMemoryKeychainItemStore, _ account: String) -> Data? {
        let (status, result) = items.copyMatching(SecretItemAttributes.query(service: SessionUnlock.service, account: account), under: .absent)
        return status == errSecSuccess ? result.take() : nil
    }

    private func deleteSUK(_ items: InMemoryKeychainItemStore) throws {
        try #require(items.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: Self.sukAccount)) == errSecSuccess,
                     "a SUK não saiu: o cenário não aconteceu")
    }

    /// Um dublê com a SUK e a `.wrapped` gravadas por uma abertura completa.
    private func opened() throws -> InMemoryKeychainItemStore {
        let items = InMemoryKeychainItemStore()
        _ = try SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {})).metadataKey()
        try #require(read(items, Self.sukAccount) != nil && read(items, Self.wrappedAccount) != nil, "a abertura não gravou a SUK e a .wrapped")
        return items
    }

    /// Um item sem controle de acesso no serviço da sessão (o que a listagem por atributos devolve), com um conteúdo qualquer.
    private func plant(_ items: InMemoryKeychainItemStore, _ account: String) throws {
        try #require(items.add(SecretItemAttributes.addWrapped(service: SessionUnlock.service, account: account, data: Data(repeating: 0xA5, count: 60)))
                     == errSecSuccess, "a conta \(account) não foi plantada")
    }

    @Test("T1 — a SUK sumiu com a metadata.key.wrapped de pé: metadataKey() lança sessionKeyLost, nada se cunha, o inventário não muda")
    func vanishedSukWithWrappedMintsNothing() throws {
        let items = try opened()
        try deleteSUK(items)
        let before = items.inventory
        let wrappedBefore = read(items, Self.wrappedAccount)

        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}))
        #expect(throws: SessionUnlock.Failure.sessionKeyLost) { _ = try provider.metadataKey() }
        #expect(read(items, Self.sukAccount) == nil, "uma SUK nova foi gravada ao lado da .wrapped da antiga")
        #expect(items.inventory == before, "o inventário mudou")
        #expect(read(items, Self.wrappedAccount) == wrappedBefore, "a .wrapped mudou")
    }

    @Test("T2 — só uma draft.key.rot.<id> de pé (a base dos rascunhos depois do shred, sem .wrapped) e a SUK sumiu: warmUnlock() lança sessionKeyLost, nada gravado")
    func vanishedSukWithOnlyDraftRotatingMintsNothing() throws {
        let items = InMemoryKeychainItemStore()
        let first = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}), account: SessionKeyProvider.draftAccountBase)
        let minted = try first.mintDataKey()
        let rotating = SessionKeyProvider.rotatingAccount(base: SessionKeyProvider.draftAccountBase, id: minted.id)
        try deleteSUK(items)
        try #require(items.inventory.map(\.account) == [rotating], "o serviço não ficou só com a draft.key.rot.<id>: \(items.inventory.map(\.account))")
        let before = items.inventory

        let provider = SessionKeyProvider(itemStore: items, unlock: SessionUnlock(itemStore: items, beforeFetch: {}), account: SessionKeyProvider.draftAccountBase)
        #expect(throws: SessionUnlock.Failure.sessionKeyLost) { try provider.warmUnlock() }
        #expect(read(items, Self.sukAccount) == nil, "uma SUK nova foi gravada ao lado da draft.key.rot.<id>")
        #expect(items.inventory == before, "o inventário mudou")
    }

    @Test("T3 — o serviço vazio (a 1ª vez da vida): key() cunha uma SUK de 32 B")
    func emptyServiceMints() throws {
        let items = InMemoryKeychainItemStore()
        try #require(items.inventory.isEmpty)

        _ = try SessionUnlock(itemStore: items, beforeFetch: {}).key()
        let suk = try #require(read(items, Self.sukAccount), "a SUK da 1ª vez não foi gravada")
        #expect(suk.count == 32)
    }

    @Test("T4 — a SUK sumiu com a .wrapped de pé e a listagem do censo falha (failListWith = errSecInteractionNotAllowed): key() lança o status da listagem, nada gravado")
    func failingCensusMintsNothing() throws {
        let items = try opened()
        try deleteSUK(items)
        let before = items.inventory
        let hook = ReadHookKeychainItemStore(inner: items, account: Self.sukAccount)
        hook.failListWith = errSecInteractionNotAllowed

        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { _ = try SessionUnlock(itemStore: hook, beforeFetch: {}).key() }
        #expect(read(items, Self.sukAccount) == nil, "uma SUK foi cunhada com o censo que não se leu")
        #expect(items.inventory == before, "o inventário mudou")
    }

    @Test("T5 — a SUK sumiu e só há contas que não são embrulho da sessão (probe.morte.rot.<id>, atrest.<id>): key() cunha")
    func nonSessionAccountsDoNotBlock() throws {
        let items = InMemoryKeychainItemStore()
        _ = try SessionUnlock(itemStore: items, beforeFetch: {}).key()
        try deleteSUK(items)
        // As duas sem controle de acesso, para a listagem as devolver: quem decide é o predicado, não o `UISkip` do dublê.
        try plant(items, SessionKeyProvider.rotatingAccount(base: "probe.morte", id: Data(repeating: 0x01, count: 16)))
        try plant(items, "atrest." + String(repeating: "ab", count: 16))

        _ = try SessionUnlock(itemStore: items, beforeFetch: {}).key()
        let suk = try #require(read(items, Self.sukAccount), "a SUK não foi cunhada: uma conta de fora da sessão contou como embrulho")
        #expect(suk.count == 32)
    }

    @Test("T7 — o ramo (a′): a SUK no lugar, a leitura diz «ausente» e a quieta diz «presente» (-25308): keychainFailed(errSecInteractionNotAllowed), nunca sessionKeyLost, nenhum item muda")
    func notFoundWithQuietPresentIsNotLost() throws {
        let items = try opened()
        let before = items.inventory
        let sukBefore = read(items, Self.sukAccount)
        let hook = ReadHookKeychainItemStore(inner: items, account: Self.sukAccount)
        hook.failWith = errSecItemNotFound
        hook.quietWith = errSecInteractionNotAllowed

        let provider = SessionKeyProvider(itemStore: hook, unlock: SessionUnlock(itemStore: hook, beforeFetch: {}))
        #expect(throws: SessionUnlock.Failure.keychainFailed(errSecInteractionNotAllowed)) { _ = try provider.metadataKey() }
        #expect(items.inventory == before, "o inventário mudou")
        #expect(read(items, Self.sukAccount) == sukBefore, "a SUK mudou")
    }

    @Test("T8 — o limite declarado: a SUK no lugar, a leitura e a quieta dizem «ausente» juntas (a quieta segue o failWith): sessionKeyLost, e mesmo assim nada se grava")
    func notFoundWithQuietLyingTooIsLostButWritesNothing() throws {
        let items = try opened()
        let before = items.inventory
        let sukBefore = read(items, Self.sukAccount)
        let hook = ReadHookKeychainItemStore(inner: items, account: Self.sukAccount)
        hook.failWith = errSecItemNotFound   // sem `quietWith`: a quieta segue a leitura, como o dublê faz hoje

        // Com a quieta mentindo junto, o kit não distingue a SUK guardada da sumida: é o que a medida do aparelho decide (spec §7).
        let provider = SessionKeyProvider(itemStore: hook, unlock: SessionUnlock(itemStore: hook, beforeFetch: {}))
        #expect(throws: SessionUnlock.Failure.sessionKeyLost) { _ = try provider.metadataKey() }
        #expect(items.inventory == before, "o inventário mudou")
        #expect(read(items, Self.sukAccount) == sukBefore, "a SUK mudou")
    }
}
