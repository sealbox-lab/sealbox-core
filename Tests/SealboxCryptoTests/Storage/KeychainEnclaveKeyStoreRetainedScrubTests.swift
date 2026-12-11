import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-35 (AT28-01): a cópia da chave privada retida feita em `KeychainEnclaveKeyStore.retainedPublicBytes`
/// sai zerada (`secureScrub`) em todo caminho — sucesso (`.kemCompact` e `.kemQuantum`), erro na reconstrução
/// e ramo `default` (`.kemClassic`). O `TestOwnedBuffers` fornece a memória fora do heap para observar o que
/// sobra após o retorno (no simulador, memória liberada do heap é zerada pelo alocador).
/// Bug plantado que derruba todos os casos: remover `defer { bytes.secureScrub() }` em `KeychainEnclaveKeyStore.swift`.
@Suite("KeychainEnclaveKeyStore — zeragem da cópia de chave retida no restore (AT28-01)")
struct KeychainEnclaveKeyStoreRetainedScrubTests {
    private func retained(key: RotatableKey, raw: Data) -> ExportableRetainedKEMKey {
        ExportableRetainedKEMKey(
            id: OldKeyID(),
            key: key,
            introducedAtEpoch: 1,
            retiredAtEpoch: 2,
            rotatedAt: 1_800_000_000,
            material: SymmetricKey(data: raw)
        )
    }

    @Test("sucesso .kemCompact: devolve a pública correta e zera a cópia da privada")
    func compactSuccessScrubsPrivateCopy() throws {
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let raw = priv.rawRepresentation
        let entry = retained(key: .kemCompact, raw: raw)
        let owned = TestOwnedBuffers()

        let pub = try KeychainEnclaveKeyStore.retainedPublicBytes(entry, buffers: owned.make)
        #expect(pub == priv.publicKey.rawRepresentation)
        #expect(owned.count == 1)
        #expect(owned.contents[0] == Data(repeating: 0, count: raw.count), "a cópia da privada .kemCompact não saiu zerada")
    }

    @Test("sucesso .kemQuantum: devolve a pública correta e zera a cópia da seed")
    func quantumSuccessScrubsPrivateCopy() throws {
        let priv = try XWingMLKEM768X25519.PrivateKey()
        let seed = priv.seedRepresentation
        let entry = retained(key: .kemQuantum, raw: seed)
        let owned = TestOwnedBuffers()

        let pub = try KeychainEnclaveKeyStore.retainedPublicBytes(entry, buffers: owned.make)
        #expect(pub == priv.publicKey.rawRepresentation)
        #expect(owned.count == 1)
        #expect(owned.contents[0] == Data(repeating: 0, count: seed.count), "a cópia da seed .kemQuantum não saiu zerada")
    }

    @Test("erro na reconstrução (.kemCompact e .kemQuantum): lança e ainda zera a cópia", arguments: [RotatableKey.kemCompact, .kemQuantum])
    func reconstructionErrorStillScrubsPrivateCopy(key: RotatableKey) {
        // 16 bytes (> 14 B, fora da representação inline do Data) com tamanho inválido para X25519/X-Wing (32 B)
        let invalid = Data(repeating: 0xA5, count: 16)
        let entry = retained(key: key, raw: invalid)
        let owned = TestOwnedBuffers()

        #expect(throws: (any Error).self) {
            _ = try KeychainEnclaveKeyStore.retainedPublicBytes(entry, buffers: owned.make)
        }
        #expect(owned.count == 1)
        #expect(owned.contents[0] == Data(repeating: 0, count: invalid.count), "a cópia da privada (\(key.rawValue)) não saiu zerada quando a reconstrução lançou")
    }

    @Test("ramo default (.kemClassic): devolve nil e zera a cópia")
    func defaultBranchScrubsCopy() throws {
        let raw = Data(repeating: 0x5A, count: 32)
        let entry = retained(key: .kemClassic, raw: raw)
        let owned = TestOwnedBuffers()

        let pub = try KeychainEnclaveKeyStore.retainedPublicBytes(entry, buffers: owned.make)
        #expect(pub == nil)
        #expect(owned.count == 1)
        #expect(owned.contents[0] == Data(repeating: 0, count: raw.count), "a cópia no ramo default não saiu zerada")
    }
}
