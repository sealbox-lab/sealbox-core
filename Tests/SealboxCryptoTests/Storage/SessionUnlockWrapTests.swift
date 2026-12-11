import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O EMBRULHO pela SUK (11/07) — o `wrap`/`unwrap` que a K de backup e as chaves de sessão
/// (metadataKey/draftKey) passaram a usar: AES-GCM sob a SUK, item SEM AC próprio. O gate
/// biométrico da SUK é device/F7; aqui a ESTRUTURA do embrulho, que os testes de backup só
/// exercitavam de fora (o roundtrip abre): o CONTROLE NÃO-VÁCUO (R.17 W3) — provar que o wrap
/// CIFRA de verdade (um wrap-vácuo que gravasse em claro passaria no roundtrip), que o AAD separa
/// os domínios (anti-swap entre accounts) e que o AEAD falha FECHADO a tamper.
@Suite("SessionUnlock.wrap — o embrulho AES-GCM sob a SUK (não-vácuo, roundtrip, AAD anti-swap, tamper)")
struct SessionUnlockWrapTests {

    @Test("wrap CIFRA (não-vácuo): o combined NÃO contém o plaintext em claro; unwrap devolve o EXATO")
    func wrapEncryptsAndRoundtrips() throws {
        let suk = SessionUnlock(itemStore: InMemoryKeychainItemStore(), beforeFetch: {})
        // Sentinela reconhecível — o análogo do sal‖K‖commitment que o BackupService embrulha.
        let secret = Data((0..<64).map { UInt8(0xA0 &+ ($0 % 16)) })
        let combined = try suk.wrap(secret, aad: "backup.cachedkey.wrapped")

        // NÃO-VÁCUO: o embrulho não são os bytes crus — o sentinela não aparece em claro.
        #expect(combined.range(of: secret) == nil)
        #expect(combined.count > secret.count)   // nonce(12) + ct + tag(16)
        // CONTROLE POSITIVO: a MESMA busca ACHA o sentinela quando ele está de fato presente.
        #expect((Data([0x00]) + secret).range(of: secret) != nil)

        // ROUNDTRIP: unwrap com o MESMO aad devolve o plaintext exato (a mesma SUK cacheada).
        #expect(try suk.unwrap(combined, aad: "backup.cachedkey.wrapped") == secret)
    }

    @Test("AAD anti-swap: o blob de um account NÃO abre sob outro aad — falha FECHADA")
    func aadPreventsSwap() throws {
        let suk = SessionUnlock(itemStore: InMemoryKeychainItemStore(), beforeFetch: {})
        let secret = Data(repeating: 0x5A, count: 32)
        let combined = try suk.wrap(secret, aad: "account.A")
        #expect(throws: SessionUnlock.Failure.corruptedKey) {
            _ = try suk.unwrap(combined, aad: "account.B")
        }
    }

    @Test("tamper: 1 bit virado no combined → unwrap falha FECHADO (o AEAD detecta)")
    func tamperFailsClosed() throws {
        let suk = SessionUnlock(itemStore: InMemoryKeychainItemStore(), beforeFetch: {})
        let secret = Data(repeating: 0x33, count: 48)
        var combined = [UInt8](try suk.wrap(secret, aad: "acc"))
        combined[combined.count / 2] ^= 0x01
        #expect(throws: SessionUnlock.Failure.corruptedKey) {
            _ = try suk.unwrap(Data(combined), aad: "acc")
        }
    }
}
