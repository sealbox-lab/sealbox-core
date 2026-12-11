import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) @testable import SealboxArgon2id

/// G4 r27 (K2-2) — a senha vazia no Argon2id. Medido: o `deriveKey` com a senha vazia, o sal e os parâmetros válidos NÃO caía —
/// derivava uma chave (o ponteiro do buffer vazio não veio nil no runner). Mesmo assim a senha vazia não é frase de recuperação, e o
/// wrapper recusa antes de entregar ao C um ponteiro que o Swift não garante não-nil: `emptyPassword`. Suíte própria, fora da
/// `Argon2idKATTests` (presa no `pins.lock`).
@Suite("Argon2id — a senha vazia é recusada (G4 r27 K2-2)")
struct Argon2idEmptyPasswordTests {
    @Test("a senha vazia, com o sal e os parâmetros válidos, é .emptyPassword (mutante: o guard tirado deriva uma chave); a senha de 1 byte, com os mesmos, deriva — o guard recusa o vazio, não os parâmetros")
    func emptyPasswordIsRefused() throws {
        #expect(throws: KeyDerivationError.emptyPassword) {
            _ = try Argon2id().deriveKey(password: Data(), salt: Argon2idKATTests.salt, iterations: 1, memoryKiB: 8, tagLength: 64)
        }
        let key = try Argon2id().deriveKey(password: Data([0x61]), salt: Argon2idKATTests.salt, iterations: 1, memoryKiB: 8, tagLength: 64)
        #expect(key.bitCount == 64 * 8)
    }
}
