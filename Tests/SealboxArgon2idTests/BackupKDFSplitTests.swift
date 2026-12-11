import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) @testable import SealboxArgon2id

/// G4 r24 (K2-1) — a divisão `key(32) ‖ commitment(32) = Argon2id(…, tag = 64 B)` do `BackupCrypto.derive` (criptografia.md §12) contra o
/// vetor PHC do KAT (`Argon2idKATTests.vectorP1`, o mesmo que o N6 confere no wrapper). O round-trip do backup passaria com `prefix` e
/// `suffix` trocados, ou com o tag de 32 B, porque `seal` e `open` derivam pelo mesmo `derive`; aqui a chave e o commitment são os bytes
/// do vetor externo. Os parâmetros do `derive` são fixos (`SBXKCodec.kdfIterations`/`kdfMemoryKiB`, `tagLength: 64`) e os do KAT são
/// os mesmos: o vetor casa sem alinhamento.
@Suite("BackupCrypto.derive — a divisão chave/commitment contra o vetor PHC (G4 r24)")
struct BackupKDFSplitTests {
    private func derived() throws -> (kEnc: SymmetricKey, commitment: Data) {
        try BackupCrypto(kdf: Argon2id()).derive(secret: BackupSecret(bytes: Argon2idKATTests.password), salt: Argon2idKATTests.salt)
    }

    @Test("kEnc == os 32 primeiros bytes do tag do vetor; commitment == os 32 últimos")
    func splitsTheKnownTag() throws {
        let tag = Argon2idKATTests.vectorP1
        #expect(tag.count == 64)
        let (kEnc, commitment) = try derived()
        #expect(kEnc.withUnsafeBytes { Data($0) } == tag.prefix(32))
        #expect(commitment == tag.suffix(32))
    }

    @Test("o sal entra na derivação: outro sal ⇒ nem a chave nem o commitment do vetor")
    func saltIsPartOfTheDerivation() throws {
        let tag = Argon2idKATTests.vectorP1
        var otherSalt = Argon2idKATTests.salt
        otherSalt[0] ^= 0x01
        let (kEnc, commitment) = try BackupCrypto(kdf: Argon2id()).derive(secret: BackupSecret(bytes: Argon2idKATTests.password), salt: otherSalt)
        #expect(kEnc.withUnsafeBytes { Data($0) } != tag.prefix(32))
        #expect(commitment != tag.suffix(32))
    }
}
