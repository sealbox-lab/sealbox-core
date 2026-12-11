import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Decisão 1.11 (cravada 09/06): a chave de backup É a frase de recuperação de 24 palavras (256 bits,
/// BIP-39) — senha humana é IRREPRESENTÁVEL no tipo (sem `Kind`/`case password`): uma senha fraca
/// reabriria o brute-force offline do blob iCloud intimado (criptografia.md §12).
@Suite("BackupSecret — entropia da frase (decisão 1.11)")
struct BackupSecretTests {

    @Test("withBytes devolve a entropia original; não há Kind — senha não é modelável")
    func roundTrip() {
        let entropy = Data((0..<32).map(UInt8.init))   // a view: frase BIP-39 → entropia 256b → bytes
        let secret = BackupSecret(bytes: entropy)
        let recovered = secret.withBytes { Data($0) }
        #expect(recovered == entropy)
    }
}
