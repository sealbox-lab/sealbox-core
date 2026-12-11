import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Regressão de PLATAFORMA (irmã da `SecureScrubAliasingTests`): mede o **bridging CFData→Data** — o cast `as? Data` de um
/// `CFData`. A questão da auditoria 04/07 (§R.9): o `secureScrub` morde o buffer REAL ou uma cópia de bridging?
///
/// **MEDIDO 04/07 (sim 26.x):** o cast `CFData/NSData as? Data` **materializa storage PRÓPRIO** (o `Data` bridged NÃO
/// compartilha o ponteiro do CFData — medido nos dois casos, imutável e mutável): o scrub de quem casta zera a cópia dele, e o
/// buffer do CFData fica como estava. Se um iOS futuro passar a compartilhar o buffer no cast (o scrub passaria a corromper o
/// CFData vivo, como o `rawRepresentation` das chaves), ESTES testes avisam.
///
/// A leitura do Keychain não passa mais por este cast (G4, 28/09): o `KeychainSecret.take` copia o valor para um buffer próprio e
/// ZERA o buffer do `CFData` da plataforma antes de ele ser solto — provado em `KeychainSecretTests` e, no Keychain real, em
/// `KeychainSecretRealTests` (no alvo do app: o runner do kit não tem Keychain, `errSecMissingEntitlement`). O teste do Keychain
/// real que morava aqui nunca mediu nada no runner do kit (registrava um problema conhecido) e saiu na rodada 14 da G4.
@Suite("SecureScrub — bridging CFData→Data (regressão de plataforma, §R.9)")
struct SecureScrubBridgingTests {

    @Test("CFData IMUTÁVEL (o tipo do SecItemCopyMatching) → cast materializa storage PRÓPRIO; o scrub é real e não toca o buffer do CFData")
    func immutableCFDataBridgingCopies() throws {
        // 32 B: a medição vale para essa faixa — o bridging PODE ter caminho distinto para buffers grandes;
        // quem castar blobs de KBs, medir de novo naquele tamanho.
        let secret = [UInt8](repeating: 0xAB, count: 32)
        let cfData = try #require(CFDataCreate(nil, secret, 32))   // CFDataRef imutável
        let cfPtr = try #require(CFDataGetBytePtr(cfData))

        // withExtendedLifetime: o cfPtr é lido até o FIM do teste — sem isto o ARC pode liberar o
        // CFData após o último uso formal (linha do cast) e o (c) viraria use-after-free em -O.
        try withExtendedLifetime(cfData) {
            let anyResult: AnyObject = cfData                // o CFTypeRef que o copyMatching devolve
            var bridged = try #require(anyResult as? Data)   // o cast `as? Data`

            // (a) MEDIÇÃO: o Data bridged tem buffer PRÓPRIO (≠ ponteiro do CFData). Se um dia passar
            //     a compartilhar, o scrub abaixo corromperia o CFData vivo — este expect vira o alarme.
            let sharesBuffer = bridged.withUnsafeBytes { $0.baseAddress == UnsafeRawPointer(cfPtr) }
            #expect(!sharesBuffer)

            // (b) o scrub é REAL na cópia de quem casta:
            bridged.secureScrub()
            #expect(bridged.allSatisfy { $0 == 0 })

            // (c) o buffer do CFData segue intacto (o scrub da cópia não o toca; a leitura do Keychain o zera pelo `KeychainSecret`):
            #expect(cfPtr[0] == 0xAB && cfPtr[31] == 0xAB)
        }
    }

    @Test("NSMutableData → o cast também COPIA (storage próprio): o scrub morde a nossa cópia — MEDIDO 04/07")
    func mutableNSDataBridgingCopies() {
        let backing = NSMutableData(length: 32)!
        memset(backing.mutableBytes, 0xAB, 32)
        let anyResult: AnyObject = backing
        var bridged = (anyResult as? Data)!

        let sharesBuffer = bridged.withUnsafeBytes { $0.baseAddress == backing.bytes }
        #expect(!sharesBuffer)

        bridged.secureScrub()
        #expect(bridged.allSatisfy { $0 == 0 })
        #expect(backing.bytes.assumingMemoryBound(to: UInt8.self)[0] == 0xAB)   // o dono zela pelo dele
    }
}
