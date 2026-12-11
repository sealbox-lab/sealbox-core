import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Regressão de PLATAFORMA (igual ao `signingIsHedged`): mede o **aliasing de buffer C** do
/// `rawRepresentation` das chaves CryptoKit vs o COW do `Data`. Achado de produção do bloco 8a:
/// `secureScrub` sobre um `Data` que aliasa o buffer da chave a CORROMPE. Se a Apple mudar o aliasing
/// num iOS futuro, estes testes avisam (e o `gera-seed-primeiro` deixa de ser necessário).
/// NB: os casos de aliasing assumem que `publicKey` é RECOMPUTADO da privada (não cached) — hoje é
/// (medido); se um iOS futuro cachear, confirmar aliasing-vs-cache antes de aposentar o gera-seed-primeiro.
@Suite("SecureScrub — aliasing de buffer C (regressão de plataforma)")
struct SecureScrubAliasingTests {

    @Test("Data Swift NORMAL compartilhado: COW protege o original (contrato base do secureScrub)")
    func normalDataIsCOWSafe() {
        let orig = Data([1, 2, 3, 4, 5])
        var shared = orig
        shared.secureScrub()
        #expect(orig == Data([1, 2, 3, 4, 5]))     // o original sobrevive (COW disparou)
        #expect(shared.allSatisfy { $0 == 0 })     // a cópia foi zerada
    }

    @Test("Ed25519 rawRepresentation ALIASA o buffer C: scrub do derivado corrompe a chave")
    func ed25519RawAliasesBuffer() {
        let k = Curve25519.Signing.PrivateKey()
        let before = k.publicKey.rawRepresentation
        var derived = k.rawRepresentation
        derived.secureScrub()
        // comportamento ATUAL (medido): aliasa → corrompe. Se passar a == , a Apple corrigiu o aliasing.
        #expect(k.publicKey.rawRepresentation != before)
    }

    @Test("X25519 (Curve25519.KeyAgreement) rawRepresentation: MEDE o aliasing (mesma família)")
    func x25519RawAliasesBuffer() {
        let k = Curve25519.KeyAgreement.PrivateKey()
        let before = k.publicKey.rawRepresentation
        var derived = k.rawRepresentation
        derived.secureScrub()
        #expect(k.publicKey.rawRepresentation != before)   // hipótese: aliasa igual ao Ed25519
    }

    @Test("ML-DSA-65 seedRepresentation COPIA (buffer próprio): scrub do derivado NÃO corrompe a chave")
    func mldsaSeedRepCopies() throws {
        let k = try MLDSA65.PrivateKey()
        let before = k.publicKey.rawRepresentation
        var seed = k.seedRepresentation
        seed.secureScrub()
        #expect(k.publicKey.rawRepresentation == before)   // ML-DSA copia (≠ Ed25519/X25519) → o `var seed = …` direto é seguro
    }

    @Test("X-Wing seedRepresentation: MEDIÇÃO — copia (como ML-DSA) ou aliasa (como Curve25519)?")
    func xwingSeedRepMeasured() throws {
        let k = try XWingMLKEM768X25519.PrivateKey()
        let pubBefore = k.publicKey.rawRepresentation
        let encap = try k.publicKey.encapsulate()   // ANTES do scrub — o medidor FUNCIONAL
        var seed = k.seedRepresentation
        seed.secureScrub()
        // Medidor funcional (independe de cache de pública): se o scrub corrompeu a privada viva,
        // o decapsulate diverge (implicit rejection do ML-KEM) ou lança.
        let ss = try k.decapsulate(encap.encapsulated)
        let match = ss.withUnsafeBytes { Data($0) } == encap.sharedSecret.withUnsafeBytes { Data($0) }
        // MEDIDO 10/06 (sim 26.5/23F77): COPIA, como o ML-DSA (pubIntacta=true ssMatch=true) →
        // o `var seed = kemQuantum.seedRepresentation` direto do KeychainEnclaveKeyStore é seguro.
        // Se este teste FALHAR, a Apple mudou p/ aliasing → trocar o call-site p/ scrubbableCopyOf.
        #expect(match)
        #expect(k.publicKey.rawRepresentation == pubBefore)
    }

    @Test("Data(scrubbableCopyOf:) materializa buffer próprio → scrub NÃO corrompe a chave")
    func scrubbableCopyIsolates() {
        let k = Curve25519.Signing.PrivateKey()
        let before = k.publicKey.rawRepresentation
        var iso = Data(scrubbableCopyOf: k.rawRepresentation)
        #expect(iso == k.rawRepresentation)        // cópia fiel antes do scrub
        iso.secureScrub()
        #expect(k.publicKey.rawRepresentation == before)   // a chave sobrevive
        #expect(iso.allSatisfy { $0 == 0 })                // a cópia foi zerada
    }

    @Test("o SymmetricKey(data:) COPIA os bytes de origem (medido 27/09): zerar a memória de onde a chave, o SecureText e o BackupSecret foram construídos não muda nenhum deles — a premissa em que todo corpo decifrado conta ao zerar a origem depois de construir o SecureText (G4, área 1, rodada 7)")
    func symmetricKeyInitCopies() {
        let n = 48
        let bytes = (0..<n).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 0x61) }
        func fresh() -> UnsafeMutableRawBufferPointer {
            let b = UnsafeMutableRawBufferPointer.allocate(byteCount: n, alignment: 1)
            b.copyBytes(from: bytes)
            return b
        }
        let (kb, tb, sb) = (fresh(), fresh(), fresh())
        defer { [kb, tb, sb].forEach { $0.deallocate() } }
        let key = SymmetricKey(data: Data(bytesNoCopy: kb.baseAddress!, count: n, deallocator: .none))
        let text = SecureText(Data(bytesNoCopy: tb.baseAddress!, count: n, deallocator: .none))
        let secret = BackupSecret(bytes: Data(bytesNoCopy: sb.baseAddress!, count: n, deallocator: .none))
        let alias = Data(bytesNoCopy: sb.baseAddress!, count: n, deallocator: .none)   // o controle: um Data que ALIASA a origem
        for b in [kb, tb, sb] { b.initializeMemory(as: UInt8.self, repeating: 0) }   // a origem zerada direto na memória
        #expect(alias.allSatisfy { $0 == 0 }, "o controle não viu a zeragem: o teste não pegaria um alias")
        #expect(key.withUnsafeBytes { Data($0) } == Data(bytes), "a chave mudou com a origem: o SymmetricKey aliasa")
        #expect(text.withText { $0 } == String(decoding: bytes, as: UTF8.self), "o SecureText mudou com a origem")
        #expect(secret.withBytes { Data($0) } == Data(bytes), "o BackupSecret mudou com a origem")
    }
}
