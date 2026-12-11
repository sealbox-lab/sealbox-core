import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(TestSupport) @testable import SealboxArgon2id

/// F4.5 — VaultCrypto + SBXVCodec (§12.5): AEAD committing encrypt-to-self — SEM KEM/HPKE/
/// assinatura (a vaultKey já autentica), SEM Argon2id. Key-commitment
/// via HKDF (transform UtC, Bellare–Hoang): `(K_enc, commit) = HKDF-SHA3-256(vaultKey,
/// info: "Sealbox v1 SBXV commit"‖aeadID‖keyId)` — CMT-1 (o compromisso é com a chave; o aeadID e o keyId entram na derivação), commit verificado
/// CONSTANT-TIME antes de decifrar (fecha invisible-salamanders de detentor malicioso).
@Suite("VaultCrypto + SBXVCodec — AEAD committing UtC (§12.5)")
struct VaultCryptoTests {
    let crypto = VaultCrypto()
    let keyA = SymmetricKey(size: .bits256)
    let keyB = SymmetricKey(size: .bits256)
    let keyId = Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])   // 8B fixo (v1; faixa 4–8 da §12.5)

    @Test("N25-core — round-trip byte-a-byte; wire SBXV = magic‖version‖aeadID‖keyId(8)‖commit(32)‖box")
    func roundTripAndWire() throws {
        let pt = Data("segredo só meu 🔒".utf8)
        let sbxv = try crypto.seal(pt, vaultKey: keyA, keyId: keyId)
        #expect(try crypto.open(sbxv, vaultKey: keyA).text == pt)
        // O wire (§12.5): header de 46B + box.combined (nonce 12 ‖ ct ‖ tag 16).
        #expect(sbxv.prefix(4) == Data("SBXV".utf8))
        #expect(sbxv[4] == 0x01)                                   // version
        #expect(sbxv[5] == 0x01)                                   // aeadID 0x01 = AES-256-GCM (v1)
        #expect(sbxv.subdata(in: 6..<14) == keyId)
        #expect(sbxv.count == 46 + 12 + pt.count + 16)
    }

    @Test("UtC determinístico — mesmo (chave, aeadID, keyId) ⇒ mesmo commit; keyId diferente ⇒ commit diferente (CMT-1)")
    func commitBindsContext() throws {
        let s1 = try crypto.seal(Data("x".utf8), vaultKey: keyA, keyId: keyId)
        let s2 = try crypto.seal(Data("y".utf8), vaultKey: keyA, keyId: keyId)
        #expect(s1.subdata(in: 14..<46) == s2.subdata(in: 14..<46))          // commit é da (chave,ctx), não do conteúdo
        let otherId = Data(repeating: 0xAB, count: 8)
        let s3 = try crypto.seal(Data("x".utf8), vaultKey: keyA, keyId: otherId)
        #expect(s1.subdata(in: 14..<46) != s3.subdata(in: 14..<46))          // keyId entra no commit
    }

    @Test("commit detecta CHAVE ERRADA antes do AEAD — .commitMismatch tipado (o invisible-salamander morre aqui)")
    func wrongKeyFailsAtCommit() throws {
        let sbxv = try crypto.seal(Data("p/ A".utf8), vaultKey: keyA, keyId: keyId)
        #expect(throws: VaultCryptoError.commitMismatch) {
            _ = try crypto.open(sbxv, vaultKey: keyB)              // keyId igual, chave outra
        }
    }

    @Test("header INTEIRO na AAD — adulterar aeadID/keyId/commit/box → falha fechada (N26-parte)")
    func headerIsAuthenticated() throws {
        let sbxv = try crypto.seal(Data("aad".utf8), vaultKey: keyA, keyId: keyId)
        var t1 = sbxv; t1[6] ^= 0xFF                               // keyId → commit não bate (contexto mudou)
        #expect(throws: VaultCryptoError.commitMismatch) { _ = try crypto.open(t1, vaultKey: keyA) }
        var t2 = sbxv; t2[20] ^= 0x01                              // commit → mismatch direto
        #expect(throws: VaultCryptoError.commitMismatch) { _ = try crypto.open(t2, vaultKey: keyA) }
        var t3 = sbxv; t3[sbxv.count - 1] ^= 0x01                  // tag do box → AEAD falha
        #expect(throws: VaultCryptoError.decryptionFailed) { _ = try crypto.open(t3, vaultKey: keyA) }
        var t4 = sbxv; t4[5] = 0x02                                // aeadID não-suportado (v1 = só 0x01)
        #expect(throws: SBXVDecodeError.unsupportedAEAD(0x02)) { _ = try crypto.open(t4, vaultKey: keyA) }
    }

    @Test("decode ESTRITO — magic/version/truncado rejeitados tipados (gêmeo dos outros wires)")
    func strictDecode() throws {
        let sbxv = try crypto.seal(Data("ok".utf8), vaultKey: keyA, keyId: keyId)
        #expect(throws: SBXVDecodeError.badMagic) {
            _ = try crypto.open(Data("XXXX".utf8) + sbxv.dropFirst(4), vaultKey: keyA)
        }
        var v = sbxv; v[4] = 0x09
        #expect(throws: SBXVDecodeError.unsupportedVersion(0x09)) { _ = try crypto.open(v, vaultKey: keyA) }
        #expect(throws: SBXVDecodeError.truncated) { _ = try crypto.open(sbxv.prefix(40), vaultKey: keyA) }
        #expect(throws: SBXVDecodeError.truncated) { _ = try crypto.open(sbxv.prefix(50), vaultKey: keyA) }   // header ok, box < nonce+tag
    }

    @Test("isConstantTimeEqual — igual/diferente/comprimentos (o comparador do commit, §8.5)")
    func constantTimeEqual() {
        let a = Data(repeating: 0x42, count: 32)
        #expect(isConstantTimeEqual(a, Data(repeating: 0x42, count: 32)))
        var b = a; b[31] ^= 0x01
        #expect(!isConstantTimeEqual(a, b))
        var c = a; c[0] ^= 0x80
        #expect(!isConstantTimeEqual(a, c))
        #expect(!isConstantTimeEqual(a, a.prefix(31)))
    }
}
