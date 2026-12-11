import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 8b — `HPKEDecrypting` recipient-side, 3 ciphersuites nativas (§7). Round-trip
/// `HPKE.Sender.seal` → `open`, com `info` (setup) e `aad` (open) SEPARADOS; troca de qualquer um
/// faz o `open` falhar (binding — N3).
@Suite("HPKEDecryption — round-trip recipient-side (3 ciphersuites)")
struct HPKEKeyDecryptionTests {
    let info = Data("Sealbox-v1".utf8)
    let aad = Data("header-aad".utf8)
    let pt = Data("mensagem".utf8)

    @Test("Clássico P-256 (DH) — round-trip; aad errado e info errado falham (binding)")
    func classicP256() throws {
        let priv = P256.KeyAgreement.PrivateKey()
        let cs = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
        var sender = try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: info)
        let ct = try sender.seal(pt, authenticating: aad)
        let enc = sender.encapsulatedKey
        let dec = HPKEDHDecryption(privateKey: priv)
        #expect(try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: info, authenticating: aad) == pt)
        #expect(throws: (any Error).self) {   // aad diferente → AEAD falha
            _ = try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: info, authenticating: Data("x".utf8))
        }
        #expect(throws: (any Error).self) {   // info diferente → setup HPKE diverge (N3)
            _ = try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: Data("y".utf8), authenticating: aad)
        }
    }

    @Test("Compacto X25519 (DH/ChaChaPoly) — round-trip")
    func compactX25519() throws {
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let cs = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
        var sender = try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: info)
        let ct = try sender.seal(pt, authenticating: aad)
        let dec = HPKEDHDecryption(privateKey: priv)
        #expect(try dec.open(ciphersuite: cs, encapsulatedKey: sender.encapsulatedKey, ciphertext: ct, info: info, authenticating: aad) == pt)
    }

    @Test("Quantum X-Wing (KEM nativo) — round-trip; aad errado falha")
    func quantumXWing() throws {
        let priv = try XWingMLKEM768X25519.PrivateKey()
        let cs = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
        var sender = try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: info)
        let ct = try sender.seal(pt, authenticating: aad)
        let enc = sender.encapsulatedKey
        let dec = HPKEKEMDecryption(privateKey: priv)
        #expect(try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: info, authenticating: aad) == pt)
        #expect(throws: (any Error).self) {   // aad diferente → AEAD falha
            _ = try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: info, authenticating: Data("x".utf8))
        }
        #expect(throws: (any Error).self) {   // info diferente → setup HPKE diverge (N3 no modo PQ)
            _ = try dec.open(ciphersuite: cs, encapsulatedKey: enc, ciphertext: ct, info: Data("y".utf8), authenticating: aad)
        }
    }
}
