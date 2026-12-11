import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// `PublicKey` é a unidade de serialização (bloco 4). Confere o mapeamento canônico
/// de `typeTag` e os tamanhos da `rawRepresentation` — que também validam empiricamente
/// os tamanhos cravados em criptografia.md §8 e os métodos CryptoKit reais.
@Suite("PublicKey — type_tag + tamanhos canônicos (§8)")
struct PublicKeyTests {

    @Test("type_tags estritamente crescentes 0x01–0x06")
    func typeTags() throws {
        #expect(PublicKey.p256(P256.KeyAgreement.PrivateKey().publicKey).typeTag == 0x01)
        #expect(PublicKey.curve25519(Curve25519.KeyAgreement.PrivateKey().publicKey).typeTag == 0x02)
        #expect(PublicKey.xwing(try XWingMLKEM768X25519.PrivateKey().publicKey).typeTag == 0x03)
        #expect(PublicKey.ed25519(Curve25519.Signing.PrivateKey().publicKey).typeTag == 0x04)
        #expect(PublicKey.mldsa65(try MLDSA65.PrivateKey().publicKey).typeTag == 0x05)
        #expect(PublicKey.mlkem768(try MLKEM768.PrivateKey().publicKey).typeTag == 0x06)
    }

    @Test("rawRepresentation com os tamanhos canônicos do §8")
    func canonicalSizes() throws {
        // P-256 comprimida (SEC1) = 33B; X25519 = 32B; X-Wing = 1216B;
        // Ed25519 = 32B; ML-DSA-65 pub = 1952B; ML-KEM-768 pub = 1184B.
        #expect(PublicKey.p256(P256.KeyAgreement.PrivateKey().publicKey).rawRepresentation.count == 33)
        #expect(PublicKey.curve25519(Curve25519.KeyAgreement.PrivateKey().publicKey).rawRepresentation.count == 32)
        #expect(PublicKey.xwing(try XWingMLKEM768X25519.PrivateKey().publicKey).rawRepresentation.count == 1216)
        #expect(PublicKey.ed25519(Curve25519.Signing.PrivateKey().publicKey).rawRepresentation.count == 32)
        #expect(PublicKey.mldsa65(try MLDSA65.PrivateKey().publicKey).rawRepresentation.count == 1952)
        #expect(PublicKey.mlkem768(try MLKEM768.PrivateKey().publicKey).rawRepresentation.count == 1184)
    }
}
