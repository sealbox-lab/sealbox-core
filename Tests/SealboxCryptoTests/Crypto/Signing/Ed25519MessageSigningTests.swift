import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6.1 — Ed25519 (assinatura de operação Clássico/Compacto, §5.2).
/// Vetores RFC 8032 §7.1, copiados VERBATIM de https://www.rfc-editor.org/rfc/rfc8032.txt
/// (TEST 1/2/3: SECRET KEY 32B, PUBLIC KEY 32B, MESSAGE, SIGNATURE 64B).
/// _source (R.16 P6 — proveniência machine-readable, par dos JSON de recurso):
///   { "standard": "RFC 8032 §7.1 (Ed25519 test vectors)",
///     "url": "https://www.rfc-editor.org/rfc/rfc8032.txt",
///     "sha256": "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3" }
/// MEDIDO (não assumido): o Ed25519 do CryptoKit é **hedged** — a Apple randomiza o nonce (anti
/// fault-attack), desvia do RFC 8032 §5.1.6 puro → o sign NÃO é byte-equal a vetor. A corretude
/// vem de dois KATs que INDEPENDEM disso (sk→pk, verify do sig oficial) + o roundtrip sign→verify.
@Suite("Ed25519 — assinatura de operação (RFC 8032 §7.1)")
struct Ed25519MessageSigningTests {

    struct Vector { let sk, pk, msg, sig: Data }
    static let vectors: [Vector] = [
        Vector(sk: hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
               pk: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
               msg: Data(),
               sig: hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")),
        Vector(sk: hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
               pk: hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
               msg: hex("72"),
               sig: hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")),
        Vector(sk: hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
               pk: hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
               msg: hex("af82"),
               sig: hex("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
                        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")),
    ]

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    @Test("KAT robusto 1 — sk → pk byte-equal (RFC 8032 §7.1; independe de determinismo)")
    func katSkToPk() throws {
        for v in Self.vectors {
            let pk = try Curve25519.Signing.PrivateKey(rawRepresentation: v.sk).publicKey
            #expect(pk.rawRepresentation == v.pk)
        }
    }

    @Test("KAT robusto 2 — verify(pk, msg, sig) == true (RFC 8032 §7.1; independe de determinismo)")
    func katVerify() throws {
        for v in Self.vectors {
            let pk = try Curve25519.Signing.PublicKey(rawRepresentation: v.pk)
            #expect(pk.isValidSignature(v.sig, for: v.msg))
        }
    }

    @Test("Ed25519 do CryptoKit é HEDGED (não-determinístico) — MEDIDO, não assumido")
    func signingIsHedged() throws {
        // Assinar a mesma (sk,msg) 2x dá assinaturas DIFERENTES: a Apple randomiza o nonce,
        // desviando do nonce determinístico do RFC 8032 §5.1.6. Por isso o sign não é byte-equal a
        // vetor — a corretude vem dos KATs sk→pk + verify (§7.1) e do roundtrip. Se este teste
        // falhar um dia, a Apple voltou a ser determinística → revisar para um KAT byte-equal.
        let sk = Curve25519.Signing.PrivateKey()
        let msg = Data("sealbox-determinism-probe".utf8)
        #expect(try sk.signature(for: msg) != sk.signature(for: msg))
    }

    @Test("roundtrip do MessageSigning — sign(tbs) verifica; tbs trocado e sig adulterada falham")
    func messageSigningRoundtrip() throws {
        let sk = Curve25519.Signing.PrivateKey()
        let signer = Ed25519MessageSigning(privateKey: sk)
        let verifier = Ed25519SignatureVerifying(publicKey: sk.publicKey)
        #expect(signer.algorithm == .ed25519)

        let tbs = Data("to-be-signed".utf8)
        let sig = try signer.sign(tbs)
        #expect(sig.count == 64)
        #expect(verifier.isValidSignature(sig, for: tbs))
        #expect(!verifier.isValidSignature(sig, for: Data("outro tbs".utf8)))
        var tampered = [UInt8](sig); tampered[0] ^= 0x01
        #expect(!verifier.isValidSignature(Data(tampered), for: tbs))
    }
}
