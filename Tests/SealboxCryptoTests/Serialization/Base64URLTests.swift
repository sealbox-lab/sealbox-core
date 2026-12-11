import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// Base64URL — o encoding de FRONTEIRA do wire (§7 "Encoding final"): url-safe, SEM padding, e o decode
/// ESTRITO e CANÔNICO — bijetivo com o encoder (a régua do §8, "cada sequência tem no máximo um parse
/// válido", estendida ao texto). É o dono único das 9 portas de input externo do kit.
///
/// Achado do differential V4 (11/09/2026): o decoder delegava ao `Data(base64Encoded:)` do Foundation,
/// que é LENIENTE — aceitava `=` a mais, ignorava bits residuais e devolvia um 0x00 espúrio para "====".
/// Sem impacto criptográfico (a assinatura cobre o wire, não o texto), mas malleability de encoding: o
/// mesmo wire com várias formas textuais válidas. O Foundation não oferece modo estrito (a única opção é
/// `.ignoreUnknownCharacters`), por isso o decoder é próprio — serialização, não cripto.
@Suite("Base64URL — encoding de fronteira, decode estrito e canônico")
struct Base64URLTests {

    @Test("roundtrip 0…64 bytes — encode sem '=', só alfabeto url-safe; decode devolve os bytes exatos")
    func roundtrip() {
        for n in 0...64 {
            let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) })
            let t = d.base64URLEncodedString()
            #expect(!t.contains("=") && !t.contains("+") && !t.contains("/"), "n=\(n)")
            #expect(Data(base64URLEncoded: t) == d, "n=\(n)")
        }
    }

    @Test("estrito — rejeita '=' (o encoder nunca emite), chars fora do alfabeto, e len ≡ 1 mod 4")
    func rejectsPaddingAndForeignCharacters() {
        for bad in ["QUJD=", "QUJD==", "QUJD===", "====", "Q=UJD", "QUJD+", "QUJD/", "QU JD", "QUJD!",
                    "Q", "QUJDQ", "QUJD\n", "é"] {
            #expect(Data(base64URLEncoded: bad) == nil, "aceitou: \(bad.debugDescription)")
        }
    }

    @Test("canônico — bits residuais não-zero são rejeitados (QR, QUJ); a forma canônica passa (QQ, QUI)")
    func rejectsNonCanonicalResidualBits() {
        #expect(Data(base64URLEncoded: "QQ") == Data([0x41]))          // 'A' — canônico
        #expect(Data(base64URLEncoded: "QUI") == Data([0x41, 0x42]))   // 'AB' — canônico
        #expect(Data(base64URLEncoded: "QR") == nil)                   // mesmo 'A' com bits residuais ≠ 0
        #expect(Data(base64URLEncoded: "QUJ") == nil)                  // mesmo 'AB' com bits residuais ≠ 0
    }

    @Test("TASK-116 (AT8-02) — o decode por bytes dá o MESMO resultado do por String: os vetores de cima, os 0…70 B codificados e cada ASCII sozinho e junto de símbolos válidos")
    func bytesDecoderMatchesStringDecoder() {
        var vectors = ["QUJD=", "QUJD==", "QUJD===", "====", "Q=UJD", "QUJD+", "QUJD/", "QU JD", "QUJD!", "Q", "QUJDQ", "QUJD\n", "é",
                       "QQ", "QUI", "QR", "QUJ", "", "ÿQQ", "QQ\u{2028}"]
        for n in 0...70 {
            vectors.append(Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) }).base64URLEncodedString())
        }
        for byte in UInt8(0)...0x7F {
            let s = String(Character(Unicode.Scalar(byte)))
            vectors += [s, "QQ" + s, "QUJD" + s, s + "QQ", "QUI" + s]
        }
        for v in vectors {
            #expect(Data(base64URLEncodedBytes: Data(v.utf8)) == Data(base64URLEncoded: v), "divergiu: \(v.debugDescription)")
        }
        // a fatia (o índice que não começa em 0, a forma com que o share chega cortado) lê o mesmo
        let padded = Data("  QUI  ".utf8)
        #expect(Data(base64URLEncodedBytes: padded[2..<5]) == Data([0x41, 0x42]))
    }

    @Test("vazio ↔ vazio")
    func empty() {
        #expect(Data().base64URLEncodedString() == "")
        #expect(Data(base64URLEncoded: "") == Data())
        #expect(Data().base64URLEncodedData() == Data())
    }

    @Test("base64URLEncodedData — igual, byte a byte, ao base64URLEncodedString (0…70 e 4095/4096/4097 B, os três restos mod 3) e volta pelo decoder estrito")
    func encodedDataMatchesEncodedString() {
        // 4095 ≡ 0, 4096 ≡ 1 e 4097 ≡ 2 (mod 3): os três tamanhos de borda num bloco de 4 KiB.
        for n in Array(0...70) + [4095, 4096, 4097] {
            let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) })
            let encoded = d.base64URLEncodedData()
            #expect(encoded == Data(d.base64URLEncodedString().utf8), "n=\(n)")
            #expect(encoded.count == (n * 4 + 2) / 3, "n=\(n)")
            let back = Data(base64URLEncoded: String(decoding: encoded, as: UTF8.self))
            #expect(back == d, "n=\(n)")
        }
    }

    @Test("base64URLEncodedData — os 256 valores de byte cobrem os 64 símbolos, inclusive '-' e '_', e nunca saem '+', '/' nem '='")
    func encodedDataCoversTheWholeAlphabet() {
        let all = Data((0...255).map { UInt8($0) })
        let encoded = all.base64URLEncodedData()
        #expect(encoded == Data(all.base64URLEncodedString().utf8))
        #expect(Set(encoded).count == 64)
        #expect(encoded.contains(0x2D) && encoded.contains(0x5F))
        #expect(!encoded.contains(0x2B) && !encoded.contains(0x2F) && !encoded.contains(0x3D))
        #expect(Data(base64URLEncoded: String(decoding: encoded, as: UTF8.self)) == all)
    }
}
