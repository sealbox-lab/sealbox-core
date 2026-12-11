import Foundation

/// base64 **url-safe** sem padding (RFC 4648 §5) — o encoding de fronteira do wire SBX1 pro clipboard
/// (§7: `EncryptedPayload.text` começa com o magic interno após decodar).
extension Data {
    @_spi(SealboxInternal) public func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// O MESMO texto do `base64URLEncodedString()`, em bytes, escrito direto num `Data` zerável — sem `String` nem a ponte
    /// NSString do `replacingOccurrences` no caminho (cada uma deixaria uma cópia viva que não se zera). Para o texto de um
    /// segredo em claro (o share de chave, §12.6); o texto cifrado ou público segue pelo `base64URLEncodedString()`.
    /// A capacidade exata (`⌈4n/3⌉` sem padding) sai de uma vez só: sem realocação, nenhum bloco antigo com o segredo fica para trás.
    /// O alfabeto é o de RFC 4648 §5, o mesmo que o decoder estrito abaixo lê.
    @_spi(SealboxInternal) public func base64URLEncodedData() -> Data {
        func symbol(_ v: UInt8) -> UInt8 {
            switch v {
            case 0...25: return 0x41 + v            // 0…25 → A–Z
            case 26...51: return 0x61 + (v - 26)    // 26…51 → a–z
            case 52...61: return 0x30 + (v - 52)    // 52…61 → 0–9
            case 62: return 0x2D                    // '-'
            default: return 0x5F                    // 63 → '_'
            }
        }
        var out = Data(count: (count * 4 + 2) / 3)
        withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            out.withUnsafeMutableBytes { (text: UnsafeMutableRawBufferPointer) in
                var i = 0
                var o = 0
                while i + 3 <= input.count {
                    let group = (UInt32(input[i]) << 16) | (UInt32(input[i + 1]) << 8) | UInt32(input[i + 2])
                    text[o] = symbol(UInt8(truncatingIfNeeded: group >> 18) & 0x3F)
                    text[o + 1] = symbol(UInt8(truncatingIfNeeded: group >> 12) & 0x3F)
                    text[o + 2] = symbol(UInt8(truncatingIfNeeded: group >> 6) & 0x3F)
                    text[o + 3] = symbol(UInt8(truncatingIfNeeded: group) & 0x3F)
                    i += 3
                    o += 4
                }
                switch input.count - i {
                case 1:
                    let group = UInt32(input[i]) << 4                    // 8 bits + 4 zeros → 2 símbolos
                    text[o] = symbol(UInt8(truncatingIfNeeded: group >> 6) & 0x3F)
                    text[o + 1] = symbol(UInt8(truncatingIfNeeded: group) & 0x3F)
                case 2:
                    let group = (UInt32(input[i]) << 10) | (UInt32(input[i + 1]) << 2)   // 16 bits + 2 zeros → 3 símbolos
                    text[o] = symbol(UInt8(truncatingIfNeeded: group >> 12) & 0x3F)
                    text[o + 1] = symbol(UInt8(truncatingIfNeeded: group >> 6) & 0x3F)
                    text[o + 2] = symbol(UInt8(truncatingIfNeeded: group) & 0x3F)
                default: break
                }
            }
        }
        return out
    }

    /// Decode ESTRITO e CANÔNICO — bijetivo com o encoder (a régua do §8, "cada sequência tem no máximo
    /// um parse válido", estendida ao texto de fronteira). Rejeita: `=` (o encoder nunca emite), qualquer
    /// byte fora do alfabeto url-safe (inclusive espaço/quebra de linha — o trimming é dos call sites, não
    /// do decoder), comprimento ≡ 1 mod 4, e **bits residuais não-zero** do último símbolo (a mesma
    /// sequência de bytes tem UMA forma textual). Implementação própria porque o `Data(base64Encoded:)`
    /// do Foundation é LENIENTE (aceitava `=` a mais, ignorava os bits residuais e devolvia um 0x00
    /// espúrio para "====") e não oferece modo estrito — achado do differential V4 (11/09/2026), medido em
    /// `Base64URLTests`. É serialização, não cripto (mesma classe do `ByteReader`/`LengthPrefix`).
    @_spi(SealboxInternal) public init?(base64URLEncoded string: String) {
        guard let out = Self.base64URLDecoded(string.utf8) else { return nil }
        self = out
    }

    /// O MESMO decode estrito, lido direto dos bytes do texto (TASK-116, AT8-02): para o texto de um segredo em claro (o share de
    /// chave, §12.6), que mora num `Data` zerável e não passa por `String` nem por `[UInt8]` (nenhum dos dois se zera). O laço e o
    /// alfabeto são os mesmos da forma por `String`: uma regra, um dono. Quem chama zera o texto e o resultado.
    @_spi(SealboxInternal) public init?(base64URLEncodedBytes text: Data) {
        guard let out = Self.base64URLDecoded(text) else { return nil }
        self = out
    }

    /// O laço do decode estrito, sobre os bytes UTF-8 do texto, sem cópia deles (a `String.UTF8View` ou o `Data` de quem chama).
    private static func base64URLDecoded<Bytes: Collection>(_ utf8: Bytes) -> Data? where Bytes.Element == UInt8 {
        if utf8.count % 4 == 1 { return nil }                  // nenhum comprimento válido deixa 1 símbolo
        var out = Data(capacity: utf8.count * 3 / 4)
        var acc: UInt32 = 0
        var bits = 0
        for c in utf8 {
            let v: UInt32
            switch c {
            case 0x41...0x5A: v = UInt32(c - 0x41)             // A–Z → 0…25
            case 0x61...0x7A: v = UInt32(c - 0x61) + 26        // a–z → 26…51
            case 0x30...0x39: v = UInt32(c - 0x30) + 52        // 0–9 → 52…61
            case 0x2D: v = 62                                  // '-'
            case 0x5F: v = 63                                  // '_'
            default: return nil                                // '=', '+', '/', espaço, tudo o mais
            }
            acc = (acc << 6) | v                               // só os `bits` baixos são lidos; o resto cai
            bits += 6
            if bits >= 8 {
                bits -= 8
                out.append(UInt8(truncatingIfNeeded: acc >> UInt32(bits)))
            }
        }
        if bits > 0 && (acc & ((1 << UInt32(bits)) - 1)) != 0 { return nil }   // canonicidade
        return out
    }
}
