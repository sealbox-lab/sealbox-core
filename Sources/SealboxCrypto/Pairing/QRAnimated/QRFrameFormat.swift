import Foundation

/// CRC-32/ISO-HDLC (poly `0xEDB88320` refletido, init/xorout `0xFFFFFFFF`) — o **message-id** do
/// frame (§9, construção do BC-UR/Multipart UR). **Não é digest cripto e não precisa ser**: a
/// autenticidade/integridade do bundle são do decode estrito §8 + `CompositeVerify` PÓS-remontagem;
/// o CRC só demultiplexa fontes e detecta corrupção (um id criptográfico viajaria igualmente em
/// claro e copiável — §9). Implementação própria com KAT = checksum, não primitiva inventada.
enum CRC32 {
    private static let table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) == 1 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        return c
    }

    /// O passo do laço: o estado incremental (parte de `0xFFFF_FFFF`; o valor final é `estado ^ 0xFFFF_FFFF`) — o decoder o
    /// estende byte a byte para achar o corte do último chunk em O(n) (§9).
    static func update(_ crc: UInt32, _ byte: UInt8) -> UInt32 {
        table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
    }

    static func checksum(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data { crc = update(crc, byte) }
        return crc ^ 0xFFFF_FFFF
    }
}

/// Formato canônico do frame (§9, revisto 10/07): `"SBXQ:" ‖ crc32-hex8-lowercase ‖ ":" ‖ i ‖ "/"
/// ‖ N ‖ ":" ‖ base64url(chunk)` — o frame INTEIRO é ASCII. O chunk viajava BINÁRIO CRU e era
/// ILEGÍVEL por construção no canal de leitura da plataforma: AVMetadata `stringValue` e Vision
/// `payloadStringValue` devolvem String — payload não-textual → nil (PROVADO por sonda Vision
/// rev1: binário results=1/str=nil; base64url fiel). O alfabeto é o da casa (tudo que o Sealbox
/// cola/lê compartilha). `i` 1-based; `i`/`N` com 1-3 dígitos (N ≤ 999). O `decode` é
/// **oportunista**: `nil` para o que não é frame válido (base64url quebrado incluso) — descarte
/// normal de câmera, não condição excepcional (a tolerância a frame corrompido da §9).
enum QRFrameFormat {
    struct Frame: Equatable {
        let crc: UInt32
        let index: Int
        let total: Int
        let chunk: Data
    }

    static func encode(_ frame: Frame) -> Data {
        var out = Data("SBXQ:".utf8)
        out.append(Data(String(format: "%08x", frame.crc).utf8))
        out.append(Data(":\(frame.index)/\(frame.total):".utf8))
        out.append(Data(frame.chunk.base64URLEncodedString().utf8))
        return out
    }

    static func decode(_ data: Data) -> Frame? {
        let bytes = [UInt8](data)
        guard bytes.count > 16 else { return nil }                       // mínimo: header + 1B de chunk
        guard Data(bytes[0..<5]) == Data("SBXQ:".utf8) else { return nil }
        guard let crc = hex8(bytes[5..<13]), bytes[13] == UInt8(ascii: ":") else { return nil }
        guard let (index, afterIndex) = int1to3(bytes, from: 14, upTo: UInt8(ascii: "/")) else { return nil }
        guard let (total, afterTotal) = int1to3(bytes, from: afterIndex, upTo: UInt8(ascii: ":")) else { return nil }
        guard (1...999).contains(total), (1...999).contains(index),     // seq 1..999 (fountain: seq > N = mistura, §9)
              afterTotal < bytes.count else { return nil }               // chunk não-vazio
        // O chunk é base64url ASCII (10/07): decode estrito — não-decodável/vazio = frame inválido.
        guard let text = String(data: Data(bytes[afterTotal...]), encoding: .ascii),
              let chunk = Data(base64URLEncoded: text), !chunk.isEmpty else { return nil }
        return Frame(crc: crc, index: index, total: total, chunk: chunk)
    }

    /// 8 dígitos hex LOWERCASE (o canônico que o encode emite — decode estrito, espírito §8).
    private static func hex8(_ slice: ArraySlice<UInt8>) -> UInt32? {
        var value: UInt32 = 0
        for byte in slice {
            let digit: UInt32
            switch byte {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = UInt32(byte - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = UInt32(byte - UInt8(ascii: "a") + 10)
            default: return nil
            }
            value = (value << 4) | digit
        }
        return value
    }

    /// Inteiro ASCII de 1-3 dígitos terminado por `terminator`; devolve (valor, posição pós-terminator).
    /// Decode estrito do CANÔNICO (como o `hex8`): zero à esquerda rejeitado — 1-999 nunca começa
    /// com '0', e o encode nunca o emite (nota da conferência F4.1).
    private static func int1to3(_ bytes: [UInt8], from start: Int, upTo terminator: UInt8) -> (Int, Int)? {
        guard start < bytes.count, bytes[start] != UInt8(ascii: "0") else { return nil }
        var value = 0, pos = start
        while pos < bytes.count, bytes[pos] != terminator {
            guard (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(bytes[pos]), pos - start < 3 else { return nil }
            value = value * 10 + Int(bytes[pos] - UInt8(ascii: "0"))
            pos += 1
        }
        guard pos > start, pos < bytes.count else { return nil }   // ≥1 dígito e o terminator presente
        return (value, pos + 1)
    }
}
