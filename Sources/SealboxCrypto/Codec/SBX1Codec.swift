import Foundation

/// Erros do decode estrito do wire SBX1 (criptografia.md §7) — parse posicional, falha FECHADO.
enum SBX1DecodeError: Error, Equatable {
    case badMagic
    case unsupportedVersion(UInt8)   // fora de 0x01–0x04
    case reservedFlagsSet            // `flags` ≠ 0: todos os bits são reservados (TASK-130; o bit0 do anexo saiu do fio)
    case truncated                   // faltam bytes (over-read)
    case trailingData                // bytes depois do `ct` (o `ctLength` delimita o único campo variável)
}

/// Encode/decode binário do wire SBX1 (§7). Dono único do formato: o `MessageCipher` produz/consome
/// o `Payload`, este faz o binário. **Decode estrito** (gêmeo do §8): parse posicional, o `ct` é o
/// ÚLTIMO campo — nada depois dele. A assinatura, a época do remetente e o anexo não estão no fio: vão
/// dentro do cifrado (`EpochInnerCodec`, TASK-130). Versions 0x01/0x02/0x03 (1-camada) e **0x04**
/// (Quantum-Hardware, 2-camadas, F3.1): `enc_xw(1120) ‖ enc_sep(1088) ‖ ctLength ‖ outer_ct`.
/// O **encode não falha**: o `Payload` só existe válido (o `init` confere o §7 — auditoria G4, área 1).
///
/// Usa o `ByteReader` compartilhado (Serialization/) — cursor único do kit, extraído na consolidação
/// da Fase 1 (era duplicado aqui e no `CanonicalBundleSerializer`; cada um injeta seu `.truncated`).
struct SBX1Codec {
    static let magic = Data("SBX1".utf8)                     // 4B ASCII
    static let certObjectMagic = Data("SBXB".utf8)     // cert-object é um SBXB (kind 0x02, §8/§11)

    /// `(Nenc, NencSEP, Nsig)` por version (§7). `encSEP` só existe no 0x04 (duplo-envelope);
    /// resultado `nil` ⇒ version inválido. O `Nsig` não é mais do fio: é o tamanho da assinatura DENTRO do cifrado (`EpochInnerCodec`).
    static func sizes(version: UInt8) -> (enc: Int, encSEP: Int?, sig: Int)? {
        switch version {
        case 0x01: return (65, nil, 64)        // P-256 + Ed25519
        case 0x02: return (32, nil, 64)        // X25519 + Ed25519
        case 0x03: return (1120, nil, 3309)    // X-Wing + ML-DSA-65
        case 0x04: return (1120, 1088, 3309)   // X-Wing + ML-KEM768-SEP (enc_sep) + ML-DSA-65 (§7 0x04)
        default:   return nil
        }
    }

    /// Header de 10 bytes — É a AAD literal do HPKE E do envelope SEP (§7): `magic‖version‖flags‖
    /// recipientEpoch`. Dono único: o `encode` o usa como prefixo do wire, o `MessageCipher` como AAD
    /// do seal/open, e a camada externa do 0x04 autentica com ele (os encs NÃO entram aqui — o binding
    /// deles é a assinatura sobre o TBS + o HKDF do envelope, GHP). A época do remetente saiu do header:
    /// vai dentro do cifrado (`EpochInnerCodec`).
    static func aad(version: UInt8, flags: UInt8, recipientEpoch: UInt32) -> Data {
        var h = Data(capacity: 10)
        h.append(magic)
        h.append(version)
        h.append(flags)
        h.append(BE.u32(recipientEpoch))
        return h
    }

    /// Serializa o wire (versions 0x01–0x04). Não confere nada: o `Payload` que chega aqui já é válido por tipo.
    func encode(_ p: Payload) -> Data {
        var out = Data()
        out.append(Self.aad(version: p.version, flags: p.flags, recipientEpoch: p.recipientEpoch))
        out.append(p.encapsulated)
        if let env = p.hardwareEnvelope { out.append(env) }   // enc_sep — só no 0x04 (o init do Payload o garante)
        out.append(BE.u32(UInt32(p.ciphertext.count)))        // ctLength delimita o único campo variável
        out.append(p.ciphertext)
        return out
    }

    func decode(_ data: Data) throws -> Payload {
        var r = ByteReader(data, overread: SBX1DecodeError.truncated)
        guard try r.readBytes(4) == Self.magic else { throw SBX1DecodeError.badMagic }
        let version = try r.readUInt8()
        guard let s = Self.sizes(version: version) else { throw SBX1DecodeError.unsupportedVersion(version) }
        let flags = try r.readUInt8()
        guard flags == 0 else { throw SBX1DecodeError.reservedFlagsSet }
        let recipientEpoch = try r.readUInt32()
        let enc = try r.readBytes(s.enc)
        let hardwareEnvelope = try s.encSEP.map { try r.readBytes($0) }   // enc_sep (0x04)
        let ctLength = Int(try r.readUInt32())
        let ct = try r.readBytes(ctLength)
        guard r.isAtEnd else { throw SBX1DecodeError.trailingData }
        return try Payload(version: version, flags: flags, recipientEpoch: recipientEpoch,
                       encapsulated: enc, ciphertext: ct, hardwareEnvelope: hardwareEnvelope)
    }
}
