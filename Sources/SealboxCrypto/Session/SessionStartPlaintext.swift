import CryptoKit
import Foundation

/// Erros do plaintext do INÍCIO — falha FECHADA, tipada.
enum SessionStartPlaintextError: Error, Equatable {
    case shortLP          // `LP` incompleto (comprimento estourado)
    case badSignature     // assinatura fora do tamanho do modo
    case badHash          // `h_corpo_assinado` que não é ausente (0 B) nem um SHA3-256 (32 B)
}

/// O plaintext do INÍCIO (§19.17.1): `LP(assinatura_do_início) ‖ LP(h_corpo_assinado) ‖ corpo`. A assinatura saiu do fio e viaja
/// aqui dentro, igual em toda mensagem de um começo ainda não reconhecido; `h_corpo_assinado` é o SHA3-256 do corpo quando o começo
/// nasceu com `SBXS` (§19.17.2) e ausente (comprimento zero) nos demais. O `corpo` é o `kind(1) ‖ body` do `SessionBodyCodec`, e é
/// tudo o que sobra depois dos dois `LP` — quem o decodifica é o codec dele.
enum SessionStartPlaintext {
    /// Monta o plaintext num buffer só, no tamanho exato: a assinatura e o `corpo` vão direto (o `lp` faria de cada um uma cópia que
    /// morreria sem zeragem — a assinatura do início o estado trata como segredo, §19.14).
    static func encode(signature: Data, signedBodyHash: Data?, body: Data) -> Data {
        let hash = signedBodyHash ?? Data()
        return Data(concatenating: [BE.u32(UInt32(signature.count)), signature, BE.u32(UInt32(hash.count)), hash, body])
    }

    /// Parse ESTRITO e posicional pelo `PlaintextReader` (no lugar; o `ByteReader` copiaria o plaintext para um array que morre sem
    /// zeragem), em duas passadas: a primeira só por índices — os dois `LP`, a assinatura no tamanho do modo, o h ausente ou de 32 B —,
    /// a segunda, que copia, só depois de tudo valer, e ela já não pode falhar: nenhum caminho de erro fica com a assinatura copiada (o
    /// estado a trata como segredo, §19.14). Devolve a assinatura, o hash e o `corpo` em cópias com buffer próprio, que quem chama zera.
    static func decode(_ plaintext: Data, mode: CryptoMode, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws
        -> (signature: Data, signedBodyHash: Data?, body: Data) {
        var r = PlaintextReader(plaintext, overread: SessionStartPlaintextError.shortLP, buffers: buffers)
        _ = try validated(r, mode: mode)
        let signature = try r.readBytes(Int(try r.readUInt32()))
        let hash = try r.readBytes(Int(try r.readUInt32()))
        return (signature, hash.isEmpty ? nil : hash, try r.readToEnd())
    }

    /// O início inteiro (§19.17.1, §19.17.2): o plaintext e o corpo dele (`SessionBodyCodec`), validados juntos antes de qualquer cópia — o
    /// corpo se decodifica primeiro, de uma fatia (sem cópia), e ele mesmo valida antes de copiar; só depois a assinatura e o h saem em
    /// cópia, e isso já não pode falhar. Nenhum caminho de erro fica com a assinatura copiada. Devolve também o SHA3-256 do corpo como
    /// veio (o h do `SBXS` confere contra ele). A porta `admit` recebe o kind (o 1º byte do corpo), o h assinado e o SHA3 do corpo,
    /// todos de fatias, e decide ANTES de qualquer cópia — a guarda do `SBXS` (§19.17.2) recusa sem copiar nada.
    static func decodeWithBody(_ plaintext: Data, mode: CryptoMode, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap,
                               admit: (_ kind: UInt8?, _ signedBodyHash: Data?, _ bodyHash: Data) throws -> Void)
        throws -> (signature: Data, signedBodyHash: Data?, body: SessionBody, bodyHash: Data) {
        var r = PlaintextReader(plaintext, overread: SessionStartPlaintextError.shortLP, buffers: buffers)
        let (at, signedBodyHash) = try validated(r, mode: mode)
        let rest = at.remainder
        let bodyHash = Data(SHA3_256.hash(data: rest))
        try admit(rest.first, signedBodyHash, bodyHash)
        let body = try SessionBodyCodec.decode(rest, buffers: buffers)
        let signature = try r.readBytes(Int(try r.readUInt32()))
        let hash = try r.readBytes(Int(try r.readUInt32()))
        return (signature, hash.isEmpty ? nil : hash, body, bodyHash)
    }

    /// A 1ª passada, só por índices: os dois `LP`, a assinatura no tamanho do modo, o h ausente ou de 32 B. Devolve o cursor no corpo e o
    /// h como fatia (sem cópia; `nil` se ausente).
    private static func validated(_ r: PlaintextReader, mode: CryptoMode) throws -> (body: PlaintextReader, signedBodyHash: Data?) {
        var probe = r
        let signatureLength = Int(try probe.readUInt32())
        try probe.skip(signatureLength)
        guard signatureLength == SessionEnvelopeCodec.sizes(mode: mode).sig else { throw SessionStartPlaintextError.badSignature }
        let hashLength = Int(try probe.readUInt32())
        let hash = probe.remainder.prefix(hashLength)
        try probe.skip(hashLength)
        guard hashLength == 0 || hashLength == 32 else { throw SessionStartPlaintextError.badHash }
        return (probe, hashLength == 0 ? nil : hash)
    }
}
