import Foundation

/// Erros do `EpochInner` e do `EpochInnerCodec` — falha FECHADA, tipada (parse estrito e posicional).
enum EpochInnerDecodeError: Error, Equatable {
    case unsupportedVersion(UInt8)   // version sem tamanhos no §7
    case badSignatureLength          // assinatura fora do `Nsig` do version
    case truncated                   // faltam bytes (assinatura, época, `certLength`) ou o `certLength` passa do fim
    case invalidCertObject           // anexo que não começa com o magic SBXB (inclui o anexo vazio: «sem anexo» é `nil`)
    case malformedPadding            // 0x03/0x04: o corpo sem o delimitador 0x80 (o `unpad` recusa)
}

/// O interno da mensagem de época (o plaintext do AEAD, TASK-130): a assinatura, a época do remetente, o anexo e o corpo. Só existe
/// válido (o `init` confere o §3.3, como o `Payload` o §7): assinatura no tamanho do version, anexo `nil` ou um SBXB. O `body` é o
/// `corpo` da spec — `kind(1) ‖ body` do `MessageBodyCodec`, SEM o preenchimento — e é bytes opacos aqui: quem o decodifica é o
/// `MessageBodyCodec`, só depois de o remetente provado (§5.5).
struct EpochInner: Sendable, Equatable {
    let version: UInt8
    let signature: Data
    let senderEpoch: UInt32
    let certObject: Data?
    private(set) var body: Data

    init(version: UInt8, signature: Data, senderEpoch: UInt32, certObject: Data?, body: Data) throws(EpochInnerDecodeError) {
        guard let s = SBX1Codec.sizes(version: version) else { throw .unsupportedVersion(version) }
        guard signature.count == s.sig else { throw .badSignatureLength }
        if let certObject { guard certObject.prefix(4) == SBX1Codec.certObjectMagic else { throw .invalidCertObject } }
        self.version = version
        self.signature = signature
        self.senderEpoch = senderEpoch
        self.certObject = certObject
        self.body = body
    }

    /// Zera o corpo no buffer em que ele mora: é o texto do usuário (ou a chave compartilhada) — segredo. Como no `MessageBody`, quem
    /// zera é o dono do corpo, e não uma cópia dele.
    mutating func scrub() { body.secureScrub() }
}

/// Encode/decode estrito do interno da mensagem de época (§3.3). O dono do formato, gêmeo do `MessageBodyCodec` e do `SessionBodyCodec`:
///
///     interno = assinatura(Nsig) ‖ senderEpoch(4 BE) ‖ certLength(4 BE) ‖ cert_object(certLength) ‖ PAD(corpo)
///
/// `Nsig` por version (`SBX1Codec.sizes`): posição fixa, sem `LP`. `certLength = 0` ⇔ sem anexo; com `certLength > 0` os bytes são um
/// SBXB (só a fronteira e o magic: o decode estrito do anexo é da avaliação, §7.1). `PAD` é o `LengthPadding` no Quantum (0x03/0x04)
/// e a identidade no Clássico e no Compacto; cobre só o `corpo`. O decode NÃO decodifica o `corpo` (§5.5) e aceita qualquer balde
/// (§3.7: o `unpad` é agnóstico ao esquema), então no Quantum `encode(decode(x))` pode ser outro balde do mesmo conteúdo.
enum EpochInnerCodec {
    private static func isPadded(version: UInt8) -> Bool { version == 0x03 || version == 0x04 }

    /// Serializa o interno. Não confere nada: o `EpochInner` que chega aqui já é válido por tipo. Um buffer só, no tamanho exato; o
    /// corpo preenchido é uma cópia (o `pad` zera a que recebe) e é zerada na saída — quem cifra zera o retorno.
    static func encode(_ inner: EpochInner) -> Data {
        var body = Data(scrubbableCopyOf: inner.body)
        if isPadded(version: inner.version) { LengthPadding.pad(&body) }
        defer { body.secureScrub() }
        let cert = inner.certObject ?? Data()
        return Data(concatenating: [inner.signature, BE.u32(inner.senderEpoch), BE.u32(UInt32(cert.count)), cert, body])
    }

    /// Decode ESTRITO e posicional do plaintext do AEAD; `version` diz o `Nsig` e se há preenchimento. O que é segredo (o corpo) só é
    /// copiado depois de a assinatura, a época e o anexo valerem; cada campo sai numa CÓPIA com buffer próprio — o chamador zera o
    /// plaintext e o `EpochInner`, cada um o seu. Falha ⇒ erro tipado e o corpo copiado, zerado.
    static func decode(_ plaintext: Data, version: UInt8, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> EpochInner {
        guard let s = SBX1Codec.sizes(version: version) else { throw EpochInnerDecodeError.unsupportedVersion(version) }
        var r = PlaintextReader(plaintext, overread: EpochInnerDecodeError.truncated, buffers: buffers)
        let signature = try r.readBytes(s.sig)
        let senderEpoch = try r.readUInt32()
        let certLength = Int(try r.readUInt32())
        let cert = try r.readBytes(certLength)
        guard cert.isEmpty || cert.prefix(4) == SBX1Codec.certObjectMagic else { throw EpochInnerDecodeError.invalidCertObject }
        var body = try r.readToEnd()
        if isPadded(version: version) {
            do { try LengthPadding.unpad(&body) } catch {
                body.secureScrub()
                throw EpochInnerDecodeError.malformedPadding
            }
        }
        return try EpochInner(version: version, signature: signature, senderEpoch: senderEpoch,
                              certObject: cert.isEmpty ? nil : cert, body: body)
    }
}
