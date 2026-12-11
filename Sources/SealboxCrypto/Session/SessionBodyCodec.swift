import Foundation

/// Discriminador do CORPO da mensagem de sessão 1:1 (criptografia.md §19.3). Sem tipo bruto (§61): o byte de wire é o do par
/// (kind, política de cópia) e mora na tabela do `SessionBodyCodec` (`wireKind`): 0x03/0x06 e 0x04 **só** em envelope de sessão; o
/// regime de época emite 0x01/0x05/0x02 (`MessagePayloadKind`) — um kind de sessão numa mensagem de época é `unknownKind`, e o do regime de época na sessão
/// também (fail-closed, cada codec recusa o kind do outro).
@_spi(SealboxInternal) public enum SessionBodyKind: Sendable, Equatable {
    case attachment   // anexo de sessão: LP(texto) ‖ LP(abertura_reposta) ‖ LP(cert_object)
    case keyShare     // keyShare em sessão: o SBXS (§12.6) com os mesmos três anexos
}

/// Erros do codec do corpo de sessão — falha FECHADA, tipada.
enum SessionBodyError: Error, Equatable {
    case empty              // sem nem o byte de kind
    case unknownKind(UInt8) // kind que não é 0x03/0x04/0x06 — fail-closed
    case shortLP            // `LP` incompleto (comprimento estourado)
    case trailingBytes      // byte depois do 3º `LP` (do 4º, no 0x0E/0x0F)
    case malformedAudio     // spec-audio-compor §16.3.2: 0x0E/0x0F com texto + áudio fora do `AudioClip.fits` (a regra 11, ESTRUTURA); ou áudio num kind que não é `.attachment`
}

/// Estrutura em memória do corpo de mensagem de sessão. O `body` no wire é
/// `kind(1) ‖ LP(texto) ‖ LP(abertura_reposta) ‖ LP(cert_object)` — cada `LP` (4 B BE, o
/// `LengthPrefix` da casa) com comprimento zero quando ausente. `abertura_reposta`, quando
/// presente, é `série(4 BE) ‖ chave pública do modo`.
@_spi(SealboxInternal) public struct SessionBody: Sendable, Equatable {
    let kind: SessionBodyKind
    /// A política de cópia do texto (§61), sem valor padrão no `init`: quem monta o corpo decide. O key-share não tem política.
    let copy: CopyPolicy
    private(set) var text: Data
    let repostedOpening: Data?
    let certObject: Data?
    /// O áudio selado (spec-audio-compor §16.3.2), só com `.attachment`; entra só pelo `init` que lança.
    private(set) var audio: Data?
    /// O corpo veio com o áudio que o `parse` recusou (a estrutura valia): o `audio` é nil e a regra fica aqui (§16.3.2, R-5a); só o decode o põe.
    fileprivate(set) var audioDiscarded: SealedAudioError?

    @_spi(SealboxInternal) public init(kind: SessionBodyKind, copy: CopyPolicy, text: Data, repostedOpening: Data?, certObject: Data?) {
        self.kind = kind
        self.copy = copy
        self.text = text
        self.repostedOpening = repostedOpening
        self.certObject = certObject
        self.audio = nil
    }

    /// O áudio só entra por aqui (achado 4): não-nil só com `.attachment`; o key-share com áudio ⇒ `malformedAudio`.
    @_spi(SealboxInternal) public init(kind: SessionBodyKind, copy: CopyPolicy, text: Data, repostedOpening: Data?, certObject: Data?,
                                       audio: Data?) throws {
        guard audio == nil || kind == .attachment else { throw SessionBodyError.malformedAudio }
        self.init(kind: kind, copy: copy, text: text, repostedOpening: repostedOpening, certObject: certObject)
        self.audio = audio
    }

    /// Zera o texto (e o áudio) no buffer em que mora (Camada 2): o corpo decifrado é segredo — no SBXS, a chave compartilhada. Quem constrói o
    /// `SecureText` copia antes; o `secureScrub` só zera de verdade um buffer sem outra referência viva (contrato do `Data+SecureScrub`),
    /// por isso quem zera é o dono do corpo, e não uma cópia do texto.
    mutating func scrub() {
        text.secureScrub()
        audio?.secureScrub()
    }
}

/// Encode/decode estrito do corpo de mensagem de sessão (§19.3). Os três `LP` são obrigatórios e
/// posicionais; nada vem depois do terceiro. `LP` de comprimento zero ⇒ `nil` (ausente).
enum SessionBodyCodec {
    /// A FONTE ÚNICA do byte de wire (§61.3): `(.attachment, .blocked)` = 0x03, `(.attachment, .allowed)` = 0x06, `(.keyShare, _)` =
    /// 0x04. O key-share não tem política: o byte é o mesmo com qualquer valor. O 0x01/0x05/0x02 são do regime de época.
    /// `hasAudio` (spec-audio-compor §16.3.1): `(.attachment, .blocked)` = 0x0E, `(.attachment, .allowed)` = 0x0F; o 0x0C/0x0D são do
    /// regime de época; o 0x0A/0x0B (o ADPCM de antes) não se reutilizam e caem no `unknownKind`. O áudio só existe com `.attachment` (o
    /// `init` que lança): o key-share não tem o caso.
    static func wireKind(_ kind: SessionBodyKind, _ copy: CopyPolicy, hasAudio: Bool = false) -> UInt8 {
        switch (kind, copy, hasAudio) {
        case (.attachment, .blocked, false): 0x03
        case (.attachment, .allowed, false): 0x06
        case (.attachment, .blocked, true): 0x0E
        case (.attachment, .allowed, true): 0x0F
        case (.keyShare, _, _): 0x04
        }
    }

    /// Serializa o wire: `kind(1) ‖ LP(texto) ‖ LP(abertura_reposta) ‖ LP(cert_object)`, e com áudio `‖ LP(áudio)` (0x0E/0x0F, §16.3.1).
    static func encode(_ b: SessionBody) -> Data {
        // um buffer só, no tamanho exato: o texto vai direto (o `lp` montaria uma cópia dele que morreria sem zeragem)
        let reposted = b.repostedOpening ?? Data(), cert = b.certObject ?? Data()
        var parts = [Data([wireKind(b.kind, b.copy, hasAudio: b.audio != nil)]), BE.u32(UInt32(b.text.count)), b.text,
                     BE.u32(UInt32(reposted.count)), reposted, BE.u32(UInt32(cert.count)), cert]
        if let audio = b.audio { parts += [BE.u32(UInt32(audio.count)), audio] }
        return Data(concatenating: parts)
    }

    /// Decode ESTRITO: parse posicional dos três `LP` pelo `PlaintextReader`, em duas passadas — a primeira só por índices (os três
    /// `LP` e o fim, sem copiar nada), a segunda só depois de o corpo inteiro valer, e ela já não pode falhar: nenhum caminho de erro
    /// fica com o texto copiado. Nada depois do terceiro. `LP` de comprimento zero ⇒ `nil`. Over-read (LP incompleto) ⇒ `shortLP`.
    /// Cada campo sai numa CÓPIA com buffer próprio: o chamador zera o plaintext e o corpo, cada um o seu.
    static func decode(_ wire: Data, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> SessionBody {
        var r = PlaintextReader(wire, overread: SessionBodyError.shortLP, buffers: buffers)
        guard !r.isAtEnd else { throw SessionBodyError.empty }
        let first = try r.readUInt8()
        let (kind, copy): (SessionBodyKind, CopyPolicy) = switch first {   // o inverso do `wireKind`; o key-share decodifica `.blocked`
        case 0x03: (.attachment, .blocked)
        case 0x06: (.attachment, .allowed)
        case 0x04: (.keyShare, .blocked)
        case 0x0E: (.attachment, .blocked)   // com áudio: o 4º `LP`, o áudio selado (spec-audio-compor §16.3.1)
        case 0x0F: (.attachment, .allowed)
        default: throw SessionBodyError.unknownKind(first)
        }
        let hasAudio = first == 0x0E || first == 0x0F
        var probe = r
        var counts: [Int] = []
        for _ in 0..<(hasAudio ? 4 : 3) {
            let n = Int(try probe.readUInt32())
            try probe.skip(n)
            counts.append(n)
        }
        guard probe.isAtEnd else { throw SessionBodyError.trailingBytes }
        // a regra 11 é ESTRUTURA (⇒ `malformedAudio`); o áudio que o `parse` recusa sai sozinho, com a regra (§16.3.2, R-5a)
        let check = hasAudio ? AudioClip.check(textCount: counts[0], audio: wire.suffix(counts[3])) : nil
        if check == .tooLarge { throw SessionBodyError.malformedAudio }
        func readLP() throws -> Data? {
            let field = try r.readBytes(Int(try r.readUInt32()))
            return field.isEmpty ? nil : field
        }
        let text = try readLP() ?? Data()
        let repostedOpening = try readLP()
        let certObject = try readLP()
        if case .audioRejected(let rule) = check {
            var body = SessionBody(kind: kind, copy: copy, text: text, repostedOpening: repostedOpening, certObject: certObject)
            body.audioDiscarded = rule
            return body
        }
        let audio = hasAudio ? try readLP() : nil
        return try SessionBody(kind: kind, copy: copy, text: text, repostedOpening: repostedOpening, certObject: certObject, audio: audio)
    }
}
