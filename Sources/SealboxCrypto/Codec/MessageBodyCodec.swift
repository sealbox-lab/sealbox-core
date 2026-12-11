import Foundation

/// Discriminador do CORPO da mensagem 1:1 (§7 "plaintext"): texto do usuário OU um key-share
/// (§12.6). Sem tipo bruto (§61): o byte de wire é o do par (kind, política de cópia) e mora na tabela do `MessageBodyCodec`
/// (`wireKind`) — um `rawValue` aqui seria uma segunda fonte do byte, errada para o texto permitido.
public enum MessagePayloadKind: Sendable, Equatable {
    case text       // UTF-8 do usuário — o compor/API pública SÓ emitem este
    case keyShare   // share-object SBXS (base64url) — SÓ o shareKey (21.3) emite
    case pairingCode   // TASK-76 (76.4.1): a confirmação do código curto, corpo de 42 B — SÓ o `sealPairingCode` emite; a `decrypt` pública o recusa
}

enum MessageBodyError: Error, Equatable {
    case empty                 // plaintext sem nem o byte de kind (nunca gerado por nós)
    case unknownKind(UInt8)    // kind futuro/forjado — fail-closed tipado (o padrão do SBXK 0x01)
    case malformedPairingCode  // TASK-76 (76.4.1): kind 0x07 com o plaintext fora de 42 B exatos, ou com `sas[0] & 0xC0 != 0`
    case malformedAudio        // spec-audio-compor §16.3.2: kind 0x0C/0x0D fora de `LP(texto) ‖ LP(áudio)` exatos ou fora do `AudioClip.fits` (a regra 11, ESTRUTURA); ou áudio num kind que não é `.text`
}

/// O plaintext do SBX1 é `kind(1) ‖ body` — o tipo do corpo é ESTRUTURAL, dentro do AEAD
/// (cifrado, autenticado, e coberto pela assinatura de dentro: o corpo entra no conteúdo assinado, `TBSBuilder.enclosedContent`).
/// Antes (pré-10/07) o key-share era detectado por SNIFFING do claro — parse do share-object no
/// texto — e um share-object VÁLIDO colado como CONTEÚDO era indistinguível do envio oficial
/// (canal polissêmico; decisão 10/07: responsabilidade única também no wire). Quebra limpa
/// pré-lançamento, sem migração: plaintext do layout antigo cai tipado (gêmeo do corte SBXK 0x02).
enum MessageBodyCodec {
    /// A FONTE ÚNICA do byte de wire (§61.3): `(.text, .blocked)` = 0x01, `(.text, .allowed)` = 0x05, `(.keyShare, _)` = 0x02. O key-share
    /// não tem política (o leitor nunca o mostra como texto): o byte é o mesmo com qualquer valor. O 0x03/0x04/0x06 são da sessão.
    /// `hasAudio` (spec-audio-compor §16.3.1): `(.text, .blocked)` = 0x0C, `(.text, .allowed)` = 0x0D; o 0x0E/0x0F são da sessão; o
    /// 0x08/0x09 (o ADPCM de antes) não se reutilizam e caem no `unknownKind`. O áudio só existe com `.text` (o `init` do `MessageBody` que
    /// lança): o key-share e o código curto não têm o caso.
    static func wireKind(_ kind: MessagePayloadKind, _ copy: CopyPolicy, hasAudio: Bool = false) -> UInt8 {
        switch (kind, copy, hasAudio) {
        case (.text, .blocked, false): 0x01
        case (.text, .allowed, false): 0x05
        case (.text, .blocked, true): 0x0C
        case (.text, .allowed, true): 0x0D
        case (.keyShare, _, _): 0x02
        case (.pairingCode, _, _): 0x07   // sem política de cópia (como o key-share): o texto da confirmação nunca é mostrado
        }
    }

    /// Um buffer só, no tamanho exato: o corpo é o texto do usuário (ou a chave compartilhada), e quem cifra zera o plaintext.
    static func encode(kind: MessagePayloadKind, copy: CopyPolicy, body: Data) -> Data {
        Data(concatenating: [Data([wireKind(kind, copy)]), body])
    }

    /// O corpo inteiro: sem áudio, o de antes (`kind ‖ corpo`); com áudio, `kind ‖ LP(texto) ‖ LP(áudio)` (§3), num buffer só, no tamanho
    /// exato — o plaintext concatenado que quem cifra zera (§10 (b)).
    static func encode(_ b: MessageBody) -> Data {
        guard let audio = b.audio else { return encode(kind: b.kind, copy: b.copy, body: b.body) }
        return Data(concatenating: [Data([wireKind(b.kind, b.copy, hasAudio: true)]), BE.u32(UInt32(b.body.count)), b.body,
                                    BE.u32(UInt32(audio.count)), audio])
    }

    /// Decode ESTRITO; o corpo devolvido é CÓPIA com buffer próprio — o chamador zera o plaintext, e o corpo pelo `scrub` dele (§8.1).
    /// O `switch` é o inverso do `wireKind`; o key-share decodifica `.blocked` (o lado que sobra é o protetor).
    static func decode(_ plaintext: Data, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> MessageBody {
        guard let first = plaintext.first else { throw MessageBodyError.empty }
        if first == 0x0C || first == 0x0D { return try decodeAudio(plaintext, copy: first == 0x0C ? .blocked : .allowed, buffers: buffers) }   // spec-audio-compor §16.3.1
        let (kind, copy): (MessagePayloadKind, CopyPolicy) = switch first {
        case 0x01: (.text, .blocked)
        case 0x05: (.text, .allowed)
        case 0x02: (.keyShare, .blocked)
        case 0x07: (.pairingCode, .blocked)
        default: throw MessageBodyError.unknownKind(first)
        }
        // TASK-76 (76.4.1): a confirmação do código curto tem layout fixo, sem campo opcional — `kind ‖ sas(9) ‖ meuInviteID(16) ‖ idDoOutro(16)`, 42 B EXATOS, e a SAS
        // é de 70 bits (os 2 bits altos do 1º byte em zero). Qualquer outra coisa é erro tipado; nada é devolvido.
        if kind == .pairingCode {
            guard plaintext.count == PairingCodeBody.plaintextLength, plaintext[plaintext.startIndex + 1] & 0xC0 == 0 else { throw MessageBodyError.malformedPairingCode }
        }
        return MessageBody(kind: kind, copy: copy, body: PlaintextReader.copy(plaintext.dropFirst(), from: buffers))   // a cópia explícita da casa, não o init de Sequence
    }

    /// O 0x0C/0x0D (spec-audio-compor §16.3.1): `kind ‖ LP(texto) ‖ LP(áudio selado)`, posicional, em duas passadas (o molde do
    /// `SessionBodyCodec`): a primeira só por índices — os dois `LP`, o fim e o `AudioClip.check` sobre a faixa do áudio, sem cópia —, a
    /// segunda copia, e já não pode falhar: nenhum caminho de erro fica com o texto ou o áudio copiado. A ESTRUTURA (os `LP`, a sobra, a
    /// regra 11) ⇒ `malformedAudio`; o áudio que o `parse` recusa ⇒ o texto, sem o áudio, com `audioDiscarded` (§16.3.2, R-5a).
    private static func decodeAudio(_ plaintext: Data, copy: CopyPolicy, buffers: @escaping PlaintextReader.Buffers) throws -> MessageBody {
        var r = PlaintextReader(plaintext, overread: MessageBodyError.malformedAudio, buffers: buffers)
        try r.skip(1)
        var probe = r
        let textCount = Int(try probe.readUInt32())
        try probe.skip(textCount)
        let audioCount = Int(try probe.readUInt32())
        try probe.skip(audioCount)
        guard probe.isAtEnd else { throw MessageBodyError.malformedAudio }
        let check = AudioClip.check(textCount: textCount, audio: plaintext.suffix(audioCount))
        if check == .tooLarge { throw MessageBodyError.malformedAudio }
        let text = try r.readBytes(Int(try r.readUInt32()))
        guard case .audioRejected(let rule) = check else {
            return try MessageBody(kind: .text, copy: copy, body: text, audio: try r.readBytes(Int(try r.readUInt32())))
        }
        var body = MessageBody(kind: .text, copy: copy, body: text)
        body.audioDiscarded = rule
        return body
    }
}

/// O corpo decifrado do SBX1 (o molde do `SessionBody`): o texto do usuário ou, no key-share, a chave compartilhada — segredo. O
/// `secureScrub` só zera de verdade um buffer sem outra referência viva (contrato do `Data+SecureScrub`): quem zera é o dono do corpo,
/// e não uma cópia do `body` — uma cópia viva deixaria o original no buffer e o scrub zeraria outra (o COW medido).
struct MessageBody: Sendable, Equatable {
    let kind: MessagePayloadKind
    let copy: CopyPolicy
    private(set) var body: Data
    /// O áudio selado (spec-audio-compor §16.3.2), só com `.text`; entra só pelo `init` que lança.
    private(set) var audio: Data?
    /// O corpo veio com o áudio que o `parse` recusou (a estrutura valia): o `audio` é nil e a regra fica aqui (§16.3.2, R-5a); só o decode o põe.
    fileprivate(set) var audioDiscarded: SealedAudioError?

    init(kind: MessagePayloadKind, copy: CopyPolicy, body: Data) {
        self.kind = kind
        self.copy = copy
        self.body = body
        self.audio = nil
    }

    /// O áudio só entra por aqui (achado 4): não-nil só com `.text`; o key-share e o código curto com áudio ⇒ `malformedAudio`.
    init(kind: MessagePayloadKind, copy: CopyPolicy, body: Data, audio: Data?) throws {
        guard audio == nil || kind == .text else { throw MessageBodyError.malformedAudio }
        self.init(kind: kind, copy: copy, body: body)
        self.audio = audio
    }

    mutating func scrub() {
        body.secureScrub()
        audio?.secureScrub()
    }
}
