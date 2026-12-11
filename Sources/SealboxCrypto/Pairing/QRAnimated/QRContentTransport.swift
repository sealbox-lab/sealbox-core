import Foundation

/// O QUE é o payload remontado do QR animado (D1 — roteamento pelo magic interno):
/// `SBXB` ⇒ contato (o "Meu QR" do dono na sala: presencial); `SBXR‖SBXB` ⇒ contato REMOTO, não verificado (o convite que o aparelho-ponte
/// retransmite, CM §42); `SBX1`/`SBXG` ⇒ Abrir (conteúdo selado PARA ALGUÉM).
public enum QRPayloadKind: Equatable {
    case bundle
    /// O convite embrulhado no envelope `SBXR` (CM §42): quem lê o importa como remoto, nunca como presencial.
    case relayedBundle
    case message
    /// A atualização de chaves (§32.3, R6): o SBXB de kind 0x02, cru (o `ContentQRBuilder` só embrulha o `.bundle`).
    case keyUpdate
}

/// Erros do QR de conteúdo (spec §3.3) — tipados, fail-closed.
public enum QRPayloadError: Error, Equatable {
    /// Magic que não é `SBXB`/`SBXR‖SBXB`/`SBX1`/`SBXG` (incluindo < 4 bytes) — "este QR não é uma mensagem
    /// nem um convite" (§3.2).
    case unknownMagic
    /// O texto não é um selado colável desta casa: base64url não-canônico (padding, caractere
    /// fora do alfabeto, resto 1) ou vazio. Gêmeo do `unknownMagic`, na porta de TEXTO.
    case notSealedText
    /// Wire acima do teto D4 (128 KiB) — ANTES de qualquer decode (D4: nunca decodificar antes
    /// do teto).
    case tooLarge(bytes: Int)
    /// O encoder fountain recusou o wire. Inalcançável só pelo `init(wire:)` de produção (vazio é guardado antes; `tooManyFrames` exige N > 999
    /// e o teto D4 dá no máximo 60 chunks a 2.196 B); alcançável pelo `init(wire:chunkSize:)` com chunk pequeno (a sonda de 96 B), e o
    /// resultado é este erro — tipado, com o nome CERTO, para nunca virar force-unwrap nem se disfarçar de outro erro (revisão 12/09).
    case encoderFailed
    /// A revelação do código curto (SBXB kind 0x05, TASK-76) não viaja por QR: são 84 caracteres, e o roteador a recusa, crua e no envelope `SBXR`.
    case revealNotCarried
}

/// Roteador do payload remontado do QR animado (D1): a MESMA regra da porta de texto (§7,
/// "detecção por magic interno"), agora na porta da câmera. ORDEM fail-closed: tamanho
/// primeiro (D4), depois o magic dos 4 primeiros bytes.
public enum QRPayloadRouter {
    /// D4 — teto do conteúdo por QR: 128 KiB de wire desde 18/09 (a 2.196 B/frame são 60 chunks = 120 frames por ciclo ≈ 8 s a
    /// 15 fps, lidos em ~5–6 s; era 32 KiB no chunk de 144 B —
    /// o limite do tolerável na captura).
    public static let maxBytes = 128 * 1024

    /// `SBXB` ⇒ `.bundle` (contato); `SBXR` seguido de um interno que começa por `SBXB` ⇒ `.relayedBundle` (o convite retransmitido); `SBX1`/`SBXG`
    /// ⇒ `.message` (Abrir); qualquer outro (incluindo < 4 bytes, `SBXR` vazio ou curto, `SBXR‖SBX1`, `SBXR‖SBXR‖…`) ⇒ `unknownMagic`. Tamanho ANTES
    /// do magic (D4: nunca decodificar antes do teto; o teto vale para o payload COM o envelope).
    ///
    /// Por que `SBXG` entra e `SBXV` não: o QR carrega o que o compor PRODUZ para alguém — 1:1
    /// (`SBX1`) ou com chave compartilhada (`SBXG`, §12.6), os dois artefatos do `sealedOutput`.
    /// `SBXV` é encrypt-to-self (§12.5): não tem destinatário, logo não tem por que atravessar
    /// a câmera (do outro lado a chave não existe — abriria só numa falha honesta "chave ausente").
    public static func classify(_ payload: Data) throws(QRPayloadError) -> QRPayloadKind {
        guard payload.count <= Self.maxBytes else { throw QRPayloadError.tooLarge(bytes: payload.count) }
        switch payload.prefix(4) {
        case Data("SBXB".utf8): return try Self.sbxbKind(payload)
        case Self.relayMagic:
            guard payload.dropFirst(4).prefix(4) == Data("SBXB".utf8) else { throw QRPayloadError.unknownMagic }
            _ = try Self.sbxbKind(payload.dropFirst(4))   // só para recusar a revelação: o interno do envelope segue sendo o convite
            return .relayedBundle
        case SBX1Codec.magic, SBXVCodec.magicSBXG: return .message
        default: throw QRPayloadError.unknownMagic
        }
    }

    /// O SBXB cru: o kind 0x02 é a atualização de chaves (§32.3); o 0x05 é a revelação do código curto, que não viaja por QR (TASK-76, 76.8); o resto é o
    /// convite (0x01, 0x03 ou 0x04). `wireKind` conta a partir do `startIndex`: serve à fatia do envelope.
    private static func sbxbKind(_ wire: Data) throws(QRPayloadError) -> QRPayloadKind {
        switch CanonicalBundleSerializer().wireKind(wire) {
        case 0x02: .keyUpdate
        case 0x05: throw QRPayloadError.revealNotCarried
        default: .bundle
        }
    }

    /// O envelope do convite retransmitido (CM §42): o magic `SBXR` + o wire do convite, inteiro e sem mudança. Sem campo de tamanho nem versão.
    private static let relayMagic = Data("SBXR".utf8)

    /// O interno de um payload que o `classify` deu como `.relayedBundle`: uma `Data` NOVA (`startIndex == 0` — uma fatia com `startIndex == 4`
    /// quebraria uma leitura por índice, como o `wireKind` da §32.3). Só se chama depois do `.relayedBundle`.
    public static func relayedInner(_ payload: Data) -> Data {
        Data(payload.dropFirst(4))
    }

    /// `SBXR ‖ wire`: o único produtor do envelope (o `ContentQRBuilder` do app o chama para todo wire que o `classify` dá como `.bundle`).
    public static func relayEnvelope(_ wire: Data) -> Data {
        relayMagic + wire
    }
}

/// A porta de TEXTO do QR de conteúdo (D5 — "o QR é só outro canal dos MESMOS bytes", salvo o convite retransmitido: o envelope `SBXR`, CM §42): converte
/// entre o selado colável (base64url, o que o compor produz e o Abrir consome) e o wire em bytes,
/// que é o que o frame `SBXQ` transporta. Dono ÚNICO dessa conversão — sem ela cada tela do app
/// repetiria o `base64URLEncoded` e o teto D4, e a régua teria dois lugares para divergir.
public enum QRContentText {
    /// Wire → o selado colável. É a MESMA codificação da porta de texto (§7): mesmos bytes.
    public static func sealedText(fromWire wire: Data) -> String {
        wire.base64URLEncodedString()
    }

    /// O selado colável → wire, fail-closed. Apara espaço EM VOLTA (a tolerância de fronteira da
    /// colagem, igual à do Abrir) e é estrito no miolo (E-B64: sem padding, alfabeto canônico).
    /// O teto D4 é aplicado ANTES do decode (regra do `PastedWireLimit`), com o número REAL de
    /// bytes — derivável do texto sem decodificar (base64url canônico: 4 chars = 3 bytes).
    public static func wire(fromSealedText text: String) throws(QRPayloadError) -> Data {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let bytes = decodedByteCount(ofBase64URL: trimmed) else { throw QRPayloadError.notSealedText }
        guard bytes <= QRPayloadRouter.maxBytes else { throw QRPayloadError.tooLarge(bytes: bytes) }
        guard let wire = Data(base64URLEncoded: trimmed) else { throw QRPayloadError.notSealedText }
        return wire
    }

    /// Quantos bytes um base64url CANÔNICO (sem padding) de `n` caracteres produz — sem decodificar.
    /// `nil` = comprimento impossível (vazio, ou resto 1, que nenhum base64 válido tem). Conta os bytes UTF-8, que é o que o
    /// decode percorre: o `count` da `String` conta caracteres, e um acento combinante não soma caractere (AT6-06).
    private static func decodedByteCount(ofBase64URL text: String) -> Int? {
        let n = text.utf8.count
        guard n >= 2 else { return nil }
        let (quads, rest) = (n / 4, n % 4)
        guard rest != 1 else { return nil }
        return quads * 3 + (rest == 0 ? 0 : rest - 1)
    }
}

/// Fonte de frames de CONTEÚDO (spec §3.1.2): o wire selado (`SBX1`) → frames do QR animado —
/// o MESMO encoder fountain do bundle (D1: o frame `SBXQ` transporta bytes opacos; quem decide
/// é o magic do payload remontado, `QRPayloadRouter`). Chunk `chunkSize` (2.196 B, 18/09 — o teto do QR, o mesmo do
/// convite; o 144 B da tabela "ponto de partida" do §9 era o default do encoder); o leitor infere o chunk dos frames,
/// então nada muda no decoder. O encoder já devolve array
/// (ciclo `1..2N`: sistemáticos + misturas, §9) — `frames` é o próprio ciclo; o ciclo contínuo
/// de EXIBIÇÃO (reciclar os frames a 15 fps, `displayFramesPerSecond`) é da camada de exibição, como no bundle.
public struct QRContentFrames {
    public let frames: [Data]

    /// O chunk binário por frame do QR — conteúdo E convite (18/09, medido em dois aparelhos): **2.196 B** →
    /// 2.928 chars em base64url + 19 de header = 2.947 ≤ 2.953 da capacidade v40/L, o teto do QR. Lido em ~1 s com o QR de
    /// 340 pt, o detector Vision e a captura 4K30 (spec do leitor, "Execução 18/09"); 1.200 B ganhou de 900, e 2.196 de 1.200.
    /// A sonda DEBUG do leitor passa outro valor por `init(wire:chunkSize:)`; múltiplo de 3 (base64url sem padding).
    public static let chunkSize = 2196

    /// Frames por ciclo (2N: N sistemáticos + N misturas, §9).
    public var frameCount: Int { frames.count }

    /// O compasso da EXIBIÇÃO (§9, cravado no device 10/07 em `MyQRView`): 15 fps = 0,066 s por frame.
    /// A tabela "ponto de partida" do §9 dizia 5 fps; o físico ficou em 15 (revisão 12/09 da spec D6).
    public static let displayFramesPerSecond: Double = 15

    /// Tempo estimado de um ciclo (D6): frameCount / 15 fps.
    public var cycleSeconds: Double { Double(frameCount) / Self.displayFramesPerSecond }

    /// Falha FECHADA: wire acima do teto D4 ⇒ `tooLarge`; wire vazio não tem magic (< 4 bytes —
    /// o mesmo bucket do `classify`).
    public init(wire: Data) throws(QRPayloadError) {
        try self.init(wire: wire, chunkSize: Self.chunkSize)
    }

    /// O mesmo, com o chunk escolhido — a sonda de densidade do leitor no limite (18/09); em produção é `chunkSize`.
    public init(wire: Data, chunkSize: Int) throws(QRPayloadError) {
        guard wire.count <= QRPayloadRouter.maxBytes else { throw QRPayloadError.tooLarge(bytes: wire.count) }
        guard !wire.isEmpty else { throw QRPayloadError.unknownMagic }
        // Os erros do encoder são INALCANÇÁVEIS só pelo `init(wire:)` de produção: `emptyBundle` é guardado acima;
        // `tooManyFrames` exige N > 999 e o teto D4 limita a 60 chunks (2.196 B). Aqui, com chunk pequeno, são ALCANÇÁVEIS: a sonda a 96 B
        // daria 1.366 — acima de 999 ⇒ o encoder recusa e sai `throw QRPayloadError.encoderFailed`, fail-closed com
        // o nome certo, nunca disfarçado de "magic desconhecido".
        do {
            self.frames = try QRAnimatedEncoder(chunkSize: chunkSize).frames(for: wire)
        } catch {
            throw QRPayloadError.encoderFailed
        }
    }
}
