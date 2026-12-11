import Foundation

/// Saída de `encrypt`: o wire SBX1 em base64-url-safe, pronto pro clipboard (começa com o
/// magic interno `SBX1`). api-superficie-kit.md.
public struct EncryptedPayload: Sendable, Equatable {
    public let text: String

    public init(text: String) {
        self.text = text
    }
}

/// O regime que uma mensagem USOU (§19.6): a UI diz, por mensagem, se é de sessão — assinada (o INÍCIO) ou não (CADEIA e RODADA,
/// autenticadas só pela sessão, deniáveis) — ou de época.
public enum MessageRegime: Sendable, Equatable {
    case session(signed: Bool)
    case durable
}

/// O regime que o remetente PEDE (decisão §5 de `decisoes/forward-secrecy.md`).
public enum RegimeChoice: Sendable, Equatable {
    /// Sessão sempre que houver sessão viva com o contato no modo ou abertura dele no modo; senão por época, e o `SealedMessage` diz.
    case automatic
    /// Escolha explícita do usuário.
    case durable
    /// Só em sessão (decisão §2.1 item 2 e §12.2, "contato que só recebe"): sessão viva com o contato no modo, ou abertura dele no
    /// modo; sem as duas, `SealboxError.sessionUnavailable` — nada assinado, nada gravado. A mensagem de época sai só se o remetente escolher,
    /// com a UI pedindo um convite novo ao contato (§51.B; §19.7: nunca em silêncio).
    case session
}

/// A política de cópia do TEXTO que quem envia escolhe (§61): a leitura do destinatário a obedece. Viaja no byte de kind do texto, dentro
/// do AEAD (`MessageBodyCodec`, `SessionBodyCodec`): nenhum byte a mais, nada novo em claro. O valor de wire mora na tabela de cada
/// codec, não aqui. A mensagem de antes (`.blocked`) segue válida e significa o que sempre significou.
public enum CopyPolicy: Sendable, Equatable {
    /// O padrão: a leitura não seleciona nem copia por nenhum caminho do app.
    case blocked
    /// Quem enviou permitiu: o leitor do app guarda, pelo botão Copiar, um rascunho cifrado com o texto.
    case allowed
}

/// O que o envio devolve: o wire colável e o regime usado.
public struct SealedMessage: Sendable, Equatable {
    public let payload: EncryptedPayload
    public let regime: MessageRegime

    public init(payload: EncryptedPayload, regime: MessageRegime) {
        self.payload = payload
        self.regime = regime
    }
}

/// Por que a atualização de chaves que veio com a mensagem não foi adotada, quando o remetente é o que a assinatura provou (AD1, §32.4).
public enum AttachedUpdateRefusal: Equatable, Sendable {
    /// O relógio recusou o anexo (vencido ou validade longa demais): a tela diz que a atualização foi recusada pelo relógio (D-32-2).
    case clockMismatch
}

/// Saída de `decrypt`. O plaintext vive num `SecureText` (zerável, Camada 1) — a view materializa
/// a `String` SÓ na borda via `text.withText { … }`. NUNCA `String` residente.
public struct DecryptedMessage: Sendable {
    public let text: SecureText
    /// O áudio selado junto do texto (spec-audio-compor §16.3; os kinds 0x0C–0x0F): `.absent` sem áudio, `.kept` com o clipe, `.audioDiscarded` quando
    /// a estrutura valia e o `parse` recusou o áudio (K9b, §16.4.1: o texto abre e o sinal sobe). Mesma regra do texto: só na borda.
    public let audio: MessageAudio
    /// O TIPO do corpo (§7 kind, 10/07): `.text` = mensagem; `.keyShare` = oferta 21.4. A UI
    /// ramifica POR ISTO — nunca por sniff do claro (share-object colado como texto é texto).
    public let kind: MessagePayloadKind
    public let sender: Contact
    public let modeUsed: CryptoMode
    /// O regime em que a mensagem veio (§19.6). Na sessão, `senderEpoch` é a época do bundle gravado do contato (depois da adoção do
    /// anexo) e `recipientEpoch` a minha vigente: o wire de sessão não leva época, e a fachada nunca os usa para o estado de sincronia
    /// — **desde a §48**, com a exceção da marca `isStaleOnMyKeys` que a fase C agora escreve ao abrir numa chave retida (ligar) ou na
    /// corrente da época atual (desligar), via `recordSessionReceipt`, como o regime de época já fazia (`criptografia.md` §19.18.6, §48).
    public let regime: MessageRegime
    /// A política de cópia que quem enviou escolheu (§61); a mensagem de antes, o key-share e a que veio sem escolha são `.blocked`.
    public let copy: CopyPolicy
    /// "Sessão reiniciada" (§19.7; decisão §12.1 item 6): este INÍCIO substituiu uma sessão que o contato tinha iniciado comigo neste
    /// modo — restore, aparelho novo ou chave compartilhada. O que eu mandei nela e ele não leu pode ter se perdido; a UI marca.
    public let replacedSession: Bool
    // --- Sincronização §11 (F4.4d) — expostos SÓ pós-autenticação: o estado por contato
    // (myEpochKnownToThem/staleness) NUNCA avança com epochs de mensagem forjada (inflar o que o
    // contato "sabe" calaria os anexos legítimos — DoS de sinc). Por isso vivem aqui, não no peek.
    public let senderEpoch: UInt32      // certEpoch corrente do remetente (no regime de época, dentro do conteúdo assinado: `TBSBuilder.enclosedContent`)
    public let recipientEpoch: UInt32   // com qual epoch MEU ele cifrou (< atual ⇒ ele está atrás)
    public let certObject: Data?        // no regime de época, sempre nil (o anexo fica no `ProvenEpochSender`, `OpenedEpochMessage.authenticate`); no de sessão, o da mensagem aberta (`SessionService`)
    /// A recusa por relógio do anexo, só do remetente que a assinatura provou (AD1, §32.4); `nil` quando a atualização foi adotada ou não veio.
    public let attachedUpdateRefused: AttachedUpdateRefusal?

    // kind SEM default DE PROPÓSITO: a façade re-embala o message (sender resolvido) e um default
    // engoliu o kind na primeira versão (share oficial chegava .text — pego pelo fio-inteiro 21.x).
    // regime SEM default pelo mesmo motivo: a fachada re-embala a mensagem de época e a de sessão.
    // copy SEM default pelo mesmo motivo (§61): a fachada re-embala, e um default engoliria a política do remetente em silêncio.
    // audio SEM default pelo mesmo motivo (spec-audio-compor §3): um default engoliria o áudio na re-embalagem.
    @_spi(SealboxInternal) public init(text: SecureText, audio: MessageAudio, kind: MessagePayloadKind, sender: Contact, modeUsed: CryptoMode, regime: MessageRegime,
                copy: CopyPolicy, senderEpoch: UInt32 = 0, recipientEpoch: UInt32 = 0, certObject: Data? = nil, replacedSession: Bool = false,
                attachedUpdateRefused: AttachedUpdateRefusal? = nil) {
        self.text = text
        self.audio = audio
        self.kind = kind
        self.sender = sender
        self.modeUsed = modeUsed
        self.regime = regime
        self.copy = copy
        self.replacedSession = replacedSession
        self.senderEpoch = senderEpoch
        self.recipientEpoch = recipientEpoch
        self.certObject = certObject
        self.attachedUpdateRefused = attachedUpdateRefused
    }
}
