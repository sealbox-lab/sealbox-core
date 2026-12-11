import Foundation

/// Orquestra HPKE + assinatura de operação por mensagem (impl concreta: `Service/MessageCipher`,
/// bloco 7). A assinatura vai DENTRO do cifrado (TASK-130): sign-then-encrypt amarrado ao destinatário e ao `enc`
/// (RFC 9180 §9.1.1); quem recebe abre UMA vez (`open`) e só então confere quem assinou (`OpenedEpochMessage.authenticate`).
protocol MessageCiphering {
    /// `attaching` = o cert-object (SBXB kind 0x02) a viajar dentro do cifrado (§11) — a FACADE
    /// decide quando anexar (contato atrás das minhas chaves); o cipher só transporta.
    /// `kind` = o TIPO do corpo (§7 kind, 10/07): entra DENTRO do plaintext AEAD — quem chama
    /// declara o que está enviando (o sniff do claro morreu; ver MessageBodyCodec).
    /// `copy` = a política de cópia do texto que quem envia escolhe (§61): entra no byte de kind, DENTRO do plaintext AEAD — sem valor padrão
    /// no requisito, para o compilador listar quem tem de decidir (o açúcar `.blocked` abaixo é a convenção de teste, §50 R5).
    /// `body` = os bytes do texto num buffer de quem chama, que o zera (§8.1: nunca `String`, que não se zera — G4 28/09).
    /// `audio` = o áudio (spec-audio-compor §3), num buffer de quem chama, que o zera; só com `.text` (o `MessageBody` que lança), e o teto é o
    /// `AudioClip.fits` da soma.
    func encrypt(_ body: Data, audio: Data?, kind: MessagePayloadKind, copy: CopyPolicy, to recipient: KeyBundle, mode: CryptoMode,
                 attaching: Data?) throws -> EncryptedPayload
    /// Abre a mensagem com a MINHA chave (uma leitura da KEM privada), sem conferir o remetente: o que se decide pelo fio em claro
    /// (o decode estrito, o downgrade, a `recipientEpoch` acima da minha) fecha antes de qualquer chave. Nada do interno sai daqui:
    /// as saídas são o `authenticate` e a avaliação do anexo (spec §6, §7.1).
    /// `context` (TASK-136): o passe do ato que já abriu a SUK, levado até a leitura da KEM privada; o ausente = o de sempre.
    func open(_ payload: EncryptedPayload, context: borrowing AuthGrant) throws -> OpenedEpochMessage
}

extension MessageCiphering {
    /// Conveniência: a mensagem COMUM (kind `.text`, cópia bloqueada, §61) — a quase-totalidade dos call sites.
    func encrypt(_ body: Data, to recipient: KeyBundle, mode: CryptoMode, attaching: Data?) throws -> EncryptedPayload {
        try encrypt(body, audio: nil, kind: .text, copy: .blocked, to: recipient, mode: mode, attaching: attaching)
    }
}
