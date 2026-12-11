import Foundation

/// O teto do áudio selado (spec-audio-compor §3, achado 3; §16.4, D2): a FUNÇÃO ÚNICA que diz se um texto e um áudio cabem juntos numa
/// mensagem. O teto `T` é o do texto (`PastedWireLimit.maxPlaintextUTF8Bytes`), sobre a SOMA dos dois (dono: «a duração é o mesmo limite do
/// texto»), com `R` = `reservedTextBytes` dele reservados ao texto (D2: «o áudio não pode usar o espaço do texto mas o texto pode usar o espaço
/// do áudio»), e o áudio tem ao menos 1 B (o áudio vazio não é áudio). Chamam o `fits` quem SELA: os dois `decode` do corpo, as guardas de
/// envio, o selo do compor e o gravador. Guardar (o registro do rascunho, as fachadas do rascunho e o backup) não exige a soma: usa o
/// `storable`/`draftStorable` (§16.4.1). Nenhum outro número.
public enum AudioClip {
    /// `R` (D2): os bytes do teto que ficam com o texto; 64 KB lido como 64 000 B, decimal como o teto (§16.0).
    public static let reservedTextBytes = 64_000

    /// Selar: `a ≥ 1` e `a ≤ T − max(R, t)` — o mesmo que `a ≤ T − R` e `t + a ≤ T` (§16.4).
    public static func fits(textCount: Int, audioCount: Int) -> Bool {
        audioCount >= 1 && audioCount <= PastedWireLimit.maxPlaintextUTF8Bytes - max(reservedTextBytes, textCount)
    }

    /// Guardar (§16.4.1): o áudio válido POR SI, `1 ≤ a ≤ T − R` (o máximo que o gravador produz), sem a soma com o texto. O repouso, o
    /// rascunho e o backup nunca perdem o que o compor aceita; só o selo exige caber (`fits`).
    public static func storable(audioCount: Int) -> Bool {
        audioCount >= 1 && audioCount <= PastedWireLimit.maxPlaintextUTF8Bytes - reservedTextBytes
    }

    /// O que o fio faz com um áudio (§16.3.2, as duas classes, K9b): `.tooLarge` é a regra 11 (a soma com o texto, o vazio), ESTRUTURA de
    /// quem carrega ⇒ o recipiente inteiro é recusado; `.audioRejected` é o `parse` do nosso formato ⇒ o recipiente abre com o texto, sem o
    /// áudio, com a regra; `.accepted` traz o cabeçalho.
    @_spi(SealboxInternal) public enum AudioClipCheck: Equatable {
        case accepted(SealedAudioHeader)
        case tooLarge
        case audioRejected(SealedAudioError)
    }

    /// A função única do fio (os decodes do corpo, o SBXV/SBXG, o selo com áudio): a 11 pelo `fits`, ANTES do `parse`, que não recebe o
    /// tamanho do texto (§16.3.2, «Onde (v3.2, 7d)»).
    @_spi(SealboxInternal) public static func check(textCount: Int, audio: Data) -> AudioClipCheck {
        guard fits(textCount: textCount, audioCount: audio.count) else { return .tooLarge }
        do {
            return .accepted(try SealedAudioCodec.parse(audio))
        } catch {
            return .audioRejected(error)
        }
    }

    /// O rascunho com áudio (spec-audio-compor §9.1, revisão da K3, achado 1; §16.4.1): o áudio válido por si (o `storable` e o `parse`) e o
    /// texto que NÃO decodifica como SBXV (o decode estrito, nunca o magic sozinho — o critério do `restore`); o texto de qualquer tamanho,
    /// como sem áudio. A função única de quem GRAVA (o encode do `DraftRecord`); quem LÊ (o parse do registro, o decode do backup) usa o
    /// `draftCheck`, do qual ela é o caso `.kept`: o mesmo critério dos dois lados.
    @_spi(SealboxInternal) public static func draftStorable(text: Data, audio: Data) -> Bool {
        draftCheck(text: text, audio: audio) == .kept
    }

    /// O par guardado (o registro do rascunho, o pacote do backup) nas duas classes de recusa (§16.3.2, §16.4.1, R-5e × R-5a, K8b).
    @_spi(SealboxInternal) public enum DraftAudioCheck: Equatable {
        /// a estrutura vale e o áudio é aceitável: os dois voltam
        case kept
        /// a estrutura vale e o ÁUDIO é recusado (R-5a): o texto volta sem ele, com o sinal
        case discarded
        /// a ESTRUTURA não vale (R-5e): o recipiente inteiro é recusado, como antes
        case malformed
    }

    /// A ESTRUTURA primeiro (o áudio vazio e o texto que decodifica como SBXV: nunca têm o par), depois o ÁUDIO pelo `storable` e pelo
    /// `parse` do formato (K9b), o ponto único do «este áudio guardado é aceitável?». Nada que a estrutura recusa chega à pergunta do áudio.
    @_spi(SealboxInternal) public static func draftCheck(text: Data, audio: Data) -> DraftAudioCheck {
        guard audio.count >= 1, (try? SBXVCodec(magic: SBXVCodec.magicSBXV).decode(text)) == nil else { return .malformed }
        guard storable(audioCount: audio.count), (try? SealedAudioCodec.parse(audio)) != nil else { return .discarded }
        return .kept
    }

    /// A guarda de envio dos dois regimes (o E4 simétrico do `MessageCipher` e do `SessionCipher`): sem áudio, o teto do texto de sempre;
    /// com áudio, o `fits` — o mesmo que o decode de quem recebe aplica.
    static func sendable(textCount: Int, audioCount: Int?) -> Bool {
        guard let audioCount else { return PastedWireLimit.plaintextWithinLimit(utf8Count: textCount) }
        return fits(textCount: textCount, audioCount: audioCount)
    }
}
