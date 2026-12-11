import Foundation

/// Metadados de um draft PERSISTIDO (§12.7) — o que a lista vê; o conteúdo só via `open` (e ele
/// pode ser texto-puro-cifrado-pela-draftKey ou um SBXV de cifra ativa). O `title` é metadado
/// SENSÍVEL: vive DENTRO do índice cifrado, nunca em nome de arquivo.
public struct Draft: Sendable, Equatable, Hashable {
    public let id: UUID
    public let title: String?
    /// Título definido PELO USUÁRIO (rename) — tem precedência sobre o derivado/"—" e persiste até novo
    /// rename (vazio limpa). `nil` = nunca renomeado. Como o `pinnedVaultKeyId`, índice antigo decodifica nil.
    public let customTitle: String?
    /// Cifra ATIVA (N34): o conteúdo guardado é um SBXV (chave do cofre §12.5) sob a draftKey —
    /// vem de QUEM SELA (o `keyId` do SBXV, em `DraftService.save`), nunca do sniff do magic: um texto puro que começa com "SBXV" segue texto puro (G4 r23, W3).
    public let activelyEncrypted: Bool
    /// A chave pessoal CRAVADA neste draft (a última usada para cifrar) — PERSISTE mesmo quando o conteúdo
    /// volta a texto puro (editar tira o cadeado, mas a chave fica lembrada): re-cifrar é 1 toque, sem
    /// re-listar. `nil` = nunca foi cifrado. Cifrado → do próprio SBXV; texto puro → preservada no índice; o rascunho NOVO do texto desprendido de um já cifrado → herdada dele (`saveDraft(_:pinnedTo:)`, TASK-98).
    public let pinnedVaultKeyId: VaultKeyID?
    public let createdAt: UInt64    // Unix-secs (a régua da canonicidade; relógio INJETADO no save)
    public let updatedAt: UInt64

    // Espelho do memberwise sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init(id: UUID, title: String?, customTitle: String?,
                                       activelyEncrypted: Bool, pinnedVaultKeyId: VaultKeyID?,
                                       createdAt: UInt64, updatedAt: UInt64) {
        self.id = id; self.title = title; self.customTitle = customTitle
        self.activelyEncrypted = activelyEncrypted; self.pinnedVaultKeyId = pinnedVaultKeyId
        self.createdAt = createdAt; self.updatedAt = updatedAt
    }

    /// O título a EXIBIR (§12.7, anti-vazamento): o custom (rename) primeiro; senão, quem JÁ FOI cifrado por
    /// chave (tem chave cravada) é "—" — nunca a 1ª linha, que vazaria o conteúdo protegido pela chave, e que
    /// GRUDA mesmo depois de virar texto puro / salvar sem chave; senão, a 1ª linha derivada. O cadeado
    /// (`activelyEncrypted`, cifra ATIVA) é independente disto — ele some ao editar; o "—" segue o "já foi cifrado".
    /// `nil` = não há título a mostrar (rascunho sem título: o texto de tela é do app, que o traduz na borda; o kit não carrega texto de tela, TASK-101).
    public var displayTitle: String? {
        if let customTitle, !customTitle.isEmpty { return customTitle }
        if pinnedVaultKeyId != nil { return "—" }
        return title
    }

    /// O título derivado do texto de um rascunho (forma F5.6): a 1.ª linha não vazia, até 60 caracteres; `nil` sem nenhuma. A fonte única da regra
    /// (TASK-113/TASK-110, 19/11, decisão D): o compor do app a chama ao guardar, e a cura do índice perdido, ao reconstruir a entrada do rascunho sem
    /// chave cravada (`DraftService.rebuiltEntry`); o com chave cravada nunca a usa (§12.7). Sem texto de tela: nada a localizar.
    @_spi(SealboxInternal) public static func derivedTitle(from text: String) -> String? {
        let first = text.split(separator: "\n", omittingEmptySubsequences: true).first
        return first.map { String($0.prefix(titleLimit)) }
    }

    /// O limite do título derivado, em caracteres do Swift (o dono do número das duas formas).
    private static let titleLimit = 60

    /// A MESMA regra do `derivedTitle(from:)`, lida dos BYTES UTF-8 do rascunho (TASK-116, AT8-05): o kit não materializa o rascunho inteiro
    /// em `String` só para tirar a 1.ª linha. A `String` nasce só da linha, e dela só o começo que o título usa. Por que dá o MESMO título
    /// (o teste compara as duas formas): o «\n» do `split` é o caractere U+000A sozinho, e o U+000A só não é caractere sozinho depois de um
    /// «\r» (o «\r\n» é um caractere só); a quebra de caractere antes e depois de um «\n» é obrigatória, então a linha se parte em
    /// caracteres como dentro do texto inteiro; o byte 0x0A nunca é parte de outra sequência UTF-8, então o `String(decoding:)` da linha lê
    /// os mesmos escalares que o do texto inteiro (o U+FFFD dos bytes ruins inclusive). Do começo da linha se decodifica um trecho cortado
    /// antes de uma cabeça de escalar (nunca no meio de uma sequência) e, se ele tem MAIS de `titleLimit` caracteres, os `titleLimit`
    /// primeiros já são finais (a quebra entre dois caracteres se decide pelo que vem antes e pelo escalar seguinte, que o trecho tem);
    /// senão o trecho dobra, até a linha inteira.
    @_spi(SealboxInternal) public static func derivedTitle(fromUTF8 content: Data) -> String? {
        guard let line = firstLine(content) else { return nil }
        var take = min(line.count, 4 * titleLimit)
        while true {
            let end = take >= line.count ? line.upperBound : scalarStart(content, atOrBefore: line.lowerBound + take, from: line.lowerBound)
            let head = String(decoding: content[line.lowerBound..<end], as: UTF8.self)
            if end == line.upperBound || head.count > titleLimit { return String(head.prefix(titleLimit)) }
            take = min(line.count, take * 2)
        }
    }

    /// Os bytes da 1.ª linha não vazia: a separação é o byte 0x0A que não vem depois de um 0x0D (o «\n» do `split`); `nil` sem nenhuma.
    private static func firstLine(_ content: Data) -> Range<Int>? {
        var start = content.startIndex
        var i = content.startIndex
        while i < content.endIndex {
            if content[i] == 0x0A, i == content.startIndex || content[i - 1] != 0x0D {
                if i > start { return start..<i }
                start = i + 1
            }
            i += 1
        }
        return start < content.endIndex ? start..<content.endIndex : nil
    }

    /// O maior índice `<= at` (e `>= floor`) que não é byte de continuação UTF-8: o corte antes dele não parte nenhuma sequência.
    private static func scalarStart(_ content: Data, atOrBefore at: Int, from floor: Int) -> Int {
        var i = at
        while i > floor, content[i] & 0xC0 == 0x80 { i -= 1 }
        return i
    }
}

/// TASK-129 K8b (spec-audio-compor §16.4.1, R-5a): o áudio de um rascunho de texto puro aberto (`openDraftContent`). `audioDiscarded`: o
/// registro tinha áudio, a estrutura vale e o áudio foi recusado — o texto volta, sem os bytes recusados, e o sinal sobe (nunca mudo).
/// K9b (§16.3.2, §16.4.1 «A mensagem»): o mesmo enum é o áudio da mensagem aberta, pelo nome `MessageAudio`.
public enum DraftAudio: Sendable {
    case absent
    case kept(SecureAudio)
    case audioDiscarded

    /// O clipe, só no `.kept`.
    public var clip: SecureAudio? {
        if case .kept(let audio) = self { return audio }
        return nil
    }

    /// O ponto único de quem abre um recipiente: os bytes ⇒ `.kept` pelo `SecureAudio(validating:)` (o `parse`; recusado ⇒ lança); sem bytes e
    /// com o áudio recusado pelo decode ⇒ `.audioDiscarded`; senão `.absent`. Os bytes são de quem chama, que os zera.
    @_spi(SealboxInternal) public init(opening bytes: Data?, discarded: Bool) throws {
        if let bytes { self = .kept(try SecureAudio(validating: bytes)) } else { self = discarded ? .audioDiscarded : .absent }
    }
}

/// O áudio de uma mensagem aberta (época, sessão, SBXV/SBXG): o `DraftAudio`, os mesmos três casos (K9b; um enum só, decisão da sessão de 16/11).
public typealias MessageAudio = DraftAudio

/// Erros dos drafts — falha fechada.
public enum DraftError: Error, Equatable {
    case unknownDraft(UUID)     // nunca salvo, deletado OU pós-shredding (a draftKey morreu)
    case corruptedIndex         // índice presente mas ilegível
    /// F5.6: o draft TEM cifra ativa (N34) — abrir como texto puro é erro de rota; use `openSealedDraft`.
    case requiresVaultKey(UUID)
    /// F5.6: o inverso — `openSealedDraft` num draft de texto puro.
    case notSealed(UUID)
    /// TASK-129 (spec-audio-compor §9.1, achado 1): o registro tem áudio (o bit2) e o caminho é só de texto — as gravações só de texto e o
    /// `openDraft` lançam, e nada perde o áudio em silêncio. Abrir é o `openDraftContent`; tirar o áudio, o `removeAudio`.
    case hasAudio
    /// TASK-129 (§9.1, revisão da K3, achado 1): o texto que decodifica como SBXV não vai com áudio — o decode do backup recusaria o pacote
    /// inteiro. A gravação com áudio recusa antes do disco: é o texto da pessoa que o app não aceita junto do áudio, não dado corrompido.
    case audioWithSealedContent
}
