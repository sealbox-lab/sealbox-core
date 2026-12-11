import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §22.1 (achado 1 da 6ª revisão) — o predicado de dono único que reconhece um blob ROTATIVO pelo NOME DO ARQUIVO, como a
/// listagem da raiz o devolve (`rootFilenames()`, o `lastPathComponent`): `blob.` seguido de `session.state`, `drafts.index`,
/// ou do prefixo `draft.` (com o ponto) seguido do UUID. Qualquer outro nome → nil — nunca pelo
/// CABEÇALHO (um nonce AES-GCM comum que comece em 0x02 daria falso positivo em ≈1/256 gravações, achado 2 da 5ª revisão).
@Suite("AppGroupStore.rotatingBlobName — o predicado pelo nome do arquivo (§22.1)")
struct RotatingBlobNameTests {

    @Test("os três nomes rotativos reconhecidos, com o nome lógico devolvido")
    func recognizesRotatingNames() {
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.session.state") == "session.state")
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.drafts.index") == "drafts.index")
        let id = UUID().uuidString
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.draft.\(id)") == "draft.\(id)")
    }

    @Test("o que NÃO é rotativo (o grafo, o rotation.state, config.*, o sentinela do lock) dá nil — mesmo com o BYTE do cabeçalho comum a rotativos")
    func nonRotatingNamesGiveNil() {
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.contacts.graph") == nil)
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.rotation.state") == nil)
        #expect(AppGroupStore.rotatingBlobName(fromFile: "config.retention.window") == nil)
        #expect(AppGroupStore.rotatingBlobName(fromFile: "session.lock") == nil)
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.pending.reply") == nil)   // o pedido de resposta (§23) saiu na U2: nenhum nome sem escritor
    }

    @Test("TASK-67, R23 — o sentinela do lock dos rascunhos (D) não é blob rotativo: o nome dele dá nil, e o coletor nunca o toma por arquivo de base")
    func draftsLockSentinelIsNotARotatingBlob() {
        #expect(AppGroupStore.rotatingBlobName(fromFile: RealAppGroupFileSystem.draftsLockSentinel) == nil)
    }

    @Test("drafts.index não casa com o prefixo draft. (o ponto separa; achado 6ª revisão)")
    func draftsIndexDoesNotMatchDraftPrefix() {
        // Se o predicado casasse por "draft" sem o ponto, "drafts.index" também bateria no ramo do draft — o teste prova
        // que ele bate no ramo CERTO (o nome que volta é o completo "drafts.index", não uma fatia do prefixo "draft").
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.drafts.index") == "drafts.index")
    }

    @Test("sem o prefixo blob. → nil, mesmo que o resto do nome bata")
    func requiresBlobPrefix() {
        #expect(AppGroupStore.rotatingBlobName(fromFile: "session.state") == nil)
        #expect(AppGroupStore.rotatingBlobName(fromFile: "drafts.index") == nil)
    }

    @Test("draft. seguido de algo que NÃO é UUID → nil (a validação, não só o prefixo)")
    func draftPrefixWithoutValidUUIDGivesNil() {
        #expect(AppGroupStore.rotatingBlobName(fromFile: "blob.draft.não-é-um-uuid") == nil)
    }
}
