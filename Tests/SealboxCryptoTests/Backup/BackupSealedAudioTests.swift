import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto
import SealboxCryptoTestSupport

/// O payload do backup com o áudio selado (spec-audio-compor §16.3.1, a linha do backup, e §16.4.1, TASK-129 K9b): a versão segue `0x04`;
/// o flag do áudio do rascunho passa de `1` a **`2`**; o `1` (o ADPCM de antes) recusa o pacote inteiro (`malformedPayload`); o `0` segue
/// sem áudio. O áudio que o `parse` recusa, com a estrutura válida, não derruba o pacote (R-5a).
@Suite("TASK-129 K9b — o backup com o áudio selado: o flag 2, o flag 1 recusado, o áudio recusado sai sozinho (§16.3.1, §16.4.1)")
struct BackupSealedAudioTests {
    private static let d1 = UUID(uuidString: "00000000-0000-0000-0000-0000000000D1")!
    private static let d2 = UUID(uuidString: "00000000-0000-0000-0000-0000000000D2")!
    private static let d3 = UUID(uuidString: "00000000-0000-0000-0000-0000000000D3")!

    private static func raw(_ key: SymmetricKey?) -> Data? { key?.withUnsafeBytes { Data($0) } }

    /// O material sem contato do `BackupAudioPayloadTests`, com os rascunhos dados.
    private static func material(_ drafts: [ExportableDraft]) -> ExportableKeyMaterial {
        let epochs = Dictionary(uniqueKeysWithValues: RotatableKey.operationKeys(for: .software).map { ($0.rawValue, UInt32($0 == .kemQuantum ? 2 : 1)) })
        return ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(data: Data(repeating: 0x11, count: 64)), kemCompactoPriv: SymmetricKey(data: Data(repeating: 0x12, count: 32)),
            kemQuantumPriv: SymmetricKey(data: Data(repeating: 0x13, count: 32)), signClassicoPriv: SymmetricKey(data: Data(repeating: 0x14, count: 32)),
            signQuantumPriv: nil, retainedOldKEMKeys: [], certEpoch: 2, currentKeyEpochs: epochs, name: "Eu", hardwareMode: .software,
            contacts: [], recoverableVaultKeys: [], recoverableSharedKeys: [], recoverableDrafts: drafts)
    }

    private static func draft(_ id: UUID, text: String, audio: Data?) -> ExportableDraft {
        ExportableDraft(id: id, title: "t", content: SymmetricKey(data: Data(text.utf8)), audio: audio.map { SymmetricKey(data: $0) },
                        createdAt: 1_800_000_000, updatedAt: 1_800_000_100)
    }

    @Test("§16.3.1 o flag do áudio é 2 e o rascunho volta igual; o mesmo pacote com o flag 1 de antes ⇒ malformedPayload, nas duas leituras")
    func oFlagE2EO1ERecusado() throws {
        let audio = SealedAudioFixture.clip(byteCount: 300)
        let payload = try BackupPayload.encode(Self.material([Self.draft(Self.d1, text: "x", audio: audio)]))
        let flagAt = payload.count - 16 - audio.count - 4 - 1   // flag ‖ LP(áudio) ‖ createdAt ‖ updatedAt
        #expect(payload[flagAt] == 0x02)
        let back = try BackupPayload.decode(payload, version: 0x04).recoverableDrafts
        #expect(Self.raw(back[0].audio) == audio && !back[0].audioDiscarded)
        var old = payload
        old[flagAt] = 0x01
        #expect(throws: BackupCryptoError.malformedPayload) { _ = try BackupPayload.decode(old, version: 0x04) }
        #expect(throws: BackupCryptoError.malformedPayload) { _ = try BackupPayload.decodeDrafts(old, ids: [Self.d1], version: 0x04) }
    }

    @Test("§16.4.1 backupComUmRascunhoDeAudioRecusadoRestauraTudo: três rascunhos, um com o cookie trocado — o pacote decodifica inteiro; esse volta com o texto, sem o áudio e com o sinal, nas duas leituras")
    func backupComUmRascunhoDeAudioRecusadoRestauraTudo() throws {
        let good = SealedAudioFixture.clip(byteCount: 300)
        var bad = SealedAudioFixture.clip(byteCount: 300)
        bad[bad.startIndex + 13] ^= 0xFF
        let payload = try BackupPayload.encode(Self.material([Self.draft(Self.d1, text: "um", audio: good),
                                                              Self.draft(Self.d2, text: "dois", audio: bad),
                                                              Self.draft(Self.d3, text: "três", audio: nil)]))
        let m = try BackupPayload.decode(payload, version: 0x04)
        #expect(m.name == "Eu")
        let drafts = m.recoverableDrafts
        #expect(drafts.map(\.id) == [Self.d1, Self.d2, Self.d3])
        #expect(Self.raw(drafts[0].audio) == good && !drafts[0].audioDiscarded)
        #expect(Self.raw(drafts[1].content) == Data("dois".utf8) && drafts[1].audio == nil && drafts[1].audioDiscarded)
        #expect(drafts[2].audio == nil && !drafts[2].audioDiscarded)
        let only = try BackupPayload.decodeDrafts(payload, ids: [Self.d2], version: 0x04)
        #expect(only.count == 1 && only[0].audio == nil && only[0].audioDiscarded)
    }
}
