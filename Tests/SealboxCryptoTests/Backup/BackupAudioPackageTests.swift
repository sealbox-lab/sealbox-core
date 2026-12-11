import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto
@_spi(TestSupport) @testable import SealboxArgon2id
import SealboxCryptoTestSupport

/// TASK-129, K3 (spec-audio-compor §9.2) — o pacote inteiro (o SBXK com o AEAD): o automático que o dono já tem (0x03) segue abrindo, como
/// «sem áudio», e o 0x04 leva o áudio. O pacote 0x03 é montado com o payload gravado pelo código de antes (o fixture do
/// `BackupAudioPayloadTests`) sob o cabeçalho e a AAD da versão 0x03, como o escritor de antes os montava.
@Suite("TASK-129 K3 — o pacote 0x03 de antes abre sem áudio; o 0x04 leva o áudio (§9.2)")
struct BackupAudioPackageTests {
    let crypto = BackupCrypto(kdf: Argon2id())
    let salt = Data(repeating: 0x0A, count: 16), commitment = Data(repeating: 0x0C, count: 32)
    let kEnc = SymmetricKey(size: .bits256)

    private static func bytes(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { i -> UInt8 in
            let start = hex.index(hex.startIndex, offsetBy: i)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }

    @Test("o pacote 0x03 (o payload de antes, a AAD da 0x03) abre pela chave guardada: os dois rascunhos, sem áudio")
    func oldPackageOpensWithoutAudio() throws {
        let payload = Self.bytes(BackupAudioPayloadTests.payload03)
        let aad = SBXKCodec.aad(aeadID: SBXKCodec.aeadAESGCM, salt: salt, commitment: commitment, version: 0x03)
        let box = try #require(try AES.GCM.seal(payload, using: kEnc, authenticating: aad).combined)
        let package = SBXKCodec().header(aeadID: SBXKCodec.aeadAESGCM, salt: salt, commitment: commitment, version: 0x03) + box
        #expect(package[4] == 0x03)
        let ids: Set<UUID> = [BackupAudioPayloadTests.draft1, BackupAudioPayloadTests.draft2]
        let drafts = try crypto.openDrafts(package, kEnc: kEnc, commitment: commitment, salt: salt, ids: ids)
        #expect(Set(drafts.map(\.id)) == ids)
        #expect(drafts.allSatisfy { $0.audio == nil })
        #expect(drafts.first { $0.id == BackupAudioPayloadTests.draft1 }?.content.withUnsafeBytes { Data($0) } == Data("texto puro de antes".utf8))
        // a mesma caixa sob o cabeçalho 0x04: a AAD não confere (a versão é autenticada), e nada abre
        var relabeled = package; relabeled[4] = 0x04
        #expect(throws: BackupCryptoError.decryptionFailed) {
            _ = try crypto.openDrafts(relabeled, kEnc: kEnc, commitment: commitment, salt: salt, ids: ids)
        }
    }

    @Test("o 0x04 do escritor leva o áudio do rascunho ida e volta pelo pacote")
    func newPackageCarriesAudio() throws {
        let audio = SealedAudioFixture.clip(byteCount: 1000, fill: 0x0B)   // o áudio selado válido (§16.3.2, K9b)
        let id = UUID()
        let epochs = Dictionary(uniqueKeysWithValues: RotatableKey.operationKeys(for: .software).map { ($0.rawValue, UInt32($0 == .kemQuantum ? 2 : 1)) })
        let m = ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(size: SymmetricKeySize(bitCount: 512)), kemCompactoPriv: SymmetricKey(size: .bits256),
            kemQuantumPriv: SymmetricKey(size: .bits256), signClassicoPriv: SymmetricKey(size: .bits256), signQuantumPriv: nil,
            retainedOldKEMKeys: [], certEpoch: 2, currentKeyEpochs: epochs, name: "Eu", hardwareMode: .software, contacts: [],
            recoverableVaultKeys: [], recoverableSharedKeys: [],
            recoverableDrafts: [ExportableDraft(id: id, title: "a", content: SymmetricKey(data: Data("legenda".utf8)),
                                                audio: SymmetricKey(data: audio), createdAt: 1, updatedAt: 2)])
        let package = try crypto.seal(m, kEnc: kEnc, commitment: commitment, salt: salt)
        #expect(package[4] == 0x04)
        let drafts = try crypto.openDrafts(package, kEnc: kEnc, commitment: commitment, salt: salt, ids: [id])
        #expect(drafts.first?.audio?.withUnsafeBytes { Data($0) } == audio)
    }
}
