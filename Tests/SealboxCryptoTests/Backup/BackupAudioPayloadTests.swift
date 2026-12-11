import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto
import SealboxCryptoTestSupport

/// TASK-129, K3 (spec-audio-compor §9.2) — o payload do backup `0x04`: no rascunho, depois do `putSecret(content)`, `flag u8 0/2` e, com 2 (o áudio selado,
/// §16.3.1, K9b; o 1 de antes não se reutiliza), `LP(áudio)` pelo `putSecret`. O decode recusa com `malformedPayload` a flag fora de 0/2, o áudio vazio e o SBXV com áudio (a ESTRUTURA,
/// R-5e); o áudio acima de T − R com a estrutura válida não derruba o pacote: o rascunho vem com o texto, sem o áudio e com o sinal (§16.4.1,
/// R-5a, K8b); texto + áudio acima do teto (R-4) é levado. O áudio dos casos é o selado válido do `SealedAudioFixture`, no tamanho que cada caso fixa. O `0x03` de antes continua lido, como «sem áudio»; o SBXK aceita `0x03` e `0x04`, e só versão
/// desconhecida falha fechado.
@Suite("TASK-129 K3 — o payload do backup 0x04 e a leitura do 0x03 (§9.2)")
struct BackupAudioPayloadTests {
    /// O payload gravado pelo `BackupPayload.encode` de ANTES da K3 (a base 99d88b90e, versão 0x03), em hex: o material do
    /// `gera-fixtures.swift` do harness da K3 (sem contato) com dois rascunhos — «texto puro de antes» (título «Rascunho», nome «Meu») e
    /// «segundo» (sem título). Gerado pelo encoder real, nunca escrito à mão.
    static let payload03 = "00000040111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111110000002012121212121212121212121212121212121212121212121212121212121212120000002013131313131313131313131313131313131313131313131313131313131313130000002014141414141414141414141414141414141414141414141414141414141414140100000020151515151515151515151515151515151515151515151515151515151515151500000001000000000000000000000000000000a10000000a6b656d5175616e74756d0000000100000002000000006b49d20000000020161616161616161616161616161616161616161616161616161616161616161600000002000000050000000a6b656d436c6173736963000000010000000a6b656d436f6d70616374000000010000000a6b656d5175616e74756d000000020000000b7369676e436c6173736963000000010000000b7369676e5175616e74756d000000010000000245750000000000000000010000000807070707070707070000000653656e6861730000002017171717171717171717171717171717171717171717171717171717171717170000000100000008090909090909090900000008506c616e74c3a36f00000020181818181818181818181818181818181818181818181818181818181818181800000002000000000000000000000000000000d1010000000852617363756e686f01000000034d657500000013746578746f207075726f20646520616e746573000000006b49d200000000006b49d264000000000000000000000000000000d2000000000007736567756e646f000000006b49d2c8000000006b49d32c"
    static let draft1 = UUID(uuidString: "00000000-0000-0000-0000-0000000000D1")!
    static let draft2 = UUID(uuidString: "00000000-0000-0000-0000-0000000000D2")!

    private static func bytes(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { i -> UInt8 in
            let start = hex.index(hex.startIndex, offsetBy: i)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }

    private static func raw(_ key: SymmetricKey?) -> Data? { key?.withUnsafeBytes { Data($0) } }

    /// O material sem contato (o conjunto de épocas do modo Software, como no `BackupOpenDraftsTests`) com os rascunhos dados.
    private static func material(_ drafts: [ExportableDraft]) -> ExportableKeyMaterial {
        let epochs = Dictionary(uniqueKeysWithValues: RotatableKey.operationKeys(for: .software).map { ($0.rawValue, UInt32($0 == .kemQuantum ? 2 : 1)) })
        return ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(data: Data(repeating: 0x11, count: 64)), kemCompactoPriv: SymmetricKey(data: Data(repeating: 0x12, count: 32)),
            kemQuantumPriv: SymmetricKey(data: Data(repeating: 0x13, count: 32)), signClassicoPriv: SymmetricKey(data: Data(repeating: 0x14, count: 32)),
            signQuantumPriv: nil, retainedOldKEMKeys: [], certEpoch: 2, currentKeyEpochs: epochs, name: "Eu", hardwareMode: .software,
            contacts: [], recoverableVaultKeys: [], recoverableSharedKeys: [], recoverableDrafts: drafts)
    }

    private static func draft(_ id: UUID, text: Data, audio: Data?) -> ExportableDraft {
        ExportableDraft(id: id, title: "t", content: SymmetricKey(data: text), audio: audio.map { SymmetricKey(data: $0) },
                        createdAt: 1_800_000_000, updatedAt: 1_800_000_100)
    }

    @Test("o escritor grava 0x04 no SBXK e o payload leva o áudio: o rascunho com áudio e o sem voltam iguais, nas duas leituras")
    func roundTripV4() throws {
        #expect(SBXKCodec.version == 0x04)
        let audio = SealedAudioFixture.clip(byteCount: 500, fill: 0x07)
        let m = Self.material([Self.draft(Self.draft1, text: Data("com áudio".utf8), audio: audio),
                               Self.draft(Self.draft2, text: Data("sem áudio".utf8), audio: nil)])
        let payload = try BackupPayload.encode(m)
        let back = try BackupPayload.decode(payload, version: 0x04).recoverableDrafts
        #expect(back.count == 2)
        #expect(Self.raw(back[0].content) == Data("com áudio".utf8))
        #expect(Self.raw(back[0].audio) == audio)
        #expect(back[1].audio == nil)
        let only = try BackupPayload.decodeDrafts(payload, ids: [Self.draft1], version: 0x04)
        #expect(only.count == 1 && Self.raw(only[0].audio) == audio)
        // a forma do rascunho no fim do payload: … ‖ LP(conteúdo) ‖ flag 2 ‖ LP(áudio) ‖ createdAt ‖ updatedAt (o segundo, sem áudio, flag 0)
        #expect(payload.suffix(17).first == 0x00)
    }

    @Test("o payload 0x03 de antes (o fixture) lê como sem áudio, inteiro e só os rascunhos; lido como 0x04, `malformedPayload`")
    func readsV3AsNoAudio() throws {
        let payload = Self.bytes(Self.payload03)
        let drafts = try BackupPayload.decode(payload, version: 0x03).recoverableDrafts
        #expect(drafts.map(\.id) == [Self.draft1, Self.draft2])
        #expect(drafts.allSatisfy { $0.audio == nil })
        #expect(Self.raw(drafts[0].content) == Data("texto puro de antes".utf8))
        #expect(drafts[0].title == "Rascunho" && drafts[0].customTitle == "Meu")
        #expect(Self.raw(drafts[1].content) == Data("segundo".utf8))
        let only = try BackupPayload.decodeDrafts(payload, ids: [Self.draft2], version: 0x03)
        #expect(only.count == 1 && only[0].audio == nil)
        #expect(throws: BackupCryptoError.malformedPayload) { _ = try BackupPayload.decode(payload, version: 0x04) }
    }

    @Test("recusas do 0x04 (`malformedPayload`, R-5e): a flag fora de 0/2 (o 1 de antes e o 3), o áudio vazio, o SBXV com áudio (também acima de T − R) e o LP do áudio curto")
    func refusals() throws {
        let max = PastedWireLimit.maxPlaintextUTF8Bytes
        let plain = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: Data("x".utf8), audio: nil)]))
        let flagAt = plain.count - 17   // flag ‖ createdAt ‖ updatedAt
        #expect(plain[flagAt] == 0x00)
        var flagOne = plain; flagOne[flagAt] = 0x01
        var flagThree = plain; flagThree[flagAt] = 0x03
        // a flag fora de 0/2 diante de um áudio válido (o resto do rascunho lê certo como áudio): só a regra da flag a recusa
        let small = SealedAudioFixture.clip(byteCount: SealedAudioFixture.minimumByteCount)
        let withAudio = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: Data("x".utf8), audio: small)]))
        let audioFlagAt = withAudio.count - 16 - small.count - 4 - 1   // flag ‖ LP(áudio) ‖ createdAt ‖ updatedAt
        #expect(withAudio[audioFlagAt] == 0x02)
        var flagOneBeforeAudio = withAudio; flagOneBeforeAudio[audioFlagAt] = 0x01
        var flagThreeBeforeAudio = withAudio; flagThreeBeforeAudio[audioFlagAt] = 0x03
        var emptyAudio = plain; emptyAudio.replaceSubrange(flagAt..<flagAt + 1, with: Data([0x02, 0, 0, 0, 0]))
        var shortLP = plain; shortLP.replaceSubrange(flagAt..<flagAt + 1, with: Data([0x02, 0, 0, 0, 9, 1, 2]))
        let maxAudio = max - AudioClip.reservedTextBytes
        let sbxv = SBXVCodec(magic: SBXVCodec.magicSBXV).header(aeadID: 0x01, keyId: Data(repeating: 7, count: 8), commit: Data(count: 32))
            + Data(count: 12 + 16)
        let sealedWithAudio = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: sbxv, audio: small)]))
        // K8b (R-5e): a estrutura decide antes do orçamento — o SBXV com o áudio acima de T − R segue recusando o pacote inteiro
        let sealedOver = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: sbxv,
                                                                            audio: SealedAudioFixture.clip(byteCount: maxAudio + 1))]))
        for (name, data) in [("flag 1", flagOne), ("flag 3", flagThree), ("flag 1 diante do áudio", flagOneBeforeAudio),
                             ("flag 3 diante do áudio", flagThreeBeforeAudio), ("áudio vazio", emptyAudio),
                             ("SBXV com áudio", sealedWithAudio), ("SBXV com o áudio acima de T − R", sealedOver), ("LP do áudio curto", shortLP)] {
            #expect(throws: BackupCryptoError.malformedPayload, "\(name)") { _ = try BackupPayload.decode(data, version: 0x04) }
            #expect(throws: BackupCryptoError.malformedPayload, "\(name), só os rascunhos") {
                _ = try BackupPayload.decodeDrafts(data, ids: [Self.draft1], version: 0x04)
            }
        }
        // a borda: o áudio em T − R exato lê; o SBXV sem áudio segue lendo (o rascunho selado de sempre)
        let ceilingAudio = SealedAudioFixture.clip(byteCount: maxAudio)
        let atCeiling = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: Data("x".utf8), audio: ceilingAudio)]))
        #expect(Self.raw(try BackupPayload.decode(atCeiling, version: 0x04).recoverableDrafts.first?.audio) == ceilingAudio)
        let sealed = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: sbxv, audio: nil)]))
        #expect(try BackupPayload.decode(sealed, version: 0x04).recoverableDrafts.count == 1)
    }

    @Test("§16.4.1 R-4: o pacote com um rascunho de texto + áudio acima do teto (o áudio válido por si) restaura os dois, nas duas leituras")
    func pacoteComRascunhoR4Restaura() throws {
        let max = PastedWireLimit.maxPlaintextUTF8Bytes
        let text = Data(repeating: 0x61, count: 200_000), audio = SealedAudioFixture.clip(byteCount: 1_300_000, fill: 0x3C)   // a cena do achado 1
        #expect(text.count + audio.count > max && audio.count <= max - AudioClip.reservedTextBytes, "a premissa: R-4")
        let payload = try BackupPayload.encode(Self.material([Self.draft(Self.draft1, text: text, audio: audio)]))
        let back = try BackupPayload.decode(payload, version: 0x04).recoverableDrafts
        #expect(back.count == 1 && Self.raw(back[0].content) == text && Self.raw(back[0].audio) == audio)
        let only = try BackupPayload.decodeDrafts(payload, ids: [Self.draft1], version: 0x04)
        #expect(only.count == 1 && Self.raw(only[0].content) == text && Self.raw(only[0].audio) == audio)
    }

    @Test("§16.4.1 R-5a (K8b) — o pacote com identidade, uma chave e três rascunhos, um com o áudio acima de T − R: tudo restaura; esse volta com o texto, sem o áudio e com o sinal, nas duas leituras")
    func backupComUmRascunhoDeAudioRecusadoRestauraTudo() throws {
        let maxAudio = PastedWireLimit.maxPlaintextUTF8Bytes - AudioClip.reservedTextBytes
        let refusedID = UUID(uuidString: "00000000-0000-0000-0000-0000000000D3")!
        let good = SealedAudioFixture.clip(byteCount: 500, fill: 0x03)
        // o áudio selado válido por si, mas acima de T − R: o `storable` o recusa (a classe áudio pelo tamanho; o cookie trocado está no
        // `BackupSealedAudioTests`)
        let base = Self.material([Self.draft(Self.draft1, text: Data("com áudio".utf8), audio: good),
                                  Self.draft(refusedID, text: Data("o texto fica".utf8),
                                             audio: SealedAudioFixture.clip(byteCount: maxAudio + 1, fill: 0x3C)),
                                  Self.draft(Self.draft2, text: Data("só texto".utf8), audio: nil)])
        let vault = ExportableVaultKey(keyId: Data(repeating: 7, count: 8), name: "Planta", key: SymmetricKey(data: Data(repeating: 0x18, count: 32)))
        let m = ExportableKeyMaterial(identityRootPriv: base.identityRootPriv, kemCompactoPriv: base.kemCompactoPriv, kemQuantumPriv: base.kemQuantumPriv,
                                      signClassicoPriv: base.signClassicoPriv, signQuantumPriv: nil, retainedOldKEMKeys: [], certEpoch: 2,
                                      currentKeyEpochs: base.currentKeyEpochs, name: "Eu", hardwareMode: .software, contacts: [],
                                      recoverableVaultKeys: [vault], recoverableSharedKeys: [], recoverableDrafts: base.recoverableDrafts)
        let payload = try BackupPayload.encode(m)
        let back = try BackupPayload.decode(payload, version: 0x04)
        #expect(back.name == "Eu" && back.recoverableVaultKeys.map(\.name) == ["Planta"], "o pacote não restaurou inteiro")
        let drafts = back.recoverableDrafts
        #expect(drafts.map(\.id) == [Self.draft1, refusedID, Self.draft2])
        #expect(Self.raw(drafts[0].audio) == good && !drafts[0].audioDiscarded)
        #expect(Self.raw(drafts[1].content) == Data("o texto fica".utf8))
        #expect(drafts[1].audio == nil, "o áudio recusado saiu do decode")
        #expect(drafts[1].audioDiscarded, "o descarte é mudo")
        #expect(drafts[2].audio == nil && !drafts[2].audioDiscarded)
        #expect(drafts.filter(\.audioDiscarded).map(\.id) == [refusedID])
        let only = try BackupPayload.decodeDrafts(payload, ids: [refusedID], version: 0x04)
        #expect(only.count == 1 && only[0].audio == nil && only[0].audioDiscarded && Self.raw(only[0].content) == Data("o texto fica".utf8))
    }

    @Test("o SBXK aceita 0x03 e 0x04 (a versão lida vai ao contêiner e à AAD); 0x02 e 0x05 ⇒ `unsupportedVersion`")
    func containerVersions() throws {
        let codec = SBXKCodec()
        let salt = Data(repeating: 0x0A, count: 16), commitment = Data(repeating: 0x0C, count: 32), box = Data(count: 12 + 16)
        let current = codec.header(aeadID: SBXKCodec.aeadAESGCM, salt: salt, commitment: commitment) + box
        #expect(current[4] == 0x04)
        for version: UInt8 in [0x03, 0x04] {
            var wire = current; wire[4] = version
            let c = try codec.decode(wire)
            #expect(c.version == version)
            #expect(c.aad == SBXKCodec.aad(aeadID: SBXKCodec.aeadAESGCM, salt: salt, commitment: commitment, version: version))
            #expect(codec.header(aeadID: c.aeadID, salt: c.salt, commitment: c.commitment, version: c.version) + c.box == wire)
        }
        #expect(SBXKCodec.aad(aeadID: 0x01, salt: salt, commitment: commitment, version: 0x03)
                != SBXKCodec.aad(aeadID: 0x01, salt: salt, commitment: commitment, version: 0x04))
        for version: UInt8 in [0x02, 0x05] {
            var wire = current; wire[4] = version
            #expect(throws: SBXKDecodeError.unsupportedVersion(version)) { _ = try codec.decode(wire) }
        }
    }
}
