import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto
@_spi(TestSupport) @testable import SealboxArgon2id

/// TASK-117, U1 — a abertura do pacote do automático com a chave GUARDADA (o blob `sal ‖ K ‖ commitment` do Keychain), sem a frase, que
/// devolve SÓ os rascunhos (a decisão da sessão sobre o achado 7 da P13 nº 1: o `box` é um texto cifrado só, decifra-se inteiro num buffer
/// zerado e se decodifica só a seção dos rascunhos; nenhuma chave das seções anteriores nasce). A K guardada é aleatória aqui (o selo do
/// automático não deriva: `BackupCrypto.seal(_:kEnc:commitment:salt:)`); só o KO2 deriva da frase.
@Suite("TASK-117 U1 — a abertura dos rascunhos com a chave guardada")
struct BackupOpenDraftsTests {
    let crypto = BackupCrypto(kdf: Argon2id())

    /// O blob guardado: sal(16) ‖ K(32) ‖ commitment(32), como o ligar (`stageAutoBackupKey`, gravado pelo `commitAutoBackupKey`) o grava.
    private struct Stored { let salt: Data; let kEnc: SymmetricKey; let commitment: Data }
    private static func stored() -> Stored {
        Stored(salt: SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }, kEnc: SymmetricKey(size: .bits256),
               commitment: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
    }

    /// O conjunto de épocas do modo Software (o decode inteiro exige exatamente `RotatableKey.operationKeys(for:)`; o mesmo de `BackupCryptoTests`).
    private static let softwareEpochs: [String: UInt32] = [
        "kemQuantum": 2, "kemClassic": 1, "kemCompact": 1, "signQuantum": 1, "signClassic": 1,
    ]
    static let reposted = Curve25519.KeyAgreement.PrivateKey().publicKey

    /// Material com TODAS as seções preenchidas (as privadas, uma retida, um contato com abertura reposta, um cofre, uma compartilhada) e dois
    /// rascunhos: um com título, outro só com o nome dado pela pessoa.
    private static func material() -> ExportableKeyMaterial {
        ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(size: SymmetricKeySize(bitCount: 512)), kemCompactoPriv: SymmetricKey(size: .bits256),
            kemQuantumPriv: SymmetricKey(size: .bits256), signClassicoPriv: SymmetricKey(size: .bits256),
            signQuantumPriv: SymmetricKey(size: .bits256),
            retainedOldKEMKeys: [ExportableRetainedKEMKey(id: OldKeyID(), key: .kemQuantum, introducedAtEpoch: 1, retiredAtEpoch: 2,
                                                          rotatedAt: 1_800_000_000, material: SymmetricKey(size: .bits256))],
            certEpoch: 2, currentKeyEpochs: softwareEpochs, name: "Eu", hardwareMode: .software,
            contacts: [ExportableContact(name: "Bia", bundleWire: Data(repeating: 1, count: 40), verificationState: .verified,
                                         myEpochKnownToThem: 3, isStaleOnMyKeys: false,
                                         openingState: ContactOpeningState(used: [OpeningRef(mode: 0x02, series: 1)],
                                                                           reposted: [InviteOpening(key: .compact(reposted), series: 3)],
                                                                           issuedHighWater: [0x02: 3]))],
            recoverableVaultKeys: [ExportableVaultKey(keyId: Data(repeating: 7, count: SBXVCodec.keyIdLength), name: "Senhas",
                                                      key: SymmetricKey(size: .bits256))],
            recoverableSharedKeys: [ExportableSharedKey(keyId: Data(repeating: 9, count: SBXVCodec.keyIdLength), label: "Plantão",
                                                        key: SymmetricKey(size: .bits256))],
            recoverableDrafts: [
                ExportableDraft(id: UUID(), title: "Lista", content: SymmetricKey(data: Data("o texto do primeiro rascunho".utf8)),
                                createdAt: 1_800_000_000, updatedAt: 1_800_000_100),
                ExportableDraft(id: UUID(), title: nil, customTitle: "Meu nome", content: SymmetricKey(data: Data(repeating: 0xAB, count: 48)),
                                createdAt: 1_800_000_200, updatedAt: 1_800_000_300),
            ])
    }

    /// Os ids de todos os rascunhos do material (o pedido que devolveria todos).
    private static func ids(_ m: ExportableKeyMaterial) -> Set<UUID> { Set(m.recoverableDrafts.map(\.id)) }

    /// Os rascunhos iguais campo a campo, o conteúdo pelos bytes (comparação de TESTE).
    private static func same(_ a: [ExportableDraft], _ b: [ExportableDraft]) -> Bool {
        a.count == b.count && zip(a, b).allSatisfy { x, y in
            x.id == y.id && x.title == y.title && x.customTitle == y.customTitle && x.createdAt == y.createdAt && x.updatedAt == y.updatedAt
                && x.content.withUnsafeBytes { Data($0) } == y.content.withUnsafeBytes { Data($0) }
        }
    }

    @Test("TASK-117 U1, KO1 (a) — o pacote selado pela chave guardada abre com ela e devolve exatamente os rascunhos de `ids`, iguais aos selados (AES-GCM e ChaCha)")
    func opensWithTheStoredKey() throws {
        let k = Self.stored(), m = Self.material()
        for aeadID in [SBXKCodec.aeadAESGCM, SBXKCodec.aeadChaCha] {
            let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, aeadID: aeadID)
            let drafts = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
            #expect(Self.same(drafts, m.recoverableDrafts), "aeadID \(aeadID): os rascunhos abertos não são os do pacote")
        }
    }

    @Test("TASK-117 U1, KO1 (b) — o sal do cabeçalho diferente do guardado: commitmentMismatch, mesmo com a K e o commitment certos")
    func otherSaltIsRefused() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        var otherSalt = k.salt; otherSalt[otherSalt.startIndex] ^= 0x01
        #expect(throws: BackupCryptoError.commitmentMismatch) {
            _ = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: otherSalt, ids: Self.ids(m))
        }
    }

    @Test("TASK-117 U1, KO1 (c) — o commitment do cabeçalho diferente do guardado: commitmentMismatch, mesmo com a K e o sal certos")
    func otherCommitmentIsRefused() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        var otherCommitment = k.commitment; otherCommitment[otherCommitment.startIndex + 31] ^= 0x80
        #expect(throws: BackupCryptoError.commitmentMismatch) {
            _ = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: otherCommitment, salt: k.salt, ids: Self.ids(m))
        }
    }

    @Test("TASK-117 U1, KO1 (d) — o pacote selado por OUTRA chave guardada (outro ligar): commitmentMismatch, nada devolvido")
    func packageOfAnotherStoredKeyIsRefused() throws {
        let mine = Self.stored(), theirs = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: theirs.kEnc, commitment: theirs.commitment, salt: theirs.salt)
        #expect(throws: BackupCryptoError.commitmentMismatch) {
            _ = try crypto.openDrafts(package, kEnc: mine.kEnc, commitment: mine.commitment, salt: mine.salt, ids: Self.ids(m))
        }
    }

    @Test("TASK-117 U1, KO1 (e) — o que não autentica: a K errada com o sal e o commitment certos, e um byte do box trocado, dão decryptionFailed")
    func whatDoesNotAuthenticateIsRefused() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        #expect(throws: BackupCryptoError.decryptionFailed) {
            _ = try crypto.openDrafts(package, kEnc: SymmetricKey(size: .bits256), commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
        var badBox = package; badBox[badBox.endIndex - 1] ^= 0x01
        #expect(throws: BackupCryptoError.decryptionFailed) {
            _ = try crypto.openDrafts(badBox, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
    }

    @Test("TASK-117 U1, KO1 (f) — o rascunho pulado: pedido um só dos dois, volta só ele, igual ao selado; o outro não volta")
    func skippedDraftIsNotReturned() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        for wanted in m.recoverableDrafts {
            let drafts = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: [wanted.id])
            #expect(Self.same(drafts, [wanted]), "pedido \(wanted.id): voltou outro conjunto (\(drafts.map(\.id)))")
        }
    }

    @Test("TASK-117 U1, KO1 (g) — o id ausente: o id que não está no pacote não devolve nada; junto de um presente, volta só o presente")
    func absentIdReturnsNothing() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        let absent = UUID()
        #expect(try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: [absent]).isEmpty)
        #expect(try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: []).isEmpty)
        let present = m.recoverableDrafts[1]
        let drafts = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: [absent, present.id])
        #expect(Self.same(drafts, [present]), "o ausente junto do presente: voltou \(drafts.map(\.id))")
    }

    @Test("TASK-117 U1 — truncado, versão desconhecida e acima do teto (`BackupPackage.maxBytes`, inclusive) dão o erro tipado, antes de abrir")
    func containerErrorsAreTyped() throws {
        let k = Self.stored(), m = Self.material()
        let package = try crypto.seal(m, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt)
        #expect(throws: SBXKDecodeError.truncated) {
            _ = try crypto.openDrafts(package.prefix(60), kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
        var newer = package; newer[newer.startIndex + 4] = 0x05   // 0x03 e 0x04 se leem (TASK-129, §9.2); a 0x05 é desconhecida
        #expect(throws: SBXKDecodeError.unsupportedVersion(0x05)) {
            _ = try crypto.openDrafts(newer, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
        #expect(throws: BackupCryptoError.packageTooLarge) {
            _ = try crypto.openDrafts(Data(count: BackupPackage.maxBytes + 1), kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
        // o teto é inclusivo, como o da leitura (`BackupPackage.boundedData`): no teto exato, o pacote passa dele e cai no magic (zeros)
        #expect(throws: SBXKDecodeError.badMagic) {
            _ = try crypto.openDrafts(Data(count: BackupPackage.maxBytes), kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
        }
    }

    @Test("TASK-117 U1 — o pacote que autentica com a chave guardada e cujo payload não decodifica: malformedPayload")
    func authenticatedGarbageIsMalformed() throws {
        let k = Self.stored()
        let aad = SBXKCodec.aad(aeadID: SBXKCodec.aeadAESGCM, salt: k.salt, commitment: k.commitment)
        let box = try #require(try AES.GCM.seal(Data([0x00, 0x00, 0x00, 0x05, 0x01]), using: k.kEnc, authenticating: aad).combined)
        let package = SBXKCodec().header(aeadID: SBXKCodec.aeadAESGCM, salt: k.salt, commitment: k.commitment) + box
        #expect(throws: BackupCryptoError.malformedPayload) {
            _ = try crypto.openDrafts(package, kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: [UUID()])
        }
    }

    @Test("TASK-117 U1, KO2 — a K derivada da frase com o sal do cabeçalho abre o pacote do backup manual (o mesmo container e a mesma AAD)")
    func phraseDerivedKeyOpensThePhrasePackage() throws {
        let phrase = BackupSecret(bytes: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
        let m = Self.material()
        let package = try crypto.seal(m, protectedBy: phrase)
        let salt = package.subdata(in: package.startIndex + 18 ..< package.startIndex + 34)   // o sal do header (o `headerLayout` de `BackupCryptoTests`)
        let (kEnc, commitment) = try crypto.derive(secret: phrase, salt: salt)
        #expect(Self.same(try crypto.openDrafts(package, kEnc: kEnc, commitment: commitment, salt: salt, ids: Self.ids(m)), m.recoverableDrafts))
    }

    /// O pacote do automático com um payload QUALQUER, autenticado pela chave guardada (o que um bug do nosso encode produziria).
    private static func sealRaw(_ payload: Data, _ k: Stored) throws -> Data {
        let aad = SBXKCodec.aad(aeadID: SBXKCodec.aeadAESGCM, salt: k.salt, commitment: k.commitment)
        let box = try #require(try AES.GCM.seal(payload, using: k.kEnc, authenticating: aad).combined)
        return SBXKCodec().header(aeadID: SBXKCodec.aeadAESGCM, salt: k.salt, commitment: k.commitment) + box
    }

    @Test("TASK-117 U1 — a seção anterior aos rascunhos que o decode inteiro recusa (UTF-8 inválido, flag 2, a reposta que não é chave) é recusada também: malformedPayload, nada devolvido")
    func earlierSectionsAreRefusedLikeTheFullDecode() throws {
        let k = Self.stored(), m = Self.material()
        let payload = try BackupPayload.encode(m)
        // o 1º byte do nome do cofre vira 0xFF: UTF-8 inválido
        let vaultName = try #require(payload.range(of: BE.u32(6) + Data("Senhas".utf8)))
        var notText = payload; notText[vaultName.lowerBound + 4] = 0xFF
        // o 1º byte do nome do contato vira 0xC3 sem continuação («B» → 0xC3 seguido de «i»): UTF-8 inválido
        let contactName = try #require(payload.range(of: BE.u32(3) + Data("Bia".utf8)))
        var notTextContact = payload; notTextContact[contactName.lowerBound + 4] = 0xC3
        // a flag da signQuantum: depois das quatro privadas (LP 4 + 64 da raiz, LP 4 + 32 de cada uma das outras três)
        var badFlag = payload; badFlag[badFlag.startIndex + (4 + 64) + 3 * (4 + 32)] = 0x02
        // [modo u8][série u32][LP u32][pub 32]: o modo da reposta passa de 0x02 (Compacto) a 0x01 (Clássico, 33 B comprimidos): a chave não se constrói
        let pub = try #require(payload.range(of: Self.reposted.rawRepresentation))
        var notAKey = payload; notAKey[pub.lowerBound - 9] = 0x01
        for (what, bytes) in [("o nome do cofre fora do UTF-8", notText), ("o nome do contato fora do UTF-8", notTextContact),
                              ("a flag 2", badFlag), ("a reposta que não é chave", notAKey)] {
            #expect(throws: BackupCryptoError.malformedPayload, "\(what): o decode inteiro (o controle)") { _ = try BackupPayload.decode(bytes) }
            #expect(throws: BackupCryptoError.malformedPayload, "\(what): o decode dos rascunhos aceitou o que o inteiro recusa") {
                _ = try BackupPayload.decodeDrafts(bytes, ids: Self.ids(m))
            }
            #expect(throws: BackupCryptoError.malformedPayload, "\(what): a abertura devolveu rascunhos de um pacote que o restore recusa") {
                _ = try crypto.openDrafts(try Self.sealRaw(bytes, k), kEnc: k.kEnc, commitment: k.commitment, salt: k.salt, ids: Self.ids(m))
            }
        }
    }

    @Test("TASK-117 U1 — diferencial: byte a byte do payload, com dois estragos e dois pedidos (todos os ids e um só), o decode dos rascunhos recusa EXATAMENTE quando o decode inteiro recusa, e aceitando devolve os rascunhos do inteiro filtrados por `ids`")
    func draftsDecodeRefusesExactlyWhatTheFullDecodeRefuses() throws {
        let original = Self.material()
        let payload = try BackupPayload.encode(original)
        var checked = 0
        for ids in [Self.ids(original), [original.recoverableDrafts[0].id]] {
            for i in payload.indices {
                let damages: [(UInt8) -> UInt8] = [{ $0 ^ 0x01 }, { _ in 0xFF }]
                for damage in damages {
                    var bytes = payload; bytes[i] = damage(bytes[i])
                    let full = Result { try BackupPayload.decode(bytes) }
                    let drafts = Result { try BackupPayload.decodeDrafts(bytes, ids: ids) }
                    switch (full, drafts) {
                    case (.success(let m), .success(let d)):
                        #expect(Self.same(d, m.recoverableDrafts.filter { ids.contains($0.id) }),
                                "byte \(i - payload.startIndex): os rascunhos divergem do decode inteiro filtrado por ids")
                    case (.failure, .failure): break
                    case (.success, .failure):
                        Issue.record("byte \(i - payload.startIndex) (0x\(String(payload[i], radix: 16)) → 0x\(String(bytes[i], radix: 16))): o decode inteiro aceita e o dos rascunhos recusa")
                    case (.failure, .success):
                        Issue.record("byte \(i - payload.startIndex) (0x\(String(payload[i], radix: 16)) → 0x\(String(bytes[i], radix: 16))): o decode inteiro recusa e o dos rascunhos aceita")
                    }
                    checked += 1
                }
            }
        }
        #expect(checked == payload.count * 2 * 2)
    }

    @Test("TASK-117 U1 — o enquadramento das seções puladas segue estrito: o byte a mais, o byte a menos e a flag fora de 0/1 dão malformedPayload")
    func skippedSectionsKeepStrictFraming() throws {
        let m = Self.material()
        let payload = try BackupPayload.encode(m)
        var trailing = payload; trailing.append(0x00)
        var short = payload; short.removeLast()
        // a flag da signQuantum: depois das quatro privadas (LP 4 + 64 da raiz, LP 4 + 32 de cada uma das outras três)
        var badFlag = payload; badFlag[badFlag.startIndex + (4 + 64) + 3 * (4 + 32)] = 0x02
        for bytes in [trailing, short, badFlag] {
            #expect(throws: BackupCryptoError.malformedPayload) { _ = try BackupPayload.decodeDrafts(bytes, ids: Self.ids(m)) }
        }
    }
}
