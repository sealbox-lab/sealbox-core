import Testing
import Foundation
import CryptoKit
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(TestSupport) @testable import SealboxArgon2id
@_spi(TestSupport) @testable import SealboxArgon2id

/// F4.6 — BackupCrypto + SBXKCodec (§12 "Cifragem do backup"): AEAD committing com a chave do
/// **Argon2id** (commitment = 2ª metade do tag de 64B — a diferença §12 vs §12.5/HKDE: aqui a
/// chave VEM de KDF de senha, o commitment sai do próprio KDF). Header SBXK com params do KDF
/// FIXADOS (decode estrito REJEITA params divergentes ANTES de derivar — nunca queimar 64MiB
/// com params de atacante); AAD = LP por campo (§12 literal, ≠ SBXV/header-cru).
@Suite("BackupCrypto + SBXKCodec — container do backup (§12, N7)")
struct BackupCryptoTests {
    let crypto = BackupCrypto(kdf: Argon2id())

    private func phrase() -> BackupSecret {
        BackupSecret(bytes: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })   // a entropia da frase
    }

    /// O conjunto de épocas do modo Software (KS14: o decode exige exatamente `RotatableKey.operationKeys(for:)`).
    private static let softwareEpochs: [String: UInt32] = [
        "kemQuantum": 2, "kemClassic": 1, "kemCompact": 1, "signQuantum": 1, "signClassic": 1,
    ]

    /// ExportableKeyMaterial COMPLETO (formato 2fa84ff): identidade + retidas com âncora +
    /// currentKeyEpochs + contatos (bundleWire SBXB inteiro, SEM id) + vaults + name/mode.
    private func fullMaterial() throws -> ExportableKeyMaterial {
        let contactBundle = try InMemoryKeyStore().generateIdentity(name: "Bia", hardwareMode: .software)
        let contact = ExportableContact(
            name: "Bia", bundleWire: CanonicalBundleSerializer().canonicalData(contactBundle),
            verificationState: .verified, myEpochKnownToThem: 3, isStaleOnMyKeys: true,
            openingState: ContactOpeningState(
                used: Set([OpeningRef(mode: 0x03, series: 1)] + (1...10).map { OpeningRef(mode: 0x01, series: UInt32($0)) }),   // 10 séries do mesmo mode: ver `openingSectionsAreAscendingOnTheWire`
                reposted: [InviteOpening(key: .compact(Curve25519.KeyAgreement.PrivateKey().publicKey), series: 3)],
                issuedHighWater: [0x03: 2, 0x01: 10]))
        let retained = ExportableRetainedKEMKey(
            id: OldKeyID(), key: .kemQuantum, introducedAtEpoch: 1, retiredAtEpoch: 2,
            rotatedAt: 1_800_000_000, material: SymmetricKey(size: .bits256))
        return ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(size: SymmetricKeySize(bitCount: 512)),   // 64B: mldsa(32)‖ed(32)
            kemCompactoPriv: SymmetricKey(size: .bits256),
            kemQuantumPriv: SymmetricKey(size: .bits256), signClassicoPriv: SymmetricKey(size: .bits256),
            signQuantumPriv: SymmetricKey(size: .bits256), retainedOldKEMKeys: [retained],
            certEpoch: 2, currentKeyEpochs: Self.softwareEpochs,
            name: "Eu", hardwareMode: .software,
            contacts: [contact], recoverableVaultKeys: [
                ExportableVaultKey(keyId: Data(repeating: 7, count: 8), name: "Senhas",
                                   key: SymmetricKey(size: .bits256)),
            ],
            recoverableSharedKeys: [
                ExportableSharedKey(keyId: Data(repeating: 9, count: 8), label: "Plantão",
                                    key: SymmetricKey(size: .bits256)),
            ],
            recoverableDrafts: [
                // content SymmetricKey-backed (auditoria B2-a): plaintext do usuário com a MESMA
                // proteção das seeds — nunca Data cru residente no material.
                ExportableDraft(id: UUID(), title: "Rascunho",
                                content: SymmetricKey(data: Data("texto puro".utf8)),
                                createdAt: 1_800_000_000, updatedAt: 1_800_000_100),
            ])
    }

    @Test("N7 — round-trip do SBXK: cifrar→decifrar devolve o conteúdo; chave ERRADA falha no COMMITMENT antes da tag")
    func n7RoundTripAndCommitment() throws {
        let material = try fullMaterial()
        let secret = phrase()
        let package = try crypto.seal(material, protectedBy: secret)
        #expect(package.prefix(4) == Data("SBXK".utf8))

        let restored = try crypto.open(package, using: secret)
        #expect(restored.certEpoch == 2)
        #expect(restored.name == "Eu")
        #expect(restored.hardwareMode == .software)
        #expect(restored.currentKeyEpochs == Self.softwareEpochs)
        #expect(restored.contacts.count == 1)
        #expect(restored.contacts[0].name == "Bia")
        #expect(restored.contacts[0].verificationState == .verified)
        #expect(restored.contacts[0].isStaleOnMyKeys)
        #expect(restored.contacts[0].bundleWire == material.contacts[0].bundleWire)
        #expect(restored.contacts[0].openingState == material.contacts[0].openingState)
        #expect(restored.contacts[0].openingState.reposted.count == 1)
        #expect(restored.retainedOldKEMKeys.count == 1)
        #expect(restored.retainedOldKEMKeys[0].rotatedAt == 1_800_000_000)
        #expect(restored.retainedOldKEMKeys[0].key == .kemQuantum)
        // segredos batem (comparação de TESTE, via bytes):
        #expect(restored.kemQuantumPriv.withUnsafeBytes { Data($0) }
                == material.kemQuantumPriv.withUnsafeBytes { Data($0) })
        #expect(restored.retainedOldKEMKeys[0].material.withUnsafeBytes { Data($0) }
                == material.retainedOldKEMKeys[0].material.withUnsafeBytes { Data($0) })
        #expect(restored.recoverableVaultKeys[0].name == "Senhas")
        #expect(restored.recoverableSharedKeys[0].label == "Plantão")   // campo (d), F4.7
        #expect(restored.recoverableDrafts[0].title == "Rascunho")      // campo (e), F4.8
        #expect(restored.recoverableDrafts[0].content.withUnsafeBytes { Data($0) }
                == Data("texto puro".utf8))
        #expect(restored.recoverableDrafts[0].updatedAt == 1_800_000_100)

        #expect(throws: BackupCryptoError.commitmentMismatch) {
            _ = try crypto.open(package, using: phrase())   // outra frase → commitment ≠, ANTES do AEAD
        }
    }

    @Test("sem entropia para o sal o pacote não sela: lança o erro único antes de derivar (G4 r23, KC1)")
    func noEntropyNoSeal() throws {
        let failing = BackupCrypto(kdf: Argon2id(), random: .failing)
        #expect(throws: SecureRandomError.entropyUnavailable) { _ = try failing.seal(try fullMaterial(), protectedBy: phrase()) }
    }

    @Test("o payload grava as aberturas usadas e a marca d'água em ordem CRESCENTE no wire: o decode devolve um Set e a `==` não vê a ordem, só os bytes a veem (row5 L165 e L170: inverter o `sorted` sobrevivia; origem: remutação de 16/10)")
    func openingSectionsAreAscendingOnTheWire() throws {
        let payload = try BackupPayload.encode(try fullMaterial())
        // `fullMaterial`: used = {(0x03,1)} ∪ {(0x01,1)…(0x01,10)}; issuedHighWater = {0x03: 2, 0x01: 10}. Cada seção é count(u32) ‖ (u8, u32)×n.
        // Por que 10 séries do MESMO mode: o mutante «ordenar só por `mode`» deixa as séries na ordem de iteração do `Set`, que o Swift semeia por
        // processo. Se essa ordem é uniforme entre as n! permutações, o mutante só passa quando ela já sai crescente: P = 1/n!.
        //   n = 4  → 1/24      ≈ 4,2e-2  (o que havia: o mutante passava em 1 de cada 24 execuções)
        //   n = 9  → 1/362880  ≈ 2,8e-6  (ainda acima de 1e-6)
        //   n = 10 → 1/3628800 ≈ 2,8e-7  (< 1e-6): é o n usado.
        // A uniformidade do `Set` é a aproximação; não foi medida. O `sorted` invertido (L165/L170) é pego sempre, com qualquer n.
        var ordered: [(UInt8, UInt32)] = (1...10).map { (UInt8(0x01), UInt32($0)) }
        ordered.append((0x03, 1))
        var used = BE.u32(11)
        for (mode, series) in ordered {
            used.append(Data([mode])); used.append(BE.u32(series))
        }
        let highWater = BE.u32(2) + Data([0x01]) + BE.u32(10) + Data([0x03]) + BE.u32(2)
        #expect(payload.range(of: used) != nil, "as aberturas usadas não saem em ordem crescente de (mode, series)")
        #expect(payload.range(of: highWater) != nil, "a marca d'água não sai em ordem crescente de key")
    }

    // Razão de existir (não é o sobrevivente L38): o L38 (`let salt = try random.bytes(16)` removido) já cai no `noEntropyNoSeal` (KC1).
    // Este prende o vizinho «gera os 16 B e usa zeros no lugar», que o KC1 não vê (a entropia dele
    // falha ANTES de haver sal) e que nenhum outro teste prende: o `headerLayout` só confere o tamanho do sal (`package[17] == 16`), o
    // tamper vira um byte do sal que já saiu, e o `aad` fixa um sal à mão. Sem ele, um sal constante passaria por todas as suítes.
    @Test("o sal do container é o que o gerador entrega: com a entropia injetada em 0x9F, os 16 B do header (18..<34) são 0x9F (o vizinho do row5 L38: gerar os 16 B e gravar zeros)")
    func saltIsWhatTheGeneratorDelivers() throws {
        let fixed = BackupCrypto(kdf: Argon2id(), random: SecureRandom { count, into in
            memset(into, 0x9F, count)
            return errSecSuccess
        })
        let package = try fixed.seal(try fullMaterial(), protectedBy: phrase())
        #expect(package.subdata(in: 18..<34) == Data(repeating: 0x9F, count: 16), "o sal do header não é o que o gerador entregou")
    }

    @Test("header §12 — magic‖version‖aeadID‖params_KDF(0x01,0x13,m=65536,t=4,p=1,saltlen=16)‖sal(16)‖commitment(32)")
    func headerLayout() throws {
        let package = try crypto.seal(try fullMaterial(), protectedBy: phrase())
        #expect(package[4] == 0x04)                               // version (0x04 = o áudio do rascunho no payload, TASK-129; 0x03 = aberturas, 14/09)
        #expect(package[5] == 0x01)                               // aeadID = AES-256-GCM (encode emite 0x01)
        #expect(package[6] == 0x01)                               // kdf_id = Argon2id
        #expect(package[7] == 0x13)                               // v = 0x13 (Argon2id v19)
        #expect(package.subdata(in: 8..<12) == Data([0x00, 0x01, 0x00, 0x00]))   // m = 65536 KiB (u32 BE)
        #expect(package.subdata(in: 12..<16) == Data([0x00, 0x00, 0x00, 0x04]))  // t = 4 (u32 BE, calibracao F2-A 12/06)
        #expect(package[16] == 0x01)                              // p = 1
        #expect(package[17] == 16)                                // saltlen
        #expect(package.count > 18 + 16 + 32 + 12 + 16)           // + sal + commitment + box mínimo
    }

    @Test("aad §12 — LP por campo: magic‖version‖aeadID‖params_KDF‖sal‖commitment, byte a byte (o round-trip é autoconsistente e não o fixa)")
    func aadLayout() {
        let salt = Data(repeating: 0x5A, count: 16)
        let commitment = Data(repeating: 0x7B, count: 32)
        for aeadID in [SBXKCodec.aeadAESGCM, SBXKCodec.aeadChaCha] {
            let esperado = LengthPrefix.lp(SBXKCodec.magic)
                + LengthPrefix.lp(Data([SBXKCodec.version]))
                + LengthPrefix.lp(Data([aeadID]))
                + LengthPrefix.lp(SBXKCodec.kdfParams)
                + LengthPrefix.lp(salt)
                + LengthPrefix.lp(commitment)
            #expect(SBXKCodec.aad(aeadID: aeadID, salt: salt, commitment: commitment) == esperado,
                    "a AAD perdeu um campo do §12 (o round-trip segue verde: o seal e o open chamam a mesma função)")
        }
    }

    @Test("decode ESTRITO — params do KDF fora do fixado REJEITADOS antes de derivar (anti-DoS do Argon2id)")
    func paramsRejectedBeforeDeriving() throws {
        let package = try crypto.seal(try fullMaterial(), protectedBy: phrase())
        for (offset, bad): (Int, UInt8) in [(6, 0x02), (7, 0x12), (16, 0x04), (17, 32)] {
            var t = package; t[offset] = bad
            #expect(throws: SBXKDecodeError.unexpectedKDFParams) {
                _ = try crypto.open(t, using: phrase())
            }
        }
        var badM = package; badM[9] = 0x02                        // m = 131072 ≠ 65536
        #expect(throws: SBXKDecodeError.unexpectedKDFParams) { _ = try crypto.open(badM, using: phrase()) }
        var badMagic = package; badMagic[0] = 0x58
        #expect(throws: SBXKDecodeError.badMagic) { _ = try crypto.open(badMagic, using: phrase()) }
        #expect(throws: SBXKDecodeError.truncated) { _ = try crypto.open(package.prefix(60), using: phrase()) }
    }

    @Test("tamper — sal (K diverge → commitment falha) e box (AEAD falha): fechado nos dois níveis")
    func tamperFailsClosed() throws {
        let secret = phrase()
        let package = try crypto.seal(try fullMaterial(), protectedBy: secret)
        var badSalt = package; badSalt[20] ^= 0xFF                // dentro do sal (18..<34)
        #expect(throws: BackupCryptoError.commitmentMismatch) { _ = try crypto.open(badSalt, using: secret) }
        var badBox = package; badBox[package.count - 1] ^= 0x01
        #expect(throws: BackupCryptoError.decryptionFailed) { _ = try crypto.open(badBox, using: secret) }
    }

    @Test("aeadID 0x02 (ChaCha20-Poly1305) é ACEITO no decode — §12 resolve o 'ou' no header (≠ SBXV)")
    func chaChaDecodeSupported() throws {
        // O encode da casa emite 0x01 por default; o aeadID é o parâmetro de AGILIDADE da spec
        // (um container 0x02 legítimo vem de versão futura/outra impl) — mesmo KDF, mesma AAD.
        let secret = phrase()
        let material = try fullMaterial()
        let chacha = try crypto.seal(material, protectedBy: secret, aeadID: 0x02)
        #expect(chacha[5] == 0x02)
        let restored = try crypto.open(chacha, using: secret)
        #expect(restored.name == "Eu")
        #expect(restored.contacts.count == 1)
    }

    @Test("payload ESTRITO — reposta com chave de 31 B → .malformedPayload; modo 0x04 → .malformedPayload")
    func malformedRepostedOpening() throws {
        let key = Curve25519.KeyAgreement.PrivateKey().publicKey
        var material = try fullMaterial()
        material = ExportableKeyMaterial(
            identityRootPriv: material.identityRootPriv, kemCompactoPriv: material.kemCompactoPriv,
            kemQuantumPriv: material.kemQuantumPriv, signClassicoPriv: material.signClassicoPriv,
            signQuantumPriv: material.signQuantumPriv, retainedOldKEMKeys: material.retainedOldKEMKeys,
            certEpoch: material.certEpoch, currentKeyEpochs: material.currentKeyEpochs,
            name: material.name, hardwareMode: material.hardwareMode,
            contacts: [ExportableContact(name: "Bia", bundleWire: material.contacts[0].bundleWire,
                                         verificationState: .verified, myEpochKnownToThem: 3, isStaleOnMyKeys: true,
                                         openingState: ContactOpeningState(used: [], reposted: [InviteOpening(key: .compact(key), series: 3)],
                                                                           issuedHighWater: [:]))],
            recoverableVaultKeys: material.recoverableVaultKeys, recoverableSharedKeys: material.recoverableSharedKeys,
            recoverableDrafts: material.recoverableDrafts)
        let payload = try BackupPayload.encode(material)
        guard let r = payload.range(of: key.rawRepresentation) else { Issue.record("chave reposta não achada no payload"); return }
        // [modo u8][série u32][LP u32][pub]: a pub começa em r.lowerBound
        var short = payload
        short.replaceSubrange(r.lowerBound - 4 ..< r.lowerBound, with: BE.u32(31))
        short.remove(at: r.upperBound - 1)
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(short) }
        var badMode = payload
        badMode[r.lowerBound - 9] = 0x04
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(badMode) }
        _ = try BackupPayload.decode(payload)   // o controle: o payload íntegro decodifica
    }
}
