import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §38.2 — a época do restaurado: a folga (`restoredEpochMargin`) que a põe acima do que os contatos já conhecem, o teto do
/// `UInt32` (o `epochExhausted`, nunca um trap) e a lacuna de épocas que a folga alarga.
@Suite("KeychainEnclaveKeyStore — a época do restaurado: a folga, o teto e a lacuna (§38.2)")
struct RestoredEpochTests {
    /// O material de uma identidade na época 2 (a Compacta rotacionada nela), no molde do `backupMaterial` dos testes do commit.
    private func sourceMaterial() throws -> ExportableKeyMaterial {
        let src = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                          lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try src.generateIdentity(name: "Eu", hardwareMode: .software)
        _ = try src.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        return try src.exportableForBackup(context: .absent)
    }

    /// O mesmo material com outro `certEpoch`: o pacote que chega no teto, que nenhuma rotação de verdade alcança.
    private func material(_ m: ExportableKeyMaterial, certEpoch: UInt32) -> ExportableKeyMaterial {
        ExportableKeyMaterial(identityRootPriv: m.identityRootPriv, kemCompactoPriv: m.kemCompactoPriv,
                              kemQuantumPriv: m.kemQuantumPriv, signClassicoPriv: m.signClassicoPriv,
                              signQuantumPriv: m.signQuantumPriv, retainedOldKEMKeys: m.retainedOldKEMKeys,
                              certEpoch: certEpoch, currentKeyEpochs: m.currentKeyEpochs, name: m.name,
                              hardwareMode: m.hardwareMode, contacts: m.contacts, recoverableVaultKeys: m.recoverableVaultKeys,
                              recoverableSharedKeys: m.recoverableSharedKeys, recoverableDrafts: m.recoverableDrafts)
    }

    private func blank() -> KeychainEnclaveKeyStore {
        KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
    }

    @Test("§38 (g) — o pacote no teto do UInt32 não se restaura: epochExhausted nos DOIS passos da soma (max - 1 passa o +1 e estoura a folga; max estoura o +1), sem trap e sem gravar nada; um pacote que chega EXATAMENTE em max ainda restaura")
    func ceilingIsATypedErrorNotATrap() throws {
        let base = try sourceMaterial()
        for epoch in [UInt32.max - 1, UInt32.max] {
            let ks = blank()
            #expect(throws: KeychainEnclaveKeyStoreError.epochExhausted, "certEpoch = \(epoch)") {
                _ = try ks.restoreIdentity(from: material(base, certEpoch: epoch), notAfter: 1_840_000_000, restoringData: {})
            }
            #expect(throws: (any Error).self, "o restore recusado deixou identidade (\(epoch))") { _ = try ks.currentBundle() }
        }
        // o controle positivo: a soma que cabe EXATAMENTE no teto não é erro (o estouro só se acusa quando há)
        let ks = blank()
        let fits = UInt32.max - 1 - KeychainEnclaveKeyStore.restoredEpochMargin
        let bundle = try ks.restoreIdentity(from: material(base, certEpoch: fits), notAfter: 1_840_000_000, restoringData: {})
        #expect(bundle.certEpoch == UInt32.max)
    }

    @Test("§38 (j) — a lacuna de épocas: depois do restore, numa época E+2 que só o aparelho antigo viveu, a Compacta e a Quântica devolvem a conta corrente (a faixa alargada pela folga) e a Clássica regenerada segue epochUnavailable (ela entra no índice na época do restaurado)")
    func gapEpochsAreServedByTheCurrentAccountExceptTheRegeneratedClassic() throws {
        let m = try sourceMaterial()
        let ks = blank()
        let bundle = try ks.restoreIdentity(from: m, notAfter: 1_840_000_000, restoringData: {})
        #expect(bundle.certEpoch == m.certEpoch + 1 + KeychainEnclaveKeyStore.restoredEpochMargin)
        let gap = m.certEpoch + 2
        let info = HPKEParameters.info, aad = Data("lacuna".utf8)

        var compactSender = try HPKE.Sender(recipientKey: bundle.kemCompact, ciphersuite: HPKEParameters.ciphersuite(for: .compact), info: info)
        let compactCT = try compactSender.seal(Data("c".utf8), authenticating: aad)
        let compact = try ks.hpkeOperations(forMode: .compact, atEpoch: gap)
        #expect(try compact.open(ciphersuite: HPKEParameters.ciphersuite(for: .compact), encapsulatedKey: compactSender.encapsulatedKey,
                                 ciphertext: compactCT, info: info, authenticating: aad) == Data("c".utf8))

        let quantumSealed = try HPKEKEMEncryption(publicKey: bundle.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: Data("q".utf8), info: info, authenticating: aad)
        let quantum = try ks.hpkeOperations(forMode: .quantum, atEpoch: gap)
        #expect(try quantum.open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum), encapsulatedKey: quantumSealed.encapsulatedKey,
                                 ciphertext: quantumSealed.ciphertext, info: info, authenticating: aad) == Data("q".utf8))

        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(gap)) {
            _ = try ks.hpkeOperations(forMode: .classic, atEpoch: gap)
            .open(ciphersuite: HPKEParameters.ciphersuite(for: .classic), encapsulatedKey: Data(), ciphertext: Data(), info: Data(), authenticating: Data())
        }
    }

    @Test("G4 r27 (K2-1) — o restore de uma identidade de HARDWARE: a Clássica e a KEM-SEP regeneradas não têm a época da lacuna (epochUnavailable), as três regeneradas entram no índice na época NOVA, e a assinatura e a KEM de hardware regeneradas foram gravadas (a conta corrente de cada uma está entre os itens adicionados, e a assinatura assina)")
    func hardwareRestoreRegeneratesAndPersistsTheSepKeysAtTheNewEpoch() throws {
        let src = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                          lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try src.generateIdentity(name: "Eu", hardwareMode: .hardware)
        let m = try src.exportableForBackup(context: .absent)
        #expect(m.hardwareMode == .hardware && m.signQuantumPriv == nil, "o material de origem não é de hardware")

        let items = InMemoryKeychainItemStore()
        let ks = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(),
                                         lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        let bundle = try ks.restoreIdentity(from: m, notAfter: 1_840_000_000, restoringData: {})
        let newEpoch = m.certEpoch + 1 + KeychainEnclaveKeyStore.restoredEpochMargin
        #expect(bundle.certEpoch == newEpoch)
        let gap = m.certEpoch + 2

        // (a) a Clássica regenerada não serve a época da lacuna
        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(gap)) {
            _ = try ks.hpkeOperations(forMode: .classic, atEpoch: gap)
            .open(ciphersuite: HPKEParameters.ciphersuite(for: .classic), encapsulatedKey: Data(), ciphertext: Data(), info: Data(), authenticating: Data())
        }
        // (b) a KEM-SEP regenerada também não (a resolução da conta vem antes da decifra: os argumentos vazios nunca são lidos)
        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(gap)) {
            _ = try ks.openQuantumHardware(encXWing: Data(), encSEP: Data(), outerCT: Data(), aad: Data(), atEpoch: gap, context: .absent)
        }
        // (c) as três regeneradas entram no índice na época nova
        let epochs = try ks.exportableForBackup(context: .absent).currentKeyEpochs
        for key in [RotatableKey.kemQuantumHW, .signQuantum, .kemClassic] {
            #expect(epochs[key.rawValue] == newEpoch, "\(key): a época no índice é \(String(describing: epochs[key.rawValue]))")
        }
        // (d) os blobs da assinatura e da KEM de hardware foram gravados, e a assinatura de hardware assina
        let added = Set(items.addedAttributes.compactMap { $0[kSecAttrAccount as String] as? String })
        let current = try ks.accountsSnapshot().current
        for key in [RotatableKey.kemQuantumHW, .signQuantum] {
            let account = try #require(current[key], "\(key): sem conta corrente")
            #expect(added.contains(account), "\(key): o blob da conta \(account) não foi gravado")
        }
        let signing = try ks.messageSigningOperations(forMode: .quantum)
        let tbs = Data("tbs".utf8)
        let signature = try signing.sign(tbs)
        #expect(!signature.isEmpty)
        // 41-T0137: a assinatura tem de verificar com a pública ML-DSA da bundle restaurada (a do blob gravado)
        #expect(MLDSA65SignatureVerifying(publicKey: bundle.signQuantum).isValidSignature(signature, for: tbs),
                "a assinatura de hardware regenerada não verifica com a signQuantum da bundle restaurada")
    }
}
