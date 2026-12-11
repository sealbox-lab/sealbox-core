import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// G4 r26 (K2-3) — as guardas de coerência do material que o restore recebe: o par `(hardwareMode, signQuantumPriv)` incoerente e a raiz
/// que não tem 64 B são recusados (`corruptedStore`) ANTES de o `signQuantumPriv!` e do prefixo/sufixo da raiz confiarem neles, e nada
/// é gravado. A produção aceita `(.software, .some)` e `(.hardware, .none)`; os incoerentes são `(.hardware, .some)` e `(.software, .none)`.
@Suite("KeychainEnclaveKeyStore — o restore recusa o material incoerente (G4 r26 K2-3)")
struct RestoreMaterialGuardsR26Tests {
    private func source(_ mode: HardwareMode) throws -> ExportableKeyMaterial {
        let src = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                          lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try src.generateIdentity(name: "Eu", hardwareMode: mode)
        return try src.exportableForBackup(context: .absent)
    }

    /// O mesmo material com outro `signQuantumPriv` ou outra raiz: os campos são `let`, a reconstrução pelo `init` público.
    private func rebuilt(_ m: ExportableKeyMaterial, signQuantumPriv: SymmetricKey?, identityRootPriv: SymmetricKey? = nil) -> ExportableKeyMaterial {
        ExportableKeyMaterial(identityRootPriv: identityRootPriv ?? m.identityRootPriv, kemCompactoPriv: m.kemCompactoPriv,
                              kemQuantumPriv: m.kemQuantumPriv, signClassicoPriv: m.signClassicoPriv,
                              signQuantumPriv: signQuantumPriv, retainedOldKEMKeys: m.retainedOldKEMKeys,
                              certEpoch: m.certEpoch, currentKeyEpochs: m.currentKeyEpochs, name: m.name,
                              hardwareMode: m.hardwareMode, contacts: m.contacts, recoverableVaultKeys: m.recoverableVaultKeys,
                              recoverableSharedKeys: m.recoverableSharedKeys, recoverableDrafts: m.recoverableDrafts)
    }

    private func blank() -> (keyStore: KeychainEnclaveKeyStore, items: InMemoryKeychainItemStore) {
        let items = InMemoryKeychainItemStore()
        return (KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(),
                                        lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000), items)
    }

    @Test("o par (hardwareMode, signQuantumPriv) incoerente — hardware com a quântica, software sem ela — é corruptedStore, sem gravar nada e sem os dados do restore (mutante: a guarda do par tirada: o software sem a quântica cai no `!`, e o teste o vê como a queda do processo)")
    func incoherentModeAndSignQuantumIsRefused() throws {
        let software = try source(.software), hardware = try source(.hardware)
        #expect(software.signQuantumPriv != nil && hardware.signQuantumPriv == nil, "o material de origem não é coerente")
        let someKey = try #require(software.signQuantumPriv)
        let incoherent: [(String, ExportableKeyMaterial)] = [
            ("hardware com a quântica", rebuilt(hardware, signQuantumPriv: someKey)),
            ("software sem a quântica", rebuilt(software, signQuantumPriv: nil)),
        ]
        for (label, material) in incoherent {
            let (keyStore, items) = blank()
            var restoringDataRan = false
            #expect(throws: KeychainEnclaveKeyStoreError.corruptedStore, "\(label)") {
                _ = try keyStore.restoreIdentity(from: material, notAfter: 1_840_000_000, restoringData: { restoringDataRan = true })
            }
            #expect(!restoringDataRan, "\(label): gravou os dados do restore")
            #expect(items.liveServices.isEmpty, "\(label): gravou no Keychain: \(items.liveServices)")
        }
        // o controle positivo: os dois pares coerentes restauram (a guarda recusa o incoerente, não o modo)
        for coherent in [software, hardware] {
            let (keyStore, _) = blank()
            _ = try keyStore.restoreIdentity(from: coherent, notAfter: 1_840_000_000, restoringData: {})
        }
    }

    @Test("a raiz que não tem 64 B (63 ou 65) é corruptedStore, sem gravar nada e sem os dados do restore; a de 64 B restaura (mutante: a guarda do tamanho tirada, o prefixo aceito)")
    func rootOfWrongSizeIsRefused() throws {
        let base = try source(.software)
        let root = base.identityRootPriv.withUnsafeBytes { Data($0) }
        #expect(root.count == 64, "a raiz de origem não tem 64 B")
        for size in [63, 65] {
            let resized = size < root.count ? root.prefix(size) : root + Data(repeating: 0xAB, count: size - root.count)
            let (keyStore, items) = blank()
            var restoringDataRan = false
            #expect(throws: KeychainEnclaveKeyStoreError.corruptedStore, "raiz de \(size) B") {
                _ = try keyStore.restoreIdentity(from: rebuilt(base, signQuantumPriv: base.signQuantumPriv,
                                                               identityRootPriv: SymmetricKey(data: resized)),
                                                 notAfter: 1_840_000_000, restoringData: { restoringDataRan = true })
            }
            #expect(!restoringDataRan, "raiz de \(size) B: gravou os dados do restore")
            #expect(items.liveServices.isEmpty, "raiz de \(size) B: gravou no Keychain: \(items.liveServices)")
        }
        let (keyStore, _) = blank()
        _ = try keyStore.restoreIdentity(from: base, notAfter: 1_840_000_000, restoringData: {})
    }
}
