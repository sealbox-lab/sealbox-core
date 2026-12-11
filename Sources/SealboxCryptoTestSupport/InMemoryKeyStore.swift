import CryptoKit
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// Dublê de teste do `KeyStore` CORE (Fase 1) — gera a identidade EM MEMÓRIA (sem Keychain/Enclave)
/// pros testes do 6c/7. Conforma SÓ `KeyStore`: o compilador o barra de fingir hardware/rotação
/// (não tem `openQuantumHardware`/`rotate`) — segurança por tipo. Todas as chaves são software, mesmo
/// no `.hardware` (o real é o `KeychainEnclaveKeyStore`; a validação do Enclave no aparelho de conta paga segue pendente, F7, `MLDSA65EnclaveMessageSigning.swift`); o `hardwareMode` é registrado p/ a semântica.
///
/// **Usa o `IdentityGenerator` de produção** (o real da Fase 3 adota o MESMO gerador — só troca a
/// fábrica das chaves de operação) — a geração do teste e a de produção não divergem em silêncio.
@_spi(TestSupport) public final class InMemoryKeyStore: KeyStore {
    @_spi(TestSupport) public enum Failure: Error, Equatable { case notGenerated }

    private let certEpoch: UInt32
    private let notAfter: UInt64
    private var generated: GeneratedIdentity?

    @_spi(TestSupport) public init(certEpoch: UInt32 = 1, notAfter: UInt64 = 1_820_000_000) {
        ZeroingAllocator.install()   // os testes rodam com o alocador da produção: todo bloco solto sai zerado (G4, 28/09)
        self.certEpoch = certEpoch
        self.notAfter = notAfter
    }

    @_spi(TestSupport) public func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
        let g = try IdentityGenerator().generate(name: name, hardwareMode: hardwareMode,
                                                 certEpoch: certEpoch, notAfter: notAfter)
        self.generated = g   // o dublê GUARDA as seeds (não chama scrubSeeds) — backup on-demand
        return g.bundle
    }

    @_spi(TestSupport) public func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing {
        guard let g = generated else { throw Failure.notGenerated }
        switch mode {
        case .classic, .compact:
            return Ed25519MessageSigning(privateKey: g.operationKeys.signClassic)
        case .quantum:
            var seed = g.operationKeys.signQuantum.seedRepresentation   // ML-DSA seedRepresentation COPIA (≠ Ed/X25519) → scrub direto seguro, sem cópia intermediária
            return try MLDSA65SoftwareMessageSigning(seedRepresentation: &seed)
        }
    }

    @_spi(TestSupport) public func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning {
        guard let g = generated else { throw Failure.notGenerated }
        return g.root
    }

    @_spi(TestSupport) public func operationCertificate() throws -> Data {
        guard let g = generated else { throw Failure.notGenerated }
        return g.cert
    }

    @_spi(TestSupport) public func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial {
        guard let g = generated else { throw Failure.notGenerated }
        let op = g.operationKeys
        // §6/L431: raiz SEMPRE + op exportáveis; P-256 (Enclave) e kemQuantumHW (SEP) NUNCA — por
        // AUSÊNCIA de campo; ML-DSA-65-op só se .software. LER as seeds/rawRepresentation é seguro.
        return ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(data: g.rootMldsaSeed + g.rootEdSeed),   // 64B (buffer próprio)
            kemCompactoPriv: SymmetricKey(data: op.kemCompact.rawRepresentation),
            kemQuantumPriv: SymmetricKey(data: op.kemQuantum.seedRepresentation),
            signClassicoPriv: SymmetricKey(data: op.signClassic.rawRepresentation),
            signQuantumPriv: g.bundle.hardwareMode == .software ? SymmetricKey(data: op.signQuantum.seedRepresentation) : nil,
            retainedOldKEMKeys: [],                       // o dublê core não rotaciona (ISP)
            certEpoch: certEpoch,
            currentKeyEpochs: [:],
            name: g.bundle.name,
            hardwareMode: g.bundle.hardwareMode,
            contacts: [],
            recoverableVaultKeys: [],
            recoverableSharedKeys: [],
            recoverableDrafts: []
        )
    }

    /// O dublê não tem biometria: o passe não muda nada. As duas etapas do requisito: a identidade ausente LANÇA; o `open` volta no `Result`.
    @_spi(TestSupport) public func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        guard let g = generated else { throw Failure.notGenerated }
        let decryption: any HPKEDecrypting
        switch mode {
        case .classic: decryption = HPKEDHDecryption(privateKey: g.operationKeys.kemClassic)    // P-256 (DH)
        case .compact: decryption = HPKEDHDecryption(privateKey: g.operationKeys.kemCompact)    // X25519 (DH)
        case .quantum: decryption = HPKEKEMDecryption(privateKey: g.operationKeys.kemQuantum)   // X-Wing (KEM)
        }
        return Result { try decryption.open(request) }
    }
}
