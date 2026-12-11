import CryptoKit
import Foundation
import Security

/// Privadas de operação (5 Software / 6 Hardware). No 6c, **todas software**; a Fase 3 injeta uma
/// fábrica que põe P-256 / ML-DSA-op / kemQuantumHW no Secure Enclave (desenhada com o
/// `SecureEnclave` confirmado na conta paga — não especulada agora).
struct OperationPrivateKeys {
    let kemClassic: P256.KeyAgreement.PrivateKey
    let kemCompact: Curve25519.KeyAgreement.PrivateKey
    let kemQuantum: XWingMLKEM768X25519.PrivateKey
    let signClassic: Curve25519.Signing.PrivateKey
    let signQuantum: MLDSA65.PrivateKey
    let kemQuantumHW: MLKEM768.PrivateKey?

    var publicKeys: OperationPublicKeys {
        OperationPublicKeys(kemClassic: kemClassic.publicKey, kemCompact: kemCompact.publicKey,
                            kemQuantum: kemQuantum.publicKey, signClassic: signClassic.publicKey,
                            signQuantum: signQuantum.publicKey, kemQuantumHW: kemQuantumHW?.publicKey)
    }
}

/// Públicas de operação — o que o `assemble` precisa. Independe de ONDE as privadas vivem
/// (software/Enclave) → é o que torna o `assemble` reusável dublê↔real.
struct OperationPublicKeys {
    let kemClassic: P256.KeyAgreement.PublicKey
    let kemCompact: Curve25519.KeyAgreement.PublicKey
    let kemQuantum: XWingMLKEM768X25519.PublicKey
    let signClassic: Curve25519.Signing.PublicKey
    let signQuantum: MLDSA65.PublicKey
    let kemQuantumHW: MLKEM768.PublicKey?
}

/// Identidade gerada — privadas + seeds da raiz + bundle + cert, numa peça só, nunca à camada de app. Só o dublê `InMemoryKeyStore` a
/// consome (guarda as seeds para o `exportableForBackup`); o KeyStore real (`KeychainEnclaveKeyStore`) não passa por aqui: chama o
/// `generateRoot()` e o `persistSecret` zera as seeds (M2-05).
struct GeneratedIdentity {
    let root: CompositeIdentitySigning
    var rootMldsaSeed: Data   // buffer próprio (gera-seed-primeiro) → scrub SEGURO (≠ aliasing do achado 8a)
    var rootEdSeed: Data
    let operationKeys: OperationPrivateKeys
    let bundle: KeyBundle
    let cert: Data

    /// Zera as seeds da raiz — SEGURO porque são buffer próprio. Sem chamador de produção: o dublê GUARDA as seeds (não chama), e
    /// o teste `seedsAreScrubSafe` a usa para provar o buffer próprio (≠ aliasing 8a).
    mutating func scrubSeeds() {
        rootMldsaSeed.secureScrub()
        rootEdSeed.secureScrub()
    }
}

/// Gera a identidade no onboarding (raiz composite + 5/6 op keys + cert, §5.5/§5.6). Decomposto:
/// `generateRoot` / `generateSoftwareOperationKeys` / `assemble`. O **`assemble`** (montagem do bundle
/// + certificação, usando SÓ as PÚBLICAS) é o REUSO real dublê↔real — a Fase 3 troca apenas a geração
/// das chaves de operação por uma fábrica Enclave, e o `assemble` continua o mesmo (a lógica não
/// diverge). **gera-seed-primeiro** (achado 8a): seeds CSPRNG de buffer próprio.
struct IdentityGenerator {
    private let serializer = CanonicalBundleSerializer()
    private let certifier = OperationCertifier()
    /// O CSPRNG (§8.3), injetável por `init` (§3.1): o teste do caminho de falha injeta o gerador que falha.
    private let random: SecureRandom

    init(random: SecureRandom = .system) {
        self.random = random
    }

    /// Seed CSPRNG de 32B, buffer próprio. Falha FECHADA (fix #1, auditoria 09/06): o gerador que falha lança, e o buffer nem sai.
    private func randomSeed() throws -> Data {
        try random.bytes(32)
    }

    /// Raiz composite (SEMPRE software, §0.5). Seeds CSPRNG buffer-próprio; as cópias retornadas (p/
    /// backup) são isoladas, o `CompositeIdentitySigning` scrubba as seeds mestre (A'').
    func generateRoot() throws -> (root: CompositeIdentitySigning, mldsaSeed: Data, edSeed: Data, publicKey: IdentityRootPublicKey) {
        var mldsaSeed = try randomSeed()
        defer { mldsaSeed.secureScrub() }   // o `CompositeIdentitySigning` já as zera; o defer cobre o que lança antes dele
        var edSeed = try randomSeed()
        defer { edSeed.secureScrub() }
        var mldsaKeep = Data(scrubbableCopyOf: mldsaSeed), edKeep = Data(scrubbableCopyOf: edSeed)
        // As cópias devolvidas só se zeram no caminho de erro: quem as recebe é o dono depois (o `persistSecret` as zera).
        var returned = false
        defer { if !returned { mldsaKeep.secureScrub(); edKeep.secureScrub() } }
        let pub = IdentityRootPublicKey(
            mldsa: try MLDSA65.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil).publicKey,
            ed25519: try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).publicKey)
        let root = try CompositeIdentitySigning(mldsaSeed: &mldsaSeed, edSeed: &edSeed)
        returned = true
        return (root, mldsaKeep, edKeep, pub)
    }

    /// 5/6 chaves de operação SOFTWARE (Fase 1). A Fase 3 substitui esta por uma fábrica Enclave.
    func generateSoftwareOperationKeys(includeHW: Bool) throws -> OperationPrivateKeys {
        OperationPrivateKeys(
            kemClassic: P256.KeyAgreement.PrivateKey(), kemCompact: Curve25519.KeyAgreement.PrivateKey(),
            kemQuantum: try XWingMLKEM768X25519.PrivateKey(), signClassic: Curve25519.Signing.PrivateKey(),
            signQuantum: try MLDSA65.PrivateKey(), kemQuantumHW: includeHW ? try MLKEM768.PrivateKey() : nil)
    }

    /// REUSO real: monta o bundle (com as PÚBLICAS) + a raiz assina as opKeys (§5.5). Só públicas +
    /// raiz → idêntico dublê↔real, independente de onde as privadas vivem.
    func assemble(root: CompositeSigning, fixedRoot: IdentityRootPublicKey, opPublicKeys op: OperationPublicKeys,
                  name: String, hardwareMode: HardwareMode, certEpoch: UInt32, notAfter: UInt64) throws -> (bundle: KeyBundle, cert: Data) {
        func bundle(_ certificate: Data) throws -> KeyBundle {
            try KeyBundle(kemClassic: op.kemClassic, kemCompact: op.kemCompact, kemQuantum: op.kemQuantum,
                          signClassic: op.signClassic, signQuantum: op.signQuantum, kemQuantumHW: op.kemQuantumHW,
                          identityRoot: fixedRoot, certificate: certificate, name: name,
                          hardwareMode: hardwareMode, certEpoch: certEpoch, notAfter: notAfter,
                          invite: nil)
        }
        let opKeys = serializer.operationKeys(try bundle(Data()))
        let cert = try certifier.certify(root: root, operationKeys: opKeys, certEpoch: certEpoch, notAfter: notAfter)
        return (try bundle(cert), cert)
    }

    /// Orquestra (Fase 1, tudo software): raiz + op software + assemble.
    func generate(name: String, hardwareMode: HardwareMode, certEpoch: UInt32, notAfter: UInt64) throws -> GeneratedIdentity {
        let r = try generateRoot()
        let op = try generateSoftwareOperationKeys(includeHW: hardwareMode == .hardware)
        let (bundle, cert) = try assemble(root: r.root, fixedRoot: r.publicKey, opPublicKeys: op.publicKeys,
                                          name: name, hardwareMode: hardwareMode, certEpoch: certEpoch, notAfter: notAfter)
        return GeneratedIdentity(root: r.root, rootMldsaSeed: r.mldsaSeed, rootEdSeed: r.edSeed,
                                 operationKeys: op, bundle: bundle, cert: cert)
    }
}
