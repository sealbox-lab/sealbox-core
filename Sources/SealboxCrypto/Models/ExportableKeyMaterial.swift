import CryptoKit
import Foundation

/// Conteúdo exportável para backup — exatamente o que o backup automático reflete a cada
/// ponto-chave de estado (§12). Os campos de chave privada são SymmetricKey-backed (Camada 1:
/// a zeragem na liberação é do CryptoKit, medida só no simulador — ver `SecureText`); o transiente é o payload binário (`BackupPayload.encode`) ANTES do seal, scrubbed.
/// Formato F4.6 cravado em 2fa84ff (proposta A–E + correções 1/2 da conferência).
public struct ExportableKeyMaterial: Sendable {
    // --- (a) Identidade própria (raiz SEMPRE exportável + operação exportável) ---
    public let identityRootPriv: SymmetricKey   // composite: MLDSA65 seed(32B) || Ed25519 seed(32B)
    public let kemCompactoPriv: SymmetricKey    // 32B Curve25519 seed
    public let kemQuantumPriv: SymmetricKey     // X-Wing privkey (seed)
    public let signClassicoPriv: SymmetricKey   // 32B Ed25519-op seed
    public let signQuantumPriv: SymmetricKey?   // 32B ML-DSA-65-op seed se .software; nil se .hardware
    /// KEMs antigas retidas COM metadado (decisão F4.6): só as SOFTWARE — retidas SEP não migram
    /// (material selado ao SEP de origem; §11: "a troca de aparelho já a destrói — reforça a FS").
    public let retainedOldKEMKeys: [ExportableRetainedKEMKey]
    /// O epoch corrente. O RESTORE re-certifica com **certEpoch + 1 mais a folga de 2^16** (correção 2, conferência
    /// F4.6/§11): o restore regenera as chaves SEP (P-256 sempre; +kemQuantumHW/signQuantum no
    /// .hardware), logo as opKeys MUDAM — re-emitir no MESMO epoch produziria exatamente o padrão
    /// mesmo-epoch+opKeys≠ que o N20c trata como conflito. Subir o epoch é a "rotação legítima
    /// por restore" da §11 — propaga como N21, sem alerta; a folga (§38.2) põe o restaurado acima do que os
    /// contatos já conhecem de depois do backup (até 2^16 − 1 rotações).
    public let certEpoch: UInt32
    /// Epoch de introdução de cada chave CORRENTE (RotatableKey.rawValue → epoch) — reconstrói a
    /// janela da corrente no índice de rotação (hpkeOpen(atEpoch:) intermediário pós-restore).
    public let currentKeyEpochs: [String: UInt32]
    public let name: String                     // o nome do usuário (o restore remonta o bundle)
    public let hardwareMode: HardwareMode       // .hardware ⇒ regenerar kemQuantumHW/signQuantum no SEP novo
    // KEM Clássico (P-256 SE) e kemQuantumHW (ML-KEM768-SEP) NUNCA exportam — regeneram + recertificam no restore.

    // --- (b) Contatos pareados (só público — nada de chave privada do contato) ---
    public let contacts: [ExportableContact]

    // --- (c) Chaves locais recuperáveis (§12.5) — só as do modo recoverable ---
    public let recoverableVaultKeys: [ExportableVaultKey]

    // --- (d) Chaves compartilhadas A8 recuperáveis (§12.6) — materializado no F4.7 ---
    public let recoverableSharedKeys: [ExportableSharedKey]

    // --- (e) Drafts persistidos recuperáveis (§12.7) — materializado no F4.8 (forma 351b366) ---
    public let recoverableDrafts: [ExportableDraft]

    public init(
        identityRootPriv: SymmetricKey,
        kemCompactoPriv: SymmetricKey,
        kemQuantumPriv: SymmetricKey,
        signClassicoPriv: SymmetricKey,
        signQuantumPriv: SymmetricKey?,
        retainedOldKEMKeys: [ExportableRetainedKEMKey],
        certEpoch: UInt32,
        currentKeyEpochs: [String: UInt32],
        name: String,
        hardwareMode: HardwareMode,
        contacts: [ExportableContact],
        recoverableVaultKeys: [ExportableVaultKey],
        recoverableSharedKeys: [ExportableSharedKey],
        recoverableDrafts: [ExportableDraft]
    ) {
        self.identityRootPriv = identityRootPriv
        self.kemCompactoPriv = kemCompactoPriv
        self.kemQuantumPriv = kemQuantumPriv
        self.signClassicoPriv = signClassicoPriv
        self.signQuantumPriv = signQuantumPriv
        self.retainedOldKEMKeys = retainedOldKEMKeys
        self.certEpoch = certEpoch
        self.currentKeyEpochs = currentKeyEpochs
        self.name = name
        self.hardwareMode = hardwareMode
        self.contacts = contacts
        self.recoverableVaultKeys = recoverableVaultKeys
        self.recoverableSharedKeys = recoverableSharedKeys
        self.recoverableDrafts = recoverableDrafts
    }

    /// G4, E3-F5-1: retira as retidas vencidas da geração do restore — só as que ainda
    /// têm vida (a `unexpiredRetained` do `KeyRotation`) entram aqui; as que já venciam
    /// no pacote somem, mas os demais 13 campos chegam intactos.
    @_spi(SealboxInternal) public func replacingRetained(_ retained: [ExportableRetainedKEMKey]) -> Self {
        Self(
            identityRootPriv: identityRootPriv,
            kemCompactoPriv: kemCompactoPriv,
            kemQuantumPriv: kemQuantumPriv,
            signClassicoPriv: signClassicoPriv,
            signQuantumPriv: signQuantumPriv,
            retainedOldKEMKeys: retained,
            certEpoch: certEpoch,
            currentKeyEpochs: currentKeyEpochs,
            name: name,
            hardwareMode: hardwareMode,
            contacts: contacts,
            recoverableVaultKeys: recoverableVaultKeys,
            recoverableSharedKeys: recoverableSharedKeys,
            recoverableDrafts: recoverableDrafts
        )
    }
}

/// Draft recuperável que viaja no backup (campo (e), forma 351b366). O `content` vai COMO
/// GUARDADO mas **decifrado-da-draftKey** (ela é POR-APARELHO — conteúdo cifrado por ela morreria
/// no restore; o destino RE-CIFRA com a draftKey nova): texto puro tem a MESMA proteção das seeds
/// que o SBXK já carrega — **SymmetricKey-backed** (Camada 1, ver `SecureText`; auditoria
/// B2-a 03/07: como `Data` cru, o scrub do transiente do encode era anulado por copy-on-write e o
/// plaintext do usuário sobrevivia ao ciclo do backup). Egress só por `withUnsafeBytes` no
/// consumidor, que scrubba o próprio transiente. Cifra ativa segue como SBXV (a vault key migra
/// no mesmo pacote — EXCETO chave presa-ao-aparelho: o SBXV chega e não abre, por construção — a
/// escolha irreversível do dono da chave alcança o draft; anotação (b) da conferência). SEM
/// Equatable — consistência da família (anotação (a): a família inteira não conforma; o draft não
/// abre exceção; e a `key` de SymmetricKey teria `==` não-constant-time, fix #3 da auditoria 09/06).
public struct ExportableDraft: Sendable {
    public let id: UUID
    public let title: String?
    /// Rename do usuário — preservado no roundtrip do backup pra não perder o título escolhido no restore.
    /// Default `nil` no init: o decode do payload pré-21/06 (BackupCrypto) compila sem alteração.
    public let customTitle: String?
    public let content: SymmetricKey   // como guardado, decifrado-da-draftKey: texto puro OU SBXV
    /// TASK-129 (spec-audio-compor §9.2): o áudio do rascunho (o payload 0x04), só com texto puro; nil sem áudio e no pacote 0x03.
    /// Default `nil` no init, no molde do `customTitle`.
    public let audio: SymmetricKey?
    /// TASK-129 K8b (§16.4.1, R-5a): o rascunho tinha áudio e ele foi recusado com a estrutura válida (no registro, no export; no pacote, no
    /// decode): vai e volta só com o texto (`audio` nil), e o sinal sobe. Default `false` no init, no molde do `audio`.
    public let audioDiscarded: Bool
    public let createdAt: UInt64
    public let updatedAt: UInt64

    public init(id: UUID, title: String?, customTitle: String? = nil, content: SymmetricKey, audio: SymmetricKey? = nil,
                audioDiscarded: Bool = false, createdAt: UInt64, updatedAt: UInt64) {
        self.id = id
        self.title = title
        self.customTitle = customTitle
        self.content = content
        self.audio = audio
        self.audioDiscarded = audioDiscarded
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// KEM retida que viaja no backup (formato A, 2fa84ff): material + épocas + o ÂNCORA do timer
/// (`rotatedAt` Unix-secs — a régua da canonicidade do notAfter; o blob rotation.state NÃO viaja:
/// o restore o re-grava a partir destas entradas — formato B). SEM Equatable (material é segredo).
public struct ExportableRetainedKEMKey: Sendable {
    public let id: OldKeyID
    public let key: RotatableKey            // .kemQuantum | .kemCompact (só software)
    public let introducedAtEpoch: UInt32
    public let retiredAtEpoch: UInt32
    public let rotatedAt: UInt64            // instante LOCAL da rotação (durável a restore, §11; a exceção é a retida que o pacote ainda publicava: vem 0, e o restore começa o relógio, §39.5)
    public let material: SymmetricKey       // seed X-Wing / raw X25519

    public init(id: OldKeyID, key: RotatableKey, introducedAtEpoch: UInt32, retiredAtEpoch: UInt32,
                rotatedAt: UInt64, material: SymmetricKey) {
        self.id = id
        self.key = key
        self.introducedAtEpoch = introducedAtEpoch
        self.retiredAtEpoch = retiredAtEpoch
        self.rotatedAt = rotatedAt
        self.material = material
    }
}

/// Entrada de contato no backup — tudo público. O contato viaja como o **bundleWire SBXB
/// completo** (formato C, 2fa84ff: o tipo da Fase 1 — rootPub+cert sem opKeys — não remontava o
/// grafo nem revalidava o cert). **SEM `id`** (correção 1): o id É função da raiz
/// (`Contact.deterministicID`) — o restore o re-deriva de DENTRO do wire; carregá-lo ao lado
/// abriria divergência entre os dois. 1 fonte.
public struct ExportableContact: Sendable, Equatable {
    public let name: String
    public let bundleWire: Data            // SBXB kind 0x01 ou 0x03 (com convite) canônico INTEIRO (raiz+opKeys+cert+epoch+notAfter)
    public let verificationState: VerificationState
    public let myEpochKnownToThem: UInt32
    public let isStaleOnMyKeys: Bool       // completa o estado de sinc (§11; faltava no tipo da Fase 1)
    public let openingState: ContactOpeningState   // aberturas do contato (§19.15): usadas, repostas, marca d'água

    public init(name: String, bundleWire: Data, verificationState: VerificationState,
                myEpochKnownToThem: UInt32, isStaleOnMyKeys: Bool, openingState: ContactOpeningState) {
        self.name = name
        self.bundleWire = bundleWire
        self.verificationState = verificationState
        self.myEpochKnownToThem = myEpochKnownToThem
        self.isStaleOnMyKeys = isStaleOnMyKeys
        self.openingState = openingState
    }
}

/// vaultKey recuperável que viaja no backup (§12.5). A presa-ao-aparelho não tem entrada aqui.
/// SEM `Equatable` (fix #3, auditoria 09/06): a `key` é segredo — o `==` sintetizado compararia
/// segredo byte-a-byte não-constant-time (§8.5); identidade de entrada decide-se pelo `keyId` público.
public struct ExportableVaultKey: Sendable {
    public let keyId: Data         // identificador curto (8B) que roteia a decifração (§12.5)
    public let name: String
    public let key: SymmetricKey   // a vaultKey recuperável (32B) — SymmetricKey-backed igual ao resto do
                                   // ExportableKeyMaterial (Camada 1, ver `SecureText`), não Data cru residente

    public init(keyId: Data, name: String, key: SymmetricKey) {
        self.keyId = keyId
        self.name = name
        self.key = key
    }
}

extension ExportableKeyMaterial {
    /// §50.3: a raiz PÚBLICA da identidade do pacote, derivada das mesmas duas sementes (ML-DSA ‖ Ed25519, 64 B) que o
    /// `restoreIdentity` deriva (`KeychainEnclaveKeyStore.restoreIdentity`, a "Raiz composite das seeds importadas"). O restore a
    /// compara, antes do lock, com a raiz de cada contato do pacote: o contato cuja raiz é a minha (o "Eu mesmo") não fica "a
    /// confirmar". A cópia de 64 B e as duas sementes saem zeradas (`secureScrub`); semente inválida ⇒ `corruptedStore`, que faz o
    /// restore falhar ANTES de qualquer gravação (poupar por falha da derivação seria abrir).
    @_spi(SealboxInternal) public func identityRootPublicKey() throws -> IdentityRootPublicKey {
        var concat = identityRootPriv.withUnsafeBytes { Data($0) }
        defer { concat.secureScrub() }
        guard concat.count == 64 else { throw KeychainEnclaveKeyStoreError.corruptedStore }
        var mldsaSeed = Data(concat.prefix(32))
        defer { mldsaSeed.secureScrub() }
        var edSeed = Data(concat.suffix(32))
        defer { edSeed.secureScrub() }
        do {
            return IdentityRootPublicKey(
                mldsa: try MLDSA65.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil).publicKey,
                ed25519: try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).publicKey)
        } catch { throw KeychainEnclaveKeyStoreError.corruptedStore }
    }
}
