import CryptoKit
import Foundation
import Security

/// Erros do `KeychainEnclaveKeyStore` — falha FECHADA, status verbatim quando há um.
@_spi(SealboxInternal) public enum KeychainEnclaveKeyStoreError: Error, Equatable {
    case noIdentity                    // handle pedido sem identidade gerada (item ausente)
    case identityExists                // 2º generateIdentity — identidade NUNCA se sobrescreve em silêncio
    case persistenceFailed(OSStatus)   // SecItem* devolveu status inesperado (verbatim p/ diagnóstico)
    case corruptedStore                // item presente mas inválido (decode/reconstrução falhou)
    case epochUnavailable(UInt32)      // atEpoch sem chave que o cubra — nem corrente, nem retida (§11; inclui pós-burn N24b)
    case epochNotMonotonic(UInt32)     // rotate com certEpoch ≤ o atual — o epoch SÓ SOBE (anti-rollback §11/N20)
    case keyNotInBundle(RotatableKey)  // rotate de kemQuantumHW num bundle .software — a chave não existe
    case unknownRetainedKey(OldKeyID)  // deleteOldKEMKey de id fora do índice
    case bundleChanged                 // reissue: o bundle mudou entre a fase sem lock e a com lock (§20.4) — nada gravado; repetir
    case exportRaced                   // export: o bundle mudou nas 3 leituras seguidas (§20.13b item 6) — nada exportado; repetir depois
    case epochExhausted                // o certEpoch não cabe no UInt32 (o restore, com a folga, e a rotação, o +1) — nunca um trap (§38.2)
    case rotationIncomplete            // a rotação parou entre o índice e o bundle (§39): a assinatura não sai com chave que o bundle não publica; a retida escondida não se apaga
}

/// O `KeyStore` REAL (F3.3d/e): persiste a identidade no Keychain (via o boundary 1:1
/// `KeychainItemStore`) e cria/usa as chaves SEP via `OperationKeyMaterialFactory` — os DOIS
/// injetados (DI §3.1), porque o runner de sim não tem Keychain (-34018) nem cria chave SEP com
/// AC biométrico (LA -1020) — probe F3.0. Toda a ORQUESTRAÇÃO (montagem de query/atributos/AC,
/// geração, reconstrução de handles) vive aqui e é testada com os dublês; o `SecItem*`/SEP
/// literais: app da Fase 5 (orgânico) + Fase 7 (formal, com o entre-processos §8.2).
///
/// Reusa o `IdentityGenerator` de produção (`generateRoot` + `assemble` — só públicas, o reuso
/// real da decisão B); a geração das chaves de operação por modo é daqui (§2: P-256 SEP sempre;
/// ML-DSA-op e kemQuantumHW SEP no `.hardware`; X25519/X-Wing/Ed25519-op sempre software).
@_spi(SealboxInternal) public struct KeychainEnclaveKeyStore: KeyStore {
    @_spi(SealboxInternal) public static let bundleAccount = "identity.bundle.sbxb"
    static let xwingSeedAccount = "op.kemQuantum.seed"
    @_spi(SealboxInternal) public static let service = "io.sealbox.identity.v1"
    // Accounts restantes — constantes desde o F4.4b (3º consumidor: generate, handles E rotação
    // referem o MESMO item; mudam juntos sempre → DRY).
    private static let rootMLDSASeedAccount = "root.mldsa.seed"
    private static let rootEdSeedAccount = "root.ed.seed"
    private static let kemClassicAccount = "op.kemClassic.blob"
    private static let kemCompactAccount = "op.kemCompact.raw"
    private static let signClassicAccount = "op.signClassic.raw"
    private static let signQuantumSWAccount = "op.signQuantum.seed"
    private static let signQuantumHWAccount = "op.signQuantum.blob"
    private static let kemQuantumHWAccount = "op.kemQuantumHW.blob"
    @_spi(SealboxInternal) public static let rotationIndexAccount = "rotation.index"   // PÚBLICO como o bundle (o teste de AC confere)

    private let itemStore: any KeychainItemStore
    private let keyFactory: any OperationKeyMaterialFactory
    /// O lock do App Group (§20.3): toda alteração do índice de rotação e dos itens `retained.*` roda sob ele.
    private let lock: any AppGroupLock
    private let certEpoch: UInt32
    private let notAfter: UInt64
    /// §28.1c — a limpeza dos órfãos do contêiner, na primeira linha do `commitIdentity` e, de novo, no `catch` dele (§38.1; a produção a
    /// recebe do `SealboxGraph`).
    private let orphans: OrphanedGroupFiles
    private let generator = IdentityGenerator()
    private let serializer = CanonicalBundleSerializer()
    private let envelope = QuantumHardwareEnvelope()
    #if DEBUG
    /// A espera da sonda da §20 (só DEBUG): uma referência que as cópias desta montagem compartilham — nunca estado global, para
    /// o teste que a liga não segurar a rotação de outra suíte em paralelo (revisão completa de 25/09).
    @_spi(SealboxInternal) public let debugPhaseTwoHold = DebugPhaseTwoHold()
    /// A sonda de aparelho, v3 (P2, só DEBUG): avisa a entrada e a saída da seção crítica da criação e do restore. A mesma regra do
    /// `debugPhaseTwoHold`: uma referência que as cópias desta montagem compartilham, nunca estado global.
    @_spi(SealboxInternal) public let deviceProbeSection = DeviceProbeSectionObserver()
    #endif

    /// `orphans` sem valor-padrão (§28.1c): a produção que esquecer as raízes da limpeza não compila. A forma sem ele mora no
    /// suporte de teste (`KeychainEnclaveKeyStore+TestSupport.swift`), com a limpeza vazia.
    @_spi(SealboxInternal) public init(itemStore: any KeychainItemStore, keyFactory: any OperationKeyMaterialFactory,
         lock: any AppGroupLock, orphans: OrphanedGroupFiles, certEpoch: UInt32, notAfter: UInt64) {
        self.itemStore = itemStore
        self.keyFactory = keyFactory
        self.lock = lock
        self.orphans = orphans
        self.certEpoch = certEpoch
        self.notAfter = notAfter
    }

    // MARK: - KeyStore (core)

    /// O caminho do INIT-FIXADO (testes determinísticos/dublês) — produção usa o paramétrico.
    @_spi(SealboxInternal) public func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
        try generateIdentity(name: name, hardwareMode: hardwareMode, notAfter: notAfter)
    }

    /// O caminho de PRODUÇÃO (item nomeado F5.3): `notAfter` derivado no MOMENTO da geração.
    @_spi(SealboxInternal) public func generateIdentity(name: String, hardwareMode: HardwareMode, notAfter: UInt64) throws -> KeyBundle {
        // Identidade NUNCA se sobrescreve em silêncio (falha fechada) — wipe explícito é outra história.
        if case (errSecSuccess, _) = itemStore.copyMatching(publicQuery(Self.bundleAccount, returnData: false), under: .absent) {
            throw KeychainEnclaveKeyStoreError.identityExists
        }

        var r = try generator.generateRoot()   // tuple VAR: persistSecret zera os membros in-place (atenção-2)
        // As sementes da raiz são zeradas em todo caminho, logo depois de nascerem (as fábricas e o `assemble` lançam): gravadas, o persistSecret já as zerou; no ocupado ou no guard de dentro, nada as grava.
        defer { r.mldsaSeed.secureScrub(); r.edSeed.secureScrub() }
        let kemCompact = Curve25519.KeyAgreement.PrivateKey()
        let kemQuantum = try XWingMLKEM768X25519.PrivateKey()
        let signClassic = Curve25519.Signing.PrivateKey()
        let kemClassic = try keyFactory.makeKemClassic()           // P-256: SEP SEMPRE (§2)

        let signQuantumSW: MLDSA65.PrivateKey?
        let signQuantumHW: (publicKey: MLDSA65.PublicKey, blob: Data)?
        let kemQuantumHW: (publicKey: MLKEM768.PublicKey, blob: Data)?
        switch hardwareMode {
        case .software:
            signQuantumSW = try MLDSA65.PrivateKey()
            signQuantumHW = nil
            kemQuantumHW = nil
        case .hardware:
            signQuantumSW = nil
            signQuantumHW = try keyFactory.makeSignQuantumHardware()
            kemQuantumHW = try keyFactory.makeKemQuantumHW()
        }
        // Inatingível por construção (o switch acima preenche exatamente um) — guard sem force-unwrap.
        guard let signQuantumPub = signQuantumSW?.publicKey ?? signQuantumHW?.publicKey else {
            throw KeychainEnclaveKeyStoreError.corruptedStore
        }

        let ops = OperationPublicKeys(
            kemClassic: kemClassic.publicKey, kemCompact: kemCompact.publicKey,
            kemQuantum: kemQuantum.publicKey, signClassic: signClassic.publicKey,
            signQuantum: signQuantumPub, kemQuantumHW: kemQuantumHW?.publicKey)
        let (bundle, _) = try generator.assemble(root: r.root, fixedRoot: r.publicKey, opPublicKeys: ops,
                                                 name: name, hardwareMode: hardwareMode,
                                                 certEpoch: certEpoch, notAfter: notAfter)

        // Persistência inteira sob o lock do App Group (§20.4): o índice e os segredos não se cruzam com outra operação.
        return try lock.withExclusiveLock {
            #if DEBUG
            deviceProbeSection.fire(true); defer { deviceProbeSection.fire(false) }
            #endif
            // o guard que vale: outra criação pode ter gravado entre o gate barato do início e o lock
            try requireNoIdentity()
            return try commitIdentity(bundle, afterCleanup: {}) {
                // Persistência. Cada segredo entra por `inout` no persistSecret, que o ZERA após o add
                // (posse única explícita — o idioma do kit, ex.: MLDSA65SoftwareMessageSigning).
                try persistSecret(&r.mldsaSeed, account: Self.rootMLDSASeedAccount)
                try persistSecret(&r.edSeed, account: Self.rootEdSeedAccount)
                // Curve25519 (X25519/Ed25519): rawRepresentation ALIASA o buffer C da chave VIVA (achado 8a,
                // medido em SecureScrubAliasingTests) — scrubbar o aliasado corromperia a chave em uso.
                // scrubbableCopyOf materializa buffer próprio; a chave sobrevive (teste scrubbableCopyIsolates).
                var kemCompactRaw = Data(scrubbableCopyOf: kemCompact.rawRepresentation)
                try persistSecret(&kemCompactRaw, account: Self.kemCompactAccount)
                var xwingSeed = kemQuantum.seedRepresentation   // X-Wing seedRepresentation COPIA (MEDIDO 10/06, xwingSeedRepMeasured) — buffer próprio direto
                try persistSecret(&xwingSeed, account: Self.xwingSeedAccount)
                var signClassicRaw = Data(scrubbableCopyOf: signClassic.rawRepresentation)
                try persistSecret(&signClassicRaw, account: Self.signClassicAccount)
                if let sq = signQuantumSW {
                    var seed = sq.seedRepresentation   // ML-DSA seedRepresentation COPIA (medido, Fase 1)
                    try persistSecret(&seed, account: Self.signQuantumSWAccount)
                }
                if let sqh = signQuantumHW {
                    var blob = sqh.blob
                    try persistSecret(&blob, account: Self.signQuantumHWAccount)
                }
                var kemClassicBlob = kemClassic.blob
                try persistSecret(&kemClassicBlob, account: Self.kemClassicAccount)
                if let kqh = kemQuantumHW {
                    var blob = kqh.blob
                    try persistSecret(&blob, account: Self.kemQuantumHWAccount)
                }
                // O índice de rotação nasce COMPLETO com a identidade (toda chave corrente tem epoch de
                // introdução) — a rotação (F4.4b) e o atEpoch dependem dele; ausência depois = corrupção.
                var index = RotationIndex(currentIntroducedAt: [:], retained: [])
                for key in RotatableKey.operationKeys(for: hardwareMode) {
                    index.currentIntroducedAt[key.rawValue] = certEpoch
                }
                try saveRotationIndex(index)
            }
        }
    }

    @_spi(SealboxInternal) public func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        try readResolved({ [try resolveCurrent(Self.kemKind(for: mode))] }) {
            try kemOpen(forMode: mode, account: $0[0], request, context: context)
        }
    }

    /// A assinatura da mensagem (§39.2): recusa (`rotationIncomplete`) quando a chave de assinatura do modo é uma que o bundle ainda não
    /// publica (a rotação parou entre o índice e o bundle) — nada sai assinado por chave que o meu bundle não publica. O índice e
    /// depois o bundle são lidos UMA vez POR TENTATIVA, dentro do `resolve` da leitura otimista (§39.0): a decisão e a conta saem da
    /// mesma cópia do índice, e o retry decide de novo. A ordem importa: a rotação grava o índice antes do bundle, e ler o bundle
    /// primeiro daria, numa rotação saudável em voo, índice novo com bundle velho — uma recusa espúria.
    @_spi(SealboxInternal) public func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing {
        let key: RotatableKey = mode == .quantum ? .signQuantum : .signClassic
        var hardwareMode = HardwareMode.software   // atribuído pelo `resolve` a cada tentativa; o `read` o usa
        return try readResolved({
            let index = try loadRotationIndex()
            let bundle = try loadBundle()
            let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: index.currentIntroducedAt,
                                                                  certEpoch: bundle.certEpoch)
            guard !unpublished.contains(key.rawValue) else { throw KeychainEnclaveKeyStoreError.rotationIncomplete }
            hardwareMode = bundle.hardwareMode
            return [currentAccount(for: key, index: index, hardwareMode: bundle.hardwareMode)]
        }) { accounts in
            switch mode {
            case .classic, .compact:
                var raw = try readSecret(accounts[0], context: .absent)
                defer { raw.secureScrub() }
                return Ed25519MessageSigning(privateKey: try reconstruct { try Curve25519.Signing.PrivateKey(rawRepresentation: raw) })
            case .quantum:
                switch hardwareMode {
                case .software:
                    var seed = try readSecret(accounts[0], context: .absent)
                    return try MLDSA65SoftwareMessageSigning(seedRepresentation: &seed)   // o init zera a seed
                case .hardware:
                    var blob = try readSecret(accounts[0], context: .absent)
                    defer { blob.secureScrub() }
                    return try keyFactory.signQuantumHardware(blob: blob)
                }
            }
        }
    }

    /// A conta corrente de uma chave, lida agora do índice (sem lock; §20.14 item 5).
    private func resolveCurrent(_ key: RotatableKey) throws -> String {
        let index = try loadRotationIndex()
        let hardwareMode: HardwareMode = key == .signQuantum ? try loadBundle().hardwareMode : .software
        return currentAccount(for: key, index: index, hardwareMode: hardwareMode)
    }

    /// `context` = o passe do ATO (atenção-1): a rotação lê raiz + retidas num ato só.
    @_spi(SealboxInternal) public func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning {
        var mldsaSeed = try readSecret(Self.rootMLDSASeedAccount, context: context)
        defer { mldsaSeed.secureScrub() }   // TASK-116 (AT8-04): a 2.ª leitura que lança não leva a 1.ª semente sem zeragem
        var edSeed = try readSecret(Self.rootEdSeedAccount, context: context)
        defer { edSeed.secureScrub() }
        return try CompositeIdentitySigning(mldsaSeed: &mldsaSeed, edSeed: &edSeed)   // consome e zera (A'')
    }

    @_spi(SealboxInternal) public func operationCertificate() throws -> Data {
        try loadBundle().certificate
    }

    /// `context` = o passe ÚNICO do export (atenção-1): as N leituras AC'd sob o MESMO
    /// contexto = UMA biometria (sem ele, o device promptava POR CHAVE — a rajada de 11/07).
    ///
    /// Sem lock (o backup automático roda em outra fila; §20.13b item 6): o bundle é relido depois de todas as leituras. Se mudou
    /// — a época ou as chaves de operação, a comparação do `reissueCertificate`; o nome, o `notAfter` e o certificado não contam —,
    /// uma rotação chegou ao bundle no meio, e a leitura se repete com o MESMO `context` (sem nova biometria), até
    /// `exportAttempts` vezes; depois, `exportRaced`. Se não mudou, a foto sai na época dele, segura mesmo com uma rotação parada
    /// antes do bundle: nenhum contato conhece época maior, e a época sobe de um em um (`requireNextEpoch`).
    @_spi(SealboxInternal) public func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial {
        var bundle = try loadBundle()
        for _ in 0..<Self.exportAttempts {
            let material: ExportableKeyMaterial
            do {
                material = try readExportSnapshot(bundle: bundle, context: context)
            } catch KeychainEnclaveKeyStoreError.noIdentity {
                // uma corrente sumiu no meio (§20.14 item 5): se o bundle mudou, foi uma rotação gravada e varrida; senão, o erro
                let reread = try loadBundle()
                guard reread.certEpoch != bundle.certEpoch
                        || serializer.operationKeys(reread) != serializer.operationKeys(bundle) else {
                    throw KeychainEnclaveKeyStoreError.noIdentity
                }
                bundle = reread
                continue
            }
            let reread = try loadBundle()
            if reread.certEpoch == bundle.certEpoch,
               serializer.operationKeys(reread) == serializer.operationKeys(bundle) {
                return material
            }
            bundle = reread
        }
        throw KeychainEnclaveKeyStoreError.exportRaced
    }

    static let exportAttempts = 3

    /// Uma leitura do export contra o bundle dado: as correntes exportáveis, as retidas e o índice.
    private func readExportSnapshot(bundle: KeyBundle, context: borrowing AuthGrant) throws -> ExportableKeyMaterial {
        // Raiz SEMPRE + op exportáveis; Enclave (P-256, kemQuantumHW, ML-DSA-op se .hardware) NUNCA
        // — por AUSÊNCIA (§6). Transientes zerados após copiar pro SymmetricKey (Camada 2).
        // O índice primeiro: as correntes são lidas pelo ponteiro dele (§20.14).
        let index = try loadRotationIndex()
        func current(_ key: RotatableKey) -> String { currentAccount(for: key, index: index, hardwareMode: bundle.hardwareMode) }
        // TASK-116 (AT8-04): cada leitura com o `defer` logo depois, como o resto do arquivo — a leitura seguinte que lança não leva a
        // anterior sem zeragem (a semente ML-DSA da raiz saía assim quando a do Ed25519 lançava).
        var mldsaSeed = try readSecret(Self.rootMLDSASeedAccount, context: context)
        defer { mldsaSeed.secureScrub() }
        var edSeed = try readSecret(Self.rootEdSeedAccount, context: context)
        defer { edSeed.secureScrub() }
        // AT8-NEW-01 (TASK-35): concatenação em buffer único sem realocação CoW da semente ML-DSA da raiz.
        var rootConcat = Data(concatenating: [mldsaSeed, edSeed])
        defer { rootConcat.secureScrub() }
        let rootKey = SymmetricKey(data: rootConcat)

        var kemCompactRaw = try readSecret(current(.kemCompact), context: context)
        defer { kemCompactRaw.secureScrub() }
        let kemCompactKey = SymmetricKey(data: kemCompactRaw)
        var xwingSeed = try readSecret(current(.kemQuantum), context: context)
        defer { xwingSeed.secureScrub() }
        let xwingKey = SymmetricKey(data: xwingSeed)
        var signClassicRaw = try readSecret(current(.signClassic), context: context)
        defer { signClassicRaw.secureScrub() }
        let signClassicKey = SymmetricKey(data: signClassicRaw)

        var signQuantumKey: SymmetricKey?
        if bundle.hardwareMode == .software {
            var seed = try readSecret(current(.signQuantum), context: context)
            defer { seed.secureScrub() }
            signQuantumKey = SymmetricKey(data: seed)
        }

        // Retidas SOFTWARE (X-Wing/X25519) com material + épocas do índice (formato A, 2fa84ff);
        // SEP retida não migra (§11 — a troca de aparelho já a destrói). O `rotatedAt` fica 0 AQUI:
        // o âncora vive no GRAFO (rotation.state) — o BackupService funde (o store não o conhece).
        let retained: [ExportableRetainedKEMKey] = try index.retained
            .filter { $0.key == .kemQuantum || $0.key == .kemCompact }
            .compactMap { r in
                // item ausente (a entrada gravada antes do item, ou a que a purga acabou de apagar): o material não existe, e o
                // backup sem ele é o correto (§20.13b item 3)
                var material: Data
                do { material = try readSecret(Self.retainedAccount(r.id), context: context) }
                catch KeychainEnclaveKeyStoreError.noIdentity { return nil }
                defer { material.secureScrub() }
                return ExportableRetainedKEMKey(id: r.id, key: r.key,
                                                introducedAtEpoch: r.introducedAtEpoch,
                                                retiredAtEpoch: r.retiredAtEpoch,
                                                rotatedAt: 0, material: SymmetricKey(data: material))
            }

        return ExportableKeyMaterial(
            identityRootPriv: rootKey, kemCompactoPriv: kemCompactKey, kemQuantumPriv: xwingKey,
            signClassicoPriv: signClassicKey, signQuantumPriv: signQuantumKey,
            retainedOldKEMKeys: retained, certEpoch: bundle.certEpoch,
            currentKeyEpochs: index.currentIntroducedAt,
            name: bundle.name, hardwareMode: bundle.hardwareMode,
            contacts: [], recoverableVaultKeys: [], recoverableSharedKeys: [], recoverableDrafts: [])
    }

    // MARK: - Persistência (a montagem TODA vive aqui; o boundary só executa — condição 1, 10/06)

    /// Persiste um SEGREDO com o AC do dono único e o ZERA (posse única via `inout`).
    /// **PRÉ-CONDIÇÃO (correção da conferência 10/06):** o chamador entrega um `Data` de buffer
    /// PRÓPRIO — seed gerada (gera-seed-primeiro), `Data(scrubbableCopyOf:)`, ou representation
    /// MEDIDA-como-cópia (`SecureScrubAliasingTests`: ML-DSA e X-Wing copiam; Curve25519 ALIASA o
    /// buffer C da chave viva — scrubbar o aliasado a corromperia, achado 8a). Blobs SEP
    /// (`dataRepresentation`, material selado) ficam fora da exigência.
    /// **Atenção-2 (10/06) — por que o scrub aqui zera o buffer real:** no `SecItemAdd` REAL os
    /// atributos são serializados via XPC para o securityd (processo ≠ processo — ele não referencia
    /// a nossa memória), e o dict é local desta função (morre antes do scrub) → no `defer` a
    /// referência é única e o `secureScrub` zera o buffer verdadeiro. (No dublê de teste, retê-lo é
    /// o PAPEL do "keychain"; com buffer próprio — a pré-condição — o CoW preserva o lado da origem.)
    private func persistSecret(_ data: inout Data, account: String) throws {
        defer { data.secureScrub() }
        // Montagem no dono único SecretItemAttributes (DRY F4.2 — 2º consumidor: SessionKeyProvider).
        let status = itemStore.add(try SecretItemAttributes.add(service: Self.service, account: account, data: data))
        guard status == errSecSuccess else { throw KeychainEnclaveKeyStoreError.persistenceFailed(status) }
    }

    /// Apaga a conta; ausente não é erro (a semântica é "garante que não existe"). A doc que havia aqui descrevia o `replaceSecret`
    /// (delete + add), que saiu: hoje só apaga — quem chama é a limpeza dos órfãos (`sweep`) e o burn da retida (G4 r24, K2-4).
    private func deleteItem(_ account: String) throws {
        let status = itemStore.delete(baseQuery(account))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
    }

    /// Persiste/ATUALIZA item PÚBLICO (bundle/índice — mudam a cada rotação): classe de proteção
    /// sem gate biométrico (exigir biometria p/ LER o próprio bundle público bloquearia mostrar o
    /// QR; §3 gateia SEGREDO). add; em duplicata, update (`updatePublic`) — o índice a cada gravação e o bundle só no commit da criação e do restore (TASK-114, U7). Na classe de todo item (§28): um
    /// bundle que voltasse de um backup do sistema ligaria o aparelho à identidade.
    private func upsertPublic(_ data: Data, account: String) throws {
        var attrs = baseQuery(account)
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = SecretItemAttributes.accessibility
        let status = itemStore.add(attrs)
        if status == errSecDuplicateItem {
            try updatePublic(data, account: account)
            return
        }
        guard status == errSecSuccess else { throw KeychainEnclaveKeyStoreError.persistenceFailed(status) }
    }

    /// Só ATUALIZA um item público que existe (TASK-114, U7): renomear, rotação e reemissão regravam o bundle por aqui, e só o commit da
    /// criação e do restore o cria (`upsertPublic`). O gesto do pânico apaga o bundle antes de esperar o lock; o escritor que termina
    /// depois recebe -25300 do `update` e lança `persistenceFailed`, em vez de recriar o marco de commit de uma identidade apagada.
    private func updatePublic(_ data: Data, account: String) throws {
        let updated = itemStore.update(baseQuery(account), [kSecValueData as String: data], under: .absent)
        guard updated == errSecSuccess else { throw KeychainEnclaveKeyStoreError.persistenceFailed(updated) }
    }

    private func secretQuery(_ account: String) -> [String: Any] {
        // Montagem no dono único (DRY F4.2). Atenção-1 (10/06): no 0x04 o MESMO LAContext
        // autoriza item-read E chaves (1 Face ID) — o contexto vai no passe (`copyMatching(_:under:)`), não na consulta.
        SecretItemAttributes.query(service: Self.service, account: account)
    }

    /// Query mínima (class+service+account) — base do público e a forma que update/delete aceitam
    /// (return-keys não são atributos de busca).
    private func baseQuery(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Self.service,
         kSecAttrAccount as String: account]
    }

    /// Pelo dono único da forma da consulta (`SecretItemAttributes.query`): a de existência (returnData=false) leva o
    /// `kSecReturnAttributes`, sem o qual o SecItemCopyMatching real devolve errSecParam (device 11/07, d45c54e) — e as guardas
    /// de identidade do `generateIdentity`/`restoreIdentity` nunca veriam a identidade que existe.
    private func publicQuery(_ account: String, returnData: Bool) -> [String: Any] {
        SecretItemAttributes.query(service: Self.service, account: account, returnData: returnData)
    }

    private func readSecret(_ account: String, context: borrowing AuthGrant) throws -> Data {
        let (status, result) = itemStore.copyMatching(secretQuery(account), under: context)
        guard status != errSecItemNotFound else { throw KeychainEnclaveKeyStoreError.noIdentity }
        guard status == errSecSuccess, let data = result.take() else {
            throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
        return data
    }

    private func readPublic(_ account: String) throws -> Data {
        let (status, result) = itemStore.copyMatching(publicQuery(account, returnData: true), under: .absent)
        guard status != errSecItemNotFound else { throw KeychainEnclaveKeyStoreError.noIdentity }
        guard status == errSecSuccess, let data = result.take() else {
            throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
        return data
    }

    private func loadBundle() throws -> KeyBundle {
        let data = try readPublic(Self.bundleAccount)
        do { return try serializer.decode(data) } catch { throw KeychainEnclaveKeyStoreError.corruptedStore }
    }

    /// Reconstrução de chave do material persistido: init CryptoKit falhando = store corrompido
    /// (erro tipado, não o cru do CryptoKit).
    private func reconstruct<K>(_ make: () throws -> K) throws -> K {
        do { return try make() } catch { throw KeychainEnclaveKeyStoreError.corruptedStore }
    }

    // MARK: - KEM por epoch (F4.4b) — material corrente OU retido, mesma reconstrução

    /// Índice de rotação (item PÚBLICO — metadado de épocas, não-segredo): qual epoch introduziu
    /// cada chave corrente + as KEMs retidas. O `rotatedAt`/política de 30d NÃO vivem aqui — vivem
    /// no GRAFO (`KeyRotation`, F4.4c), duráveis a restore via SBXK; o store guarda só MATERIAL+épocas.
    private struct RotationIndex: Codable {
        struct Retained: Codable {
            let id: OldKeyID
            let key: RotatableKey
            let introducedAtEpoch: UInt32
            let retiredAtEpoch: UInt32
            /// §19.18.2: a pública da retida nos bytes canônicos do §8; `nil` na retida gravada antes dela (não recebe rótulos).
            var publicKey: Data? = nil
        }
        var currentIntroducedAt: [String: UInt32]   // RotatableKey.rawValue → epoch de introdução
        var retained: [Retained]
        /// §20.14: RotatableKey.rawValue → a conta da corrente; chave sem entrada usa o nome fixo (criação, restore, índice antigo).
        var currentAccounts: [String: String] = [:]
        /// §20.14: as contas do serviço que nenhum ponteiro alcança — a varredura as apaga.
        var orphans: [String] = []
        /// §32.2 passo 3: o instante (segundos desde 1970) da última renovação do certificado de operação, gravado só quando o
        /// `notAfter` novo é maior que o do bundle. Ausente antes da primeira renovação.
        var renewedAt: UInt64? = nil

        init(currentIntroducedAt: [String: UInt32], retained: [Retained]) {
            self.currentIntroducedAt = currentIntroducedAt
            self.retained = retained
        }

        private enum CodingKeys: String, CodingKey { case currentIntroducedAt, retained, currentAccounts, orphans, renewedAt }

        /// O índice gravado antes da §20.14 não tem os dois campos novos: ausentes valem vazios.
        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            currentIntroducedAt = try c.decode([String: UInt32].self, forKey: .currentIntroducedAt)
            retained = try c.decode([Retained].self, forKey: .retained)
            currentAccounts = try c.decodeIfPresent([String: String].self, forKey: .currentAccounts) ?? [:]
            orphans = try c.decodeIfPresent([String].self, forKey: .orphans) ?? []
            renewedAt = try c.decodeIfPresent(UInt64.self, forKey: .renewedAt)
        }
    }

    /// O nome fixo da conta corrente de uma chave (§20.14: a conta de quem nunca rotacionou a chave).
    private static func fixedAccount(for key: RotatableKey, hardwareMode: HardwareMode) -> String {
        switch key {
        case .kemClassic: kemClassicAccount
        case .kemCompact: kemCompactAccount
        case .kemQuantum: xwingSeedAccount
        case .signClassic: signClassicAccount
        case .signQuantum: hardwareMode == .hardware ? signQuantumHWAccount : signQuantumSWAccount
        case .kemQuantumHW: kemQuantumHWAccount
        }
    }

    /// A conta da corrente de uma chave pelo índice (§20.14 item 1): o ponteiro, ou o nome fixo.
    private func currentAccount(for key: RotatableKey, index: RotationIndex, hardwareMode: HardwareMode) -> String {
        index.currentAccounts[key.rawValue] ?? Self.fixedAccount(for: key, hardwareMode: hardwareMode)
    }

    /// Leitura otimista validada (§20.14 item 5): resolve a conta e lê; se o item está ausente, resolve de novo e, se a conta
    /// mudou (uma rotação foi gravada e varrida no meio), tenta com a nova — até `optimisticAttempts` vezes; senão, o erro.
    private func readResolved<T>(_ resolve: () throws -> [String], _ read: ([String]) throws -> T) throws -> T {
        var accounts = try resolve()
        for attempt in 1...Self.optimisticAttempts {
            do {
                return try read(accounts)
            } catch KeychainEnclaveKeyStoreError.noIdentity where attempt < Self.optimisticAttempts {
                let again = try resolve()
                guard again != accounts else { throw KeychainEnclaveKeyStoreError.noIdentity }
                accounts = again
            }
        }
        throw KeychainEnclaveKeyStoreError.noIdentity
    }

    private static let optimisticAttempts = 3

    /// Para os testes (§20.14, os invariantes I1–I3): a conta corrente de cada chave do índice, as órfãs e as retidas.
    func accountsSnapshot() throws -> (current: [RotatableKey: String], orphans: [String], retained: [String]) {
        let index = try loadRotationIndex()
        let mode = try loadBundle().hardwareMode
        var current: [RotatableKey: String] = [:]
        for raw in index.currentIntroducedAt.keys {
            guard let key = RotatableKey(rawValue: raw) else { continue }
            current[key] = currentAccount(for: key, index: index, hardwareMode: mode)
        }
        return (current, index.orphans, index.retained.map { Self.retainedAccount($0.id) })
    }

    private func loadRotationIndex() throws -> RotationIndex {
        let data = try readPublic(Self.rotationIndexAccount)
        do { return try JSONDecoder().decode(RotationIndex.self, from: data) }
        catch { throw KeychainEnclaveKeyStoreError.corruptedStore }
    }

    private func saveRotationIndex(_ index: RotationIndex) throws {
        guard let data = try? JSONEncoder().encode(index) else {
            throw KeychainEnclaveKeyStoreError.corruptedStore
        }
        try upsertPublic(data, account: Self.rotationIndexAccount)
    }

    private static func retainedAccount(_ id: OldKeyID) -> String { "retained.\(id.uuidString)" }

    private static func kemKind(for mode: CryptoMode) -> RotatableKey {
        switch mode {
        case .classic: .kemClassic
        case .compact: .kemCompact
        case .quantum: .kemQuantum
        }
    }

    /// Resolve o ACCOUNT da KEM que cobre `atEpoch`: a CORRENTE (se o epoch cai na janela dela —
    /// introdução..bundleEpoch) ou uma RETIDA (introdução..<retirada, §11). Sem cobertura →
    /// `epochUnavailable` — inclui o pós-burn (N24b: apagada a retida, aquele passado fecha).
    private func kemAccount(for key: RotatableKey, atEpoch: UInt32, bundle: KeyBundle, index: RotationIndex) throws -> String {
        let bundleEpoch = bundle.certEpoch
        guard let currentIntroducedAt = index.currentIntroducedAt[key.rawValue] else {
            throw KeychainEnclaveKeyStoreError.corruptedStore   // o índice nasce completo no generateIdentity
        }
        if atEpoch >= currentIntroducedAt && atEpoch <= bundleEpoch {
            return currentAccount(for: key, index: index, hardwareMode: bundle.hardwareMode)
        }
        guard let retained = index.retained.first(where: {
            $0.key == key && $0.introducedAtEpoch <= atEpoch && atEpoch < $0.retiredAtEpoch
        }) else {
            throw KeychainEnclaveKeyStoreError.epochUnavailable(atEpoch)
        }
        return Self.retainedAccount(retained.id)
    }

    /// Lê o material KEM em `account` — corrente OU retido (o DRY que o `atEpoch` trouxe: a reconstrução é a MESMA, muda só de ONDE o
    /// material vem) — e abre o pedido com ele, em duas etapas (TASK-134): LANÇA o que acontece até a chave estar pronta (a leitura do
    /// item, onde o Keychain pede o rosto, e a reconstrução); devolve em `.failure` o que o `open` do HPKE lança.
    /// `context`: o passe do ato (TASK-136, `Sealbox.unlockSessionAndDecrypt`) ou o ausente, o padrão de sempre (cada leitura com o seu pedido).
    private func kemOpen(forMode mode: CryptoMode, account: String, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        switch mode {
        case .classic:
            var blob = try readSecret(account, context: context)
            defer { blob.secureScrub() }
            return try keyFactory.kemClassicOpen(blob: blob, request, context: context)
        case .compact:
            var raw = try readSecret(account, context: context)
            defer { raw.secureScrub() }
            let key = try reconstruct { try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) }
            return Result { try HPKEDHDecryption(privateKey: key).open(request) }
        case .quantum:
            var seed = try readSecret(account, context: context)
            defer { seed.secureScrub() }
            let key = try reconstruct { try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil) }
            return Result { try HPKEKEMDecryption(privateKey: key).open(request) }
        }
    }
}

// MARK: - QuantumHardwareKeyStore (F3.3e) — SÓ o real conforma (exceção única: dublê de TESTE,
// não-usada: o N36 integrado roda no real com as bordas dubladas). NO MESMO ARQUIVO de propósito:
// a conformance usa os membros `private` do store (readSecret/loadBundle/keyFactory/envelope) —
// separá-la exigiria promovê-los a internal, afrouxando o encapsulamento p/ o módulo inteiro.

extension KeychainEnclaveKeyStore: QuantumHardwareKeyStore {
    /// A decifração ATÔMICA do 0x04 (§7, ordem inversa): decapsula a camada SEP → abre o envelope
    /// (falha AQUI ⇒ o X-Wing nem é lido — N36-c) → open do HPKE-X-Wing. **UM `LAContext`**
    /// (escopo-de-uma-mensagem, a exceção ao reuseDuration=0) autoriza os DOIS item-reads e as
    /// DUAS chaves (atenção-1: sem prompt duplo). O boundary é DONO do contexto — nunca o expõe.
    /// Desde o F4.4b o `atEpoch` resolve AMBOS os materiais (kemQuantumHW + X-Wing) pelo índice —
    /// corrente ou RETIDO (§11): o 0x04 em trânsito durante uma rotação ainda abre, até o burn.
    func openQuantumHardware(encXWing: Data, encSEP: Data, outerCT: Data, aad: Data, atEpoch: UInt32, context: borrowing AuthGrant) throws -> Data {
        // O ponto único (`AuthContextScope`) cria o contexto, fixa o reuso em 0 (C7) e o descarta após a mensagem — fora da janela, biometria de novo
        // (a janela atômica do 0x04 NÃO depende de reuse-duration: o MESMO contexto avaliado 1×
        //  autoriza os 2 reads via kSecUseAuthenticationContext — N36-d; reuse=0 não a encurta)
        // As duas contas se resolvem juntas e de novo a cada tentativa (§20.14 item 5), com o MESMO contexto.
        // TASK-136: com o passe presente do ato (o que já abriu a SUK), as duas leituras usam ELE, sem abrir outro.
        if context.isPresent { return try openQuantumHardware(encXWing: encXWing, encSEP: encSEP, outerCT: outerCT, aad: aad, atEpoch: atEpoch, under: context) }
        return try AuthContextScope.run(.system) { own in
            try openQuantumHardware(encXWing: encXWing, encSEP: encSEP, outerCT: outerCT, aad: aad, atEpoch: atEpoch, under: own)
        }
    }

    private func openQuantumHardware(encXWing: Data, encSEP: Data, outerCT: Data, aad: Data, atEpoch: UInt32, under context: borrowing AuthGrant) throws -> Data {
        try readResolved({
            let bundle = try loadBundle()
            let index = try loadRotationIndex()
            return [try kemAccount(for: .kemQuantumHW, atEpoch: atEpoch, bundle: bundle, index: index),
                    try kemAccount(for: .kemQuantum, atEpoch: atEpoch, bundle: bundle, index: index)]
        }) { accounts in
            var blob = try readSecret(accounts[0], context: context)
            defer { blob.secureScrub() }
            let ss = try keyFactory.decapsulateQuantumHW(blob: blob, encapsulated: encSEP, context: context)
            let ctHPKE = try envelope.open(outerCT, ss: ss, enc: encSEP, aad: aad)

            var xwingSeed = try readSecret(accounts[1], context: context)
            defer { xwingSeed.secureScrub() }
            let xwing = try reconstruct { try XWingMLKEM768X25519.PrivateKey(seedRepresentation: xwingSeed, publicKey: nil) }
            return try HPKEKEMDecryption(privateKey: xwing).open(
                ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                encapsulatedKey: encXWing, ciphertext: ctHPKE,
                info: HPKEParameters.info, authenticating: aad)
        }
    }
}

// MARK: - RotatableKeyStore (F4.4b) — rotação §11, ROTATE-ONLY (decisão 262b7fe: dropKey adiado;
// v2 do wire se um dia voltar). NO MESMO ARQUIVO pela mesma razão da QuantumHardwareKeyStore.

extension KeychainEnclaveKeyStore: RotatableKeyStore {
    @_spi(SealboxInternal) public func currentCertEpoch() throws -> UInt32 {
        try loadBundle().certEpoch
    }

    @_spi(SealboxInternal) public func currentBundle() throws -> KeyBundle {
        try loadBundle()
    }

    /// Rename (8.1): re-persiste o bundle com o nome novo, MESMO cert — o nome está no SBXB mas
    /// FORA do CertPayload (§5.5: opKeys+epoch+notAfter), então o cert vigente continua válido.
    /// Ler e regravar o bundle numa seção crítica (§20.4): sem o lock, uma rotação gravando o bundle ao mesmo tempo seria
    /// desfeita pelo bundle antigo com o nome novo. Não pede biometria.
    @_spi(SealboxInternal) public func renameIdentity(to name: String) throws {
        try lock.withExclusiveLock {
            let bundle = try loadBundle()
            let renamed = try KeyBundle(
                kemClassic: bundle.kemClassic, kemCompact: bundle.kemCompact, kemQuantum: bundle.kemQuantum,
                signClassic: bundle.signClassic, signQuantum: bundle.signQuantum, kemQuantumHW: bundle.kemQuantumHW,
                identityRoot: bundle.identityRoot, certificate: bundle.certificate, name: name,
                hardwareMode: bundle.hardwareMode, certEpoch: bundle.certEpoch, notAfter: bundle.notAfter,
                invite: bundle.invite)
            try updatePublic(serializer.canonicalData(renamed), account: Self.bundleAccount)
        }
    }

    /// A folga da época do restaurado (§38.2): entre o backup e o restore, o dono pode ter rodado até 2^16 − 1 rotações publicadas, e o
    /// contato conhece no máximo `certEpoch + 2^16 − 1`; o restaurado sai acima. O mesmo valor da folga da série (§19.15,
    /// `BackupService.restoredSeriesMargin`), que resolve a mesma pergunta — "o que os outros viram depois do backup" — para a série.
    static let restoredEpochMargin: UInt32 = 1 << 16

    /// O RESTORE (§12/N29): material importado persistido + SEP REGENERADO + re-certificação com
    /// **certEpoch + 1 + `restoredEpochMargin`** (correção 2, 2fa84ff — as opKeys mudaram; mesmo-epoch = conflito N20c; a folga, §38.2) +
    /// índice de rotação remontado (correntes do backup; regeneradas entram no epoch NOVO) +
    /// retidas re-persistidas. Os `rotatedAt` NÃO são daqui — o `KeyRotation.restoreAnchors`
    /// re-grava o grafo (dono do formato). `restoringData` é o passo do meio do commit (§38.1): os dados do restore
    /// (contatos, cofre, compartilhadas, rascunhos, âncoras) gravam depois da limpeza e antes dos segredos e do bundle.
    @_spi(SealboxInternal) public func restoreIdentity(from m: ExportableKeyMaterial, notAfter: UInt64,
                                                        restoringData: () throws -> Void) throws -> KeyBundle {
        // Identidade NUNCA se sobrescreve em silêncio — mesmo guard do generateIdentity.
        if case (errSecSuccess, _) = itemStore.copyMatching(publicQuery(Self.bundleAccount, returnData: false), under: .absent) {
            throw KeychainEnclaveKeyStoreError.identityExists
        }
        // hardwareMode ⇒ signQuantumPriv coerentes (o .hardware NÃO exporta a ML-DSA-op):
        switch (m.hardwareMode, m.signQuantumPriv) {
        case (.software, .some), (.hardware, .none): break
        default: throw KeychainEnclaveKeyStoreError.corruptedStore
        }

        // 1. Raiz composite das seeds importadas (64B = mldsa ‖ ed); reconstruções tipadas.
        var rootConcat = m.identityRootPriv.withUnsafeBytes { Data($0) }
        defer { rootConcat.secureScrub() }
        guard rootConcat.count == 64 else { throw KeychainEnclaveKeyStoreError.corruptedStore }
        // Todo segredo importado nasce com o defer que o zera (o escopo é o da função): as conferências e as fábricas abaixo lançam; gravados, o persistSecret já os zerou (o `signQuantumSWSeed` original não: o `if var`
        // grava uma cópia); no ocupado ou no guard de dentro, nada os grava.
        var mldsaSeed = Data(rootConcat.prefix(32))
        defer { mldsaSeed.secureScrub() }
        var edSeed = Data(rootConcat.suffix(32))
        defer { edSeed.secureScrub() }
        let rootPub = try reconstruct {
            IdentityRootPublicKey(
                mldsa: try MLDSA65.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil).publicKey,
                ed25519: try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).publicKey)
        }
        var mldsaForSigner = Data(scrubbableCopyOf: mldsaSeed)
        defer { mldsaForSigner.secureScrub() }
        var edForSigner = Data(scrubbableCopyOf: edSeed)
        defer { edForSigner.secureScrub() }
        let root = try reconstruct { try CompositeIdentitySigning(mldsaSeed: &mldsaForSigner, edSeed: &edForSigner) }

        // 2. Operação SOFTWARE reconstruída do material importado.
        var kemCompactRaw = m.kemCompactoPriv.withUnsafeBytes { Data($0) }
        defer { kemCompactRaw.secureScrub() }
        var xwingSeed = m.kemQuantumPriv.withUnsafeBytes { Data($0) }
        defer { xwingSeed.secureScrub() }
        var signClassicRaw = m.signClassicoPriv.withUnsafeBytes { Data($0) }
        defer { signClassicRaw.secureScrub() }
        let kemCompact = try reconstruct { try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: kemCompactRaw) }
        let kemQuantum = try reconstruct { try XWingMLKEM768X25519.PrivateKey(seedRepresentation: xwingSeed, publicKey: nil) }
        let signClassic = try reconstruct { try Curve25519.Signing.PrivateKey(rawRepresentation: signClassicRaw) }

        // 3. SEP REGENERA (é o que força a época nova).
        let kemClassic = try keyFactory.makeKemClassic()
        let signQuantumPub: MLDSA65.PublicKey
        var signQuantumSWSeed: Data?
        defer { signQuantumSWSeed?.secureScrub() }
        var signQuantumHWBlob: Data?
        var kemQuantumHW: (publicKey: MLKEM768.PublicKey, blob: Data)?
        switch m.hardwareMode {
        case .software:
            var seed = m.signQuantumPriv!.withUnsafeBytes { Data($0) }   // validado no switch acima
            defer { seed.secureScrub() }   // o do `case`: a posse passa ao `signQuantumSWSeed` (com o defer da função) e o `seed` fica vazio
            let key = try reconstruct { try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil) }
            signQuantumPub = key.publicKey
            signQuantumSWSeed = seed
            seed = Data()   // posse transferida a signQuantumSWSeed
        case .hardware:
            let sq = try keyFactory.makeSignQuantumHardware()
            signQuantumPub = sq.publicKey
            signQuantumHWBlob = sq.blob
            kemQuantumHW = try keyFactory.makeKemQuantumHW()
        }

        // 4. Re-certificação: MESMA raiz, epoch+1 (a "rotação legítima por restore", §11) mais a folga (§38.2). A soma em dois
        // passos, cada um com o estouro conferido: o que não cabe no UInt32 é erro tipado, nunca trap.
        let (stepped, steppedOverflowed) = m.certEpoch.addingReportingOverflow(1)
        let (newEpoch, marginOverflowed) = stepped.addingReportingOverflow(Self.restoredEpochMargin)
        guard !steppedOverflowed, !marginOverflowed else { throw KeychainEnclaveKeyStoreError.epochExhausted }
        let ops = OperationPublicKeys(
            kemClassic: kemClassic.publicKey, kemCompact: kemCompact.publicKey,
            kemQuantum: kemQuantum.publicKey, signClassic: signClassic.publicKey,
            signQuantum: signQuantumPub, kemQuantumHW: kemQuantumHW?.publicKey)
        let (bundle, _) = try generator.assemble(root: root, fixedRoot: rootPub, opPublicKeys: ops,
                                                 name: m.name, hardwareMode: m.hardwareMode,
                                                 certEpoch: newEpoch, notAfter: notAfter)

        // Persistência inteira sob o lock do App Group (§20.4), com o guard que vale lá dentro.
        return try lock.withExclusiveLock {
            #if DEBUG
            deviceProbeSection.fire(true); defer { deviceProbeSection.fire(false) }
            #endif
            try requireNoIdentity()
            // O commit da §20.13 (`commitIdentity`). Aqui o índice vem depois das retidas (ao contrário da rotação):
            // sem identidade válida, qualquer sobra é varrida pela próxima tentativa.
            return try commitIdentity(bundle, afterCleanup: restoringData) {
                // 5. Persistência (posse única via inout — o idioma do kit).
                try persistSecret(&mldsaSeed, account: Self.rootMLDSASeedAccount)
                try persistSecret(&edSeed, account: Self.rootEdSeedAccount)
                try persistSecret(&kemCompactRaw, account: Self.kemCompactAccount)
                try persistSecret(&xwingSeed, account: Self.xwingSeedAccount)
                try persistSecret(&signClassicRaw, account: Self.signClassicAccount)
                if var seed = signQuantumSWSeed {
                    try persistSecret(&seed, account: Self.signQuantumSWAccount)
                }
                if var blob = signQuantumHWBlob {
                    try persistSecret(&blob, account: Self.signQuantumHWAccount)
                }
                var kemClassicBlob = kemClassic.blob
                try persistSecret(&kemClassicBlob, account: Self.kemClassicAccount)
                if let kqh = kemQuantumHW {
                    var blob = kqh.blob
                    try persistSecret(&blob, account: Self.kemQuantumHWAccount)
                }

                // 6. Índice: correntes do backup; as REGENERADAS entram no epoch novo; retidas re-persistidas.
                var index = RotationIndex(currentIntroducedAt: m.currentKeyEpochs, retained: [])
                index.currentIntroducedAt[RotatableKey.kemClassic.rawValue] = newEpoch
                if m.hardwareMode == .hardware {
                    index.currentIntroducedAt[RotatableKey.kemQuantumHW.rawValue] = newEpoch
                    index.currentIntroducedAt[RotatableKey.signQuantum.rawValue] = newEpoch
                }
                for r in m.retainedOldKEMKeys {
                    var material = r.material.withUnsafeBytes { Data($0) }
                    try persistSecret(&material, account: Self.retainedAccount(r.id))
                    index.retained.append(RotationIndex.Retained(
                        id: r.id, key: r.key, introducedAtEpoch: r.introducedAtEpoch, retiredAtEpoch: r.retiredAtEpoch,
                        publicKey: try Self.retainedPublicBytes(r)))
                }
                try saveRotationIndex(index)
            }
        }
    }

    /// Rotaciona as chaves SELECIONADAS (§11): KEM antiga é RETIDA (material movido p/
    /// `retained.<id>` + épocas no índice — a janela de mensagem-em-trânsito; a POLÍTICA de
    /// exclusão é do `KeyRotation`); assinatura antiga é DESCARTADA (não decifra nada — retê-la
    /// só ampliaria superfície). A raiz re-certifica o conjunto novo; o epoch SÓ SOBE (N20).
    ///
    /// DUAS FASES (§20.4): a primeira, SEM o lock, faz tudo o que pede Face ID (ler cada KEM que se aposenta e carregar a raiz)
    /// e gera as chaves novas, sem gravar nada; a segunda, SOB o lock e sem biometria, relê o bundle e o índice, confere de novo
    /// a época e grava. Assim a Face ID nunca acontece com o lock na mão, e a purga de outra operação não grava o índice no meio.
    ///
    /// ATOMICIDADE (honesto): o Keychain não tem transação — falha no MEIO da fase 2 deixa estado parcial. Pela ordem da fase 2
    /// (§20.13b item 5; a tabela de quedas da §20.13), NENHUM estado parcial expõe material nem aceita chave errada, e a época
    /// antiga continua abrindo (pela corrente até o índice final, pela retida depois); o bundle só muda no último passo. A queda
    /// entre o índice final (e) e o bundle (g) deixa o estado PARADO (§39): a assinatura recusa (`rotationIncomplete`), a retida da
    /// KEM que o bundle ainda publica fica escondida, e esta mesma rotação, do conjunto cheio, o converge (§39.4: a fase 1 retém a
    /// KEM publicada, a fase 2 confere o que a fase 1 viu e tira do índice as retidas que a nova substitui).
    @_spi(SealboxInternal) public func rotate(_ keys: Set<RotatableKey>, certEpoch newEpoch: UInt32, notAfter: UInt64,
                                              context: borrowing AuthGrant,
                                              anchoring: ([OldKeyID]) throws -> Void) throws -> KeyBundle {
        // Fase 1 — sem o lock: as leituras com Face ID e a geração; nada é gravado.
        let before = try loadBundle()
        try Self.requireNextEpoch(newEpoch, after: before.certEpoch)
        let beforeIndex = try loadRotationIndex()
        var plan = try planRotation(
            keys, bundle: before, index: beforeIndex,
            unpublished: RotationPublication.unpublishedKeys(currentIntroducedAt: beforeIndex.currentIntroducedAt, certEpoch: before.certEpoch),
            context: context)
        defer { for i in plan.indices { plan[i].scrub() } }
        let certifier = try identityCertifier(context: context)

        // Fase 2 — sob o lock, sem biometria: relê, confere de novo e grava na ordem dos leitores sem lock (abaixo).
        return try lock.withExclusiveLock {
            #if DEBUG
            let hold = debugPhaseTwoHold.current
            if hold.seconds > 0 {   // a sonda da §20: segura o lock para o cruzamento com outro leitor do lock ser provocado à mão
                hold.onHold?()
                Thread.sleep(forTimeInterval: hold.seconds)
            }
            #endif
            let bundle = try loadBundle()
            try Self.requireNextEpoch(newEpoch, after: bundle.certEpoch)
            var index = try loadRotationIndex()
            // §39.4, antes de qualquer gravação: (1) a bandeira DESTA cópia; (2) o plano cobre toda chave dela; (3) o que a fase 1 viu
            // de cada KEM bate com a cópia relida, nos dois sentidos — senão outro rotador mexeu no estado entre as fases.
            let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: index.currentIntroducedAt, certEpoch: bundle.certEpoch)
            guard unpublished.isSubset(of: Set(plan.map(\.key.rawValue))) else {
                throw KeychainEnclaveKeyStoreError.rotationIncomplete
            }
            var hiddenSources: [RotatableKey: RotationIndex.Retained] = [:]   // a escondida que a retida nova copia (4)
            for step in plan {
                switch step.seen {
                case nil:
                    continue
                case .published?:
                    guard !unpublished.contains(step.key.rawValue) else { throw KeychainEnclaveKeyStoreError.epochNotMonotonic(newEpoch) }
                case .hidden(let id)?:
                    guard unpublished.contains(step.key.rawValue),
                          let entry = index.retained.first(where: { $0.id == id }),
                          RotationPublication.isHidden(key: entry.key, retiredAtEpoch: entry.retiredAtEpoch,
                                                       unpublished: unpublished, certEpoch: bundle.certEpoch) else {
                        throw KeychainEnclaveKeyStoreError.epochNotMonotonic(newEpoch)
                    }
                    hiddenSources[step.key] = entry
                }
            }
            var ops = (kemClassic: bundle.kemClassic, kemCompact: bundle.kemCompact,
                       kemQuantum: bundle.kemQuantum, signClassic: bundle.signClassic,
                       signQuantum: bundle.signQuantum, kemQuantumHW: bundle.kemQuantumHW)
            for step in plan {
                switch step.publicKey {
                case .kemClassic(let k): ops.kemClassic = k
                case .kemCompact(let k): ops.kemCompact = k
                case .kemQuantum(let k): ops.kemQuantum = k
                case .signClassic(let k): ops.signClassic = k
                case .signQuantum(let k): ops.signQuantum = k
                case .kemQuantumHW(let k): ops.kemQuantumHW = k
                }
            }
            // O bundle novo é montado (e assinado) antes de qualquer gravação: uma falha aqui não deixa nada.
            let publicKeys = OperationPublicKeys(
                kemClassic: ops.kemClassic, kemCompact: ops.kemCompact, kemQuantum: ops.kemQuantum,
                signClassic: ops.signClassic, signQuantum: ops.signQuantum, kemQuantumHW: ops.kemQuantumHW)
            let (newBundle, _) = try generator.assemble(
                root: certifier, fixedRoot: bundle.identityRoot, opPublicKeys: publicKeys,
                name: bundle.name, hardwareMode: bundle.hardwareMode, certEpoch: newEpoch, notAfter: notAfter)

            // Sobras de uma rotação que caiu no meio (§20.14 item 4): varridas antes, sob o mesmo lock.
            if sweep(&index) { try saveRotationIndex(index) }

            // A ordem da fase 2 (§20.13, §20.13b item 1, §20.14 item 3), pensada para os leitores sem lock (a decifração por época,
            // a assinatura, o export, a purga de outra operação): (a) as entradas das retidas e as contas novas; (b) as âncoras,
            // pelo `anchoring`; (c) o índice com as entradas e as contas novas em `orphans`; (d) os itens `retained.*` e os das
            // contas novas; (e) o índice final — o commit: o ponteiro vira para as contas novas e as de antes vão para `orphans`;
            // (g) o bundle; (h) a varredura. Nenhuma conta é apagada antes do commit: a corrente de uma chave nunca fica sem item.
            for i in plan.indices where plan[i].retiring != nil {
                // (4) na convergência, a retida nova toma a janela e a pública da escondida que a fase 1 leu: é a KEM que o bundle publica
                let hidden = hiddenSources[plan[i].key]
                let publicKey: Data? = if let hidden { hidden.publicKey } else { Self.kemPublicBytes(plan[i].key, of: bundle) }
                plan[i].retainedID = try registerRetainedKEM(plan[i].key, retiredAt: newEpoch, introducedAt: hidden?.introducedAtEpoch,
                                                             publicKey: publicKey, index: &index)
            }
            index.orphans.append(contentsOf: plan.map(\.account))
            let retainedIDs = plan.compactMap(\.retainedID)
            if !retainedIDs.isEmpty { try anchoring(retainedIDs) }
            try saveRotationIndex(index)   // (c) em toda rotação: sem ele, uma queda em (d) deixaria item sem dono
            for i in plan.indices {
                if let id = plan[i].retainedID { try persistRetainedKEM(id: id, material: &plan[i].retiring!) }
                try persistSecret(&plan[i].secret, account: plan[i].account)
            }
            for step in plan {
                let previous = currentAccount(for: step.key, index: index, hardwareMode: bundle.hardwareMode)
                index.currentAccounts[step.key.rawValue] = step.account
                index.currentIntroducedAt[step.key.rawValue] = newEpoch
                index.orphans.removeAll { $0 == step.account }
                index.orphans.append(previous)
                // §39.4, em toda rotação: as outras retidas da mesma chave e da mesma época (a escondida que a nova substitui, a entrada
                // sem item de uma queda entre (c) e (d)) saem do índice, e as contas vão a `orphans`. A decisão sai do índice, sem ler segredo.
                if let newID = step.retainedID {
                    let replaced = index.retained.filter { $0.key == step.key && $0.retiredAtEpoch == newEpoch && $0.id != newID }.map(\.id)
                    index.retained.removeAll { replaced.contains($0.id) }
                    index.orphans.append(contentsOf: replaced.map(Self.retainedAccount))
                }
            }
            try saveRotationIndex(index)   // (e) o commit
            try updatePublic(serializer.canonicalData(newBundle), account: Self.bundleAccount)
            // (h) melhor esforço: a rotação já está gravada; o que não sair fica em `orphans` para a próxima varredura
            if sweep(&index) { try? saveRotationIndex(index) }
            return newBundle
        }
    }

    /// Apaga as contas de `orphans` (ausente não é erro) e tira do índice em memória as que saíram; devolve se mudou. Só com o
    /// lock na mão (§20.14 item 4). Uma remoção que falha fica na lista.
    private func sweep(_ index: inout RotationIndex) -> Bool {
        guard !index.orphans.isEmpty else { return false }
        let before = index.orphans
        index.orphans = before.filter { account in (try? deleteItem(account)) == nil }
        return index.orphans != before
    }

    /// A varredura avulsa (§20.14 item 4): a purga do `startSession` a chama. Lê o índice sem lock (público) e só pega o lock se
    /// houver o que apagar.
    @_spi(SealboxInternal) public func sweepOrphans() throws {
        guard !(try loadRotationIndex().orphans.isEmpty) else { return }
        try lock.withExclusiveLock {
            var index = try loadRotationIndex()
            if sweep(&index) { try saveRotationIndex(index) }
        }
    }

    /// As chaves KEM estáticas vivas de um modo (§19.18.2). A corrente entra se a janela dela não é vazia (introdução ≤ época do
    /// bundle), com a pública do bundle; na rotação parada entre o commit e o bundle (§20.14) ela ainda não é viva, e a chave
    /// publicada é a retida. As retidas do modo entram com a pública do índice; a gravada antes da §19.18, sem ela, não entra.
    @_spi(SealboxInternal) public func chavesVivas(modo: CryptoMode) throws -> [ChaveViva] {
        let bundle = try loadBundle()
        let index = try loadRotationIndex()
        let key = Self.kemKind(for: modo)
        func viva(_ publica: Data, _ introduzidaEm: UInt32) -> ChaveViva {
            ChaveViva(modo: modo, publica: publica, idChave: SessionDerivation.keyID(mode: modo, publicKey: publica),
                      introduzidaEm: introduzidaEm)
        }
        var out: [ChaveViva] = []
        let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: index.currentIntroducedAt, certEpoch: bundle.certEpoch)
        if let intro = index.currentIntroducedAt[key.rawValue], !unpublished.contains(key.rawValue) {
            out.append(viva(bundle.kemPublicKey(mode: modo).rawRepresentation, intro))
        }
        for r in index.retained where r.key == key {
            if let publica = r.publicKey { out.append(viva(publica, r.introducedAtEpoch)) }
        }
        return out
    }

    /// A pública de uma KEM do bundle nos bytes canônicos do §8 (§19.18.2); `nil` para a chave que não é KEM.
    private static func kemPublicBytes(_ key: RotatableKey, of bundle: KeyBundle) -> Data? {
        switch key {
        case .kemClassic: bundle.kemPublicKey(mode: .classic).rawRepresentation
        case .kemCompact: bundle.kemPublicKey(mode: .compact).rawRepresentation
        case .kemQuantum: bundle.kemPublicKey(mode: .quantum).rawRepresentation
        case .kemQuantumHW: bundle.kemQuantumHW.map { PublicKey.mlkem768($0).rawRepresentation }
        case .signClassic, .signQuantum: nil
        }
    }

    /// A pública de uma retida importada no restore, tirada do material (só as de software viajam no backup, §11).
    /// `buffers` é injetável só para o teste (`TestOwnedBuffers.make`) medir a zeragem da cópia da privada (TASK-35, AT28-01).
    static func retainedPublicBytes(_ r: ExportableRetainedKEMKey,
                                    buffers: (Int) -> Data = { Data(count: $0) }) throws -> Data? {
        try r.material.withUnsafeBytes { raw -> Data? in
            var bytes = buffers(raw.count)
            bytes.withUnsafeMutableBytes { dst in
                if let src = raw.baseAddress, let dstBase = dst.baseAddress, !raw.isEmpty {
                    dstBase.copyMemory(from: src, byteCount: raw.count)
                }
            }
            defer { bytes.secureScrub() }   // TASK-35 (AT28-01): a cópia da privada sai zerada em todo caminho, inclusive quando a reconstrução lança
            switch r.key {
            case .kemCompact:
                return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes).publicKey.rawRepresentation
            case .kemQuantum:
                return try XWingMLKEM768X25519.PrivateKey(seedRepresentation: bytes, publicKey: nil).publicKey.rawRepresentation
            default:
                return nil
            }
        }
    }

    /// A época sobe de UM em um (§20.13b item 6): a releitura do bundle no export só é segura com isso, e o único chamador de
    /// produção (`KeyRotation.rotate`) já passa `currentCertEpoch() + 1`. Um salto é erro, não uma prova quebrada em silêncio.
    private static func requireNextEpoch(_ newEpoch: UInt32, after current: UInt32) throws {
        guard newEpoch > current, newEpoch - current == 1 else {
            throw KeychainEnclaveKeyStoreError.epochNotMonotonic(newEpoch)
        }
    }

    /// A pública nova de uma chave rotacionada, no tipo do seu campo no bundle.
    enum RotatedPublicKey {
        case kemClassic(P256.KeyAgreement.PublicKey)
        case kemCompact(Curve25519.KeyAgreement.PublicKey)
        case kemQuantum(XWingMLKEM768X25519.PublicKey)
        case signClassic(Curve25519.Signing.PublicKey)
        case signQuantum(MLDSA65.PublicKey)
        case kemQuantumHW(MLKEM768.PublicKey)
    }

    /// O plano de uma chave na fase 1: o material que se aposenta (só KEM), o segredo novo e a pública nova. Guarda segredos:
    /// é zerado em todo caminho (o `persistSecret` zera o que grava; o `scrub` zera o resto).
    struct RotationStep {
        let key: RotatableKey
        let account: String
        var retiring: Data?
        var secret: Data
        let publicKey: RotatedPublicKey
        /// O id da retida, dado pelo registro no índice (§20.13) e usado ao gravar o item; `nil` nas chaves de assinatura.
        var retainedID: OldKeyID? = nil
        /// O que a fase 1 viu da KEM (§39.4), que a fase 2 confere contra o índice relido; `nil` nas chaves de assinatura.
        var seen: Seen? = nil

        enum Seen {
            case published              // a KEM não está na bandeira: o material saiu da conta do ponteiro
            case hidden(OldKeyID)       // está: o material saiu desta retida escondida
        }

        mutating func scrub() {
            retiring?.secureScrub()
            secret.secureScrub()
        }
    }

    /// A fase 1 da rotação (§20.4): lê o material de cada KEM que se aposenta (a Face ID, pelo `context`) e gera as chaves novas,
    /// na ordem estável de hoje. Nada é gravado. `unpublished` é a bandeira da §39 (as chaves cujo ponteiro o bundle não publica).
    private func planRotation(_ keys: Set<RotatableKey>, bundle: KeyBundle, index: RotationIndex, unpublished: Set<String>,
                              context: borrowing AuthGrant) throws -> [RotationStep] {
        var plan: [RotationStep] = []
        // a KEM que se aposenta é lida da conta que o índice aponta; a nova vai para uma conta que nunca existiu (§20.14). Na
        // bandeira (§39.4) o ponteiro não é a KEM publicada: é a da primeira retida escondida que cobre a época publicada e cujo
        // item se lê (o ausente, `noIdentity`, passa à seguinte; qualquer outro erro sobe). Sem nenhuma, a rotação não começa.
        // TASK-134: as funções locais recebem o passe por parâmetro (capturá-lo numa função local derruba o compilador).
        func retiringMaterial(_ key: RotatableKey, context: borrowing AuthGrant) throws -> (material: Data, seen: RotationStep.Seen) {
            guard unpublished.contains(key.rawValue) else {
                return (try readRetiringKEM(account: currentAccount(for: key, index: index, hardwareMode: bundle.hardwareMode),
                                            context: context), .published)
            }
            for r in index.retained where r.key == key && r.introducedAtEpoch <= bundle.certEpoch
                && RotationPublication.isHidden(key: r.key, retiredAtEpoch: r.retiredAtEpoch, unpublished: unpublished,
                                                certEpoch: bundle.certEpoch) {
                do {
                    return (try readRetiringKEM(account: Self.retainedAccount(r.id), context: context), .hidden(r.id))
                } catch KeychainEnclaveKeyStoreError.noIdentity {
                    continue
                }
            }
            throw KeychainEnclaveKeyStoreError.rotationIncomplete
        }
        func fresh(_ key: RotatableKey) -> String {
            "\(Self.fixedAccount(for: key, hardwareMode: bundle.hardwareMode)).\(UUID().uuidString)"
        }
        // TASK-116 (AT8-04): a KEM que se aposenta é lida ANTES de a chave nova sair; se a geração da nova lança, o material lido ainda não
        // está no `plan`, e o `catch` de baixo não o veria — zera-se aqui, nesse caminho (no outro, ele vai ao passo, que o `plan` zera).
        func step(retiring key: RotatableKey, context: borrowing AuthGrant,
                  _ make: (Data, RotationStep.Seen) throws -> RotationStep) throws -> RotationStep {
            var read = try retiringMaterial(key, context: context)
            do { return try make(read.material, read.seen) } catch { read.material.secureScrub(); throw error }
        }
        do {
            for key in keys.sorted(by: { $0.rawValue < $1.rawValue }) {   // Set → ordem estável
                switch key {
                case .kemClassic:
                    plan.append(try step(retiring: .kemClassic, context: context) { retiring, seen in
                        let new = try keyFactory.makeKemClassic()
                        return RotationStep(key: key, account: fresh(key), retiring: retiring, secret: new.blob,
                                            publicKey: .kemClassic(new.publicKey), seen: seen)
                    })
                case .kemCompact:
                    let (retiring, seen) = try retiringMaterial(.kemCompact, context: context)
                    let k = Curve25519.KeyAgreement.PrivateKey()
                    plan.append(RotationStep(key: key, account: fresh(key), retiring: retiring,
                                             secret: Data(scrubbableCopyOf: k.rawRepresentation),   // aliasing 8a — buffer próprio
                                             publicKey: .kemCompact(k.publicKey), seen: seen))
                case .kemQuantum:
                    plan.append(try step(retiring: .kemQuantum, context: context) { retiring, seen in
                        let k = try XWingMLKEM768X25519.PrivateKey()
                        return RotationStep(key: key, account: fresh(key), retiring: retiring,
                                            secret: k.seedRepresentation,   // COPIA (medido 10/06)
                                            publicKey: .kemQuantum(k.publicKey), seen: seen)
                    })
                case .signClassic:
                    let k = Curve25519.Signing.PrivateKey()
                    plan.append(RotationStep(key: key, account: fresh(key), retiring: nil,
                                             secret: Data(scrubbableCopyOf: k.rawRepresentation),
                                             publicKey: .signClassic(k.publicKey)))
                case .signQuantum:
                    switch bundle.hardwareMode {
                    case .software:
                        let k = try MLDSA65.PrivateKey()
                        plan.append(RotationStep(key: key, account: fresh(key), retiring: nil,
                                                 secret: k.seedRepresentation, publicKey: .signQuantum(k.publicKey)))
                    case .hardware:
                        let new = try keyFactory.makeSignQuantumHardware()
                        plan.append(RotationStep(key: key, account: fresh(key), retiring: nil,
                                                 secret: new.blob, publicKey: .signQuantum(new.publicKey)))
                    }
                case .kemQuantumHW:
                    guard bundle.hardwareMode == .hardware else {
                        throw KeychainEnclaveKeyStoreError.keyNotInBundle(.kemQuantumHW)
                    }
                    plan.append(try step(retiring: .kemQuantumHW, context: context) { retiring, seen in
                        let new = try keyFactory.makeKemQuantumHW()
                        return RotationStep(key: key, account: fresh(key), retiring: retiring, secret: new.blob,
                                            publicKey: .kemQuantumHW(new.publicKey), seen: seen)
                    })
                }
            }
        } catch {
            for i in plan.indices { plan[i].scrub() }
            throw error
        }
        return plan
    }

    /// Re-assina o conjunto VIGENTE com `notAfter` novo, MESMO certEpoch (§11/N23 —
    /// reissue-sem-epoch: renovar validade não é rotação; o anti-rollback fica intacto).
    /// Duas fases (§20.4): sem o lock, lê o índice (só para abortar: um índice ilegível falha aqui, antes da Face ID), lê o bundle
    /// de agora (o "antes") e carrega a raiz (Face ID, com o `context` do ato); sob o lock, relê o bundle, confere que época e chaves
    /// de operação são as do "antes" (senão `bundleChanged`, e nada é gravado), relê o índice e grava o `renewedAt` — só se o
    /// `notAfter` novo é maior que o do bundle — ANTES do bundle (§32.2 passo 3: uma queda entre os dois deixa o instante sem
    /// renovação, inofensivo). O índice muda só o `renewedAt`: o resto dele (a bandeira da §39 inclusive) fica como está.
    @_spi(SealboxInternal) public func reissueCertificate(notAfter: UInt64, context: borrowing AuthGrant, renewedAt: UInt64) throws -> Data {
        let before = try loadBundle()
        _ = try loadRotationIndex()
        let certifier = try identityCertifier(context: context)
        return try lock.withExclusiveLock {
            let bundle = try loadBundle()
            guard bundle.certEpoch == before.certEpoch,
                  serializer.operationKeys(bundle) == serializer.operationKeys(before) else {
                throw KeychainEnclaveKeyStoreError.bundleChanged
            }
            if notAfter > bundle.notAfter {
                var index = try loadRotationIndex()
                index.renewedAt = renewedAt
                try saveRotationIndex(index)
            }
            let ops = OperationPublicKeys(
                kemClassic: bundle.kemClassic, kemCompact: bundle.kemCompact, kemQuantum: bundle.kemQuantum,
                signClassic: bundle.signClassic, signQuantum: bundle.signQuantum, kemQuantumHW: bundle.kemQuantumHW)
            let (newBundle, cert) = try generator.assemble(
                root: certifier, fixedRoot: bundle.identityRoot, opPublicKeys: ops,
                name: bundle.name, hardwareMode: bundle.hardwareMode,
                certEpoch: bundle.certEpoch, notAfter: notAfter)
            try updatePublic(serializer.canonicalData(newBundle), account: Self.bundleAccount)
            return cert
        }
    }

    /// §32.2 passo 3: o instante da última renovação do certificado de operação (`nil` antes da primeira). Item público do índice.
    @_spi(SealboxInternal) public func renewedAt() throws -> Date? {
        try loadRotationIndex().renewedAt.map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    @_spi(SealboxInternal) public func hpkeOpen(forMode mode: CryptoMode, atEpoch epoch: UInt32, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        try readResolved({
            [try kemAccount(for: Self.kemKind(for: mode), atEpoch: epoch, bundle: try loadBundle(), index: try loadRotationIndex())]
        }) {
            try kemOpen(forMode: mode, account: $0[0], request, context: context)
        }
    }

    /// §28.1c — o guard de dentro da criação e do restore, estrito (EMENDA à §20.13 item 2): sucesso = a identidade existe;
    /// `errSecItemNotFound`, e só ele, = sem identidade (o commit limpa e cria); qualquer outro status falha fechado, sem limpar nem
    /// criar — com um `errSecInteractionNotAllowed`, o commit apagaria o serviço da identidade e os arquivos dela. A consulta de
    /// existência passa pelo dono único da forma (`publicQuery`, com o return key que o aparelho exige, `c78b6d8`).
    private func requireNoIdentity() throws {
        switch identityBundleStatus() {
        case errSecSuccess: throw KeychainEnclaveKeyStoreError.identityExists
        case errSecItemNotFound: return
        case let status: throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
    }

    /// O status cru da consulta de existência do bundle (só atributos), a da guarda estrita: um dono só, para a sonda do G58-3 (TASK-112, só DEBUG)
    /// ler exatamente a consulta que a guarda faz.
    private func identityBundleStatus() -> OSStatus {
        itemStore.copyMatching(publicQuery(Self.bundleAccount, returnData: false), under: .absent).status
    }

    /// O commit da criação e do restore (§20.13, item 2), sob o lock e depois do guard estrito (`requireNoIdentity`): sem bundle,
    /// tudo no serviço é sobra de uma tentativa que não terminou (o serviço é só da identidade) — apagado antes de `afterCleanup` e
    /// de `persist` e no erro; o bundle, o marco de commit, é gravado por último. A falha não deixa nada, e a nova tentativa começa
    /// limpa. Ordem: a limpeza dos órfãos do contêiner (§28.1c: a decisão de apagar sai do guard, sob o lock que protege o que ela
    /// apaga) e do serviço da identidade; `afterCleanup`, que o restore usa para gravar os dados dele (§38.1); os segredos e o índice;
    /// o bundle. O `catch` limpa os dois de novo, no melhor esforço: o que `afterCleanup` gravou nos arquivos sai junto.
    private func commitIdentity(_ bundle: KeyBundle, afterCleanup: () throws -> Void, _ persist: () throws -> Void) throws -> KeyBundle {
        try orphans.deleteAll()
        try wipeIdentity()
        do {
            try afterCleanup()
            try persist()
            try upsertPublic(serializer.canonicalData(bundle), account: Self.bundleAccount)
            return bundle
        } catch {
            try? wipeIdentity()
            try? orphans.deleteAll()
            throw error
        }
    }

    /// wipe F5.9: o service INTEIRO da identidade — bundle, privadas, retained.* (por prefixo,
    /// de graça) e o rotation.index. Falha-aberta apenas em ausência (já-virgem = sucesso).
    @_spi(SealboxInternal) public func wipeIdentity() throws {
        let status = itemStore.delete(SecretItemAttributes.serviceQuery(service: Self.service))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
    }

    /// §58 — a recolha do que uma criação ou um restore que não terminou deixou no serviço da identidade (o A1). Sem o bundle, o marco
    /// de commit (§20.13 item 2), tudo no serviço é sobra. O portão barato, sem o lock: com o bundle, nada a recolher, e o lock não é
    /// pego (o caso de toda abertura). Sob o lock, a guarda estrita decide de novo: o bundle gravado entre as duas consultas fica; só o
    /// `errSecItemNotFound` segue adiante; outro status (o aparelho trancado) falha fechado, sem apagar. Antes de `wipeIdentity()`,
    /// `canWipe()` permite ao chamador exigir que a prova de resíduo (`rotation.index`) esteja ausente (RF-F2-01 / B-06).
    @_spi(SealboxInternal) public func sweepUncommittedIdentity(canWipe: () -> Bool = { true }) throws {
        if case (errSecSuccess, _) = itemStore.copyMatching(publicQuery(Self.bundleAccount, returnData: false), under: .absent) { return }
        try lock.withExclusiveLock {
            do { try requireNoIdentity() } catch KeychainEnclaveKeyStoreError.identityExists { return }
            guard canWipe() else { return }
            try wipeIdentity()
        }
    }

    /// As retidas ANTIGAS (§39.3): a escondida — a KEM que o bundle ainda publica, de uma rotação parada entre o índice e o bundle — não
    /// entra, e com isso some do "Excluir agora", da purga por prazo e do triturador. O índice e depois o bundle, como na assinatura
    /// (§39.0); sem retida no índice, o bundle nem é lido (a maior parte das decifras não paga a leitura).
    @_spi(SealboxInternal) public func retainedOldKEMKeys() throws -> [RetainedKEMKey] {
        let index = try loadRotationIndex()
        guard !index.retained.isEmpty else { return [] }
        let certEpoch = try loadBundle().certEpoch
        let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: index.currentIntroducedAt, certEpoch: certEpoch)
        return index.retained
            .filter { !RotationPublication.isHidden(key: $0.key, retiredAtEpoch: $0.retiredAtEpoch, unpublished: unpublished, certEpoch: certEpoch) }
            .map {
                RetainedKEMKey(id: $0.id, key: $0.key,
                               introducedAtEpoch: $0.introducedAtEpoch, retiredAtEpoch: $0.retiredAtEpoch)
            }
    }

    /// O índice CRU das retidas (R26-K1): a escondida (§39.3) entra, e o bundle nem é lido.
    @_spi(SealboxInternal) public func allRetainedKEMKeyIDs() throws -> [OldKeyID] {
        try loadRotationIndex().retained.map(\.id)
    }

    /// Ler o índice, apagar a retida e gravar o índice numa seção crítica só (§20.4): sem o lock, uma rotação de outra operação
    /// gravando o índice ao mesmo tempo deixaria a retida nova fora dele, e nenhuma purga a apagaria. A retida escondida (§39.3) não
    /// se apaga: o id dela não aparece em lista nenhuma, mas a API o aceitaria — `rotationIncomplete`.
    @_spi(SealboxInternal) public func deleteOldKEMKey(_ id: OldKeyID) throws {
        try deleteOldKEMKey(id, afterBurn: {})
    }

    /// AT93-01 (TASK-35, molde `VaultStore` C2b-2): dispara `afterBurn` logo após o `deleteItem`, antes de `saveRotationIndex`, para que uma falha
    /// ao gravar o índice depois do burn ainda dispare o re-selo do backup automático (§27.2) e o acerto da tabela de sessão.
    @_spi(SealboxInternal) public func deleteOldKEMKey(_ id: OldKeyID, afterBurn: () -> Void) throws {
        try lock.withExclusiveLock {
            var index = try loadRotationIndex()
            guard let i = index.retained.firstIndex(where: { $0.id == id }) else {
                throw KeychainEnclaveKeyStoreError.unknownRetainedKey(id)
            }
            let certEpoch = try loadBundle().certEpoch
            let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: index.currentIntroducedAt, certEpoch: certEpoch)
            guard !RotationPublication.isHidden(key: index.retained[i].key, retiredAtEpoch: index.retained[i].retiredAtEpoch,
                                                unpublished: unpublished, certEpoch: certEpoch) else {
                throw KeychainEnclaveKeyStoreError.rotationIncomplete
            }
            try deleteItem(Self.retainedAccount(id))   // o BURN (N24b): o material morre primeiro
            afterBurn()   // AT93-01: o material já morreu — o chamador avisa o backup mesmo que o índice falhe
            index.retained.remove(at: i)
            try saveRotationIndex(index)
        }
    }

    /// §22.14.4 (o lance 4): a conferência de que o índice não decodifica roda DENTRO do lock, onde o `deleteOldKEMKey` o leria: o
    /// método só age no estado que ele trata. Sem o índice nada separa a escondida (§39.3) das outras; quem passa os ids (a purga, pelas
    /// âncoras vencidas) decide. O lock ocupado é a recusa, e nada sai.
    @_spi(SealboxInternal) public func burnRetainedWhileIndexUnreadable(_ ids: [OldKeyID]) -> (burned: [OldKeyID], refused: Error?) {
        do {
            return try lock.withExclusiveLock {
                do { _ = try loadRotationIndex(); return ([], nil) }
                catch KeychainEnclaveKeyStoreError.corruptedStore {}
                catch { return ([], nil) }
                var burned: [OldKeyID] = []
                var refused: Error?
                for id in ids {
                    do { try deleteItem(Self.retainedAccount(id)); burned.append(id) }
                    catch { refused = refused ?? error }
                }
                return (burned, refused)
            }
        } catch {
            return ([], error)
        }
    }

    /// Fase 1 da retenção (§20.4): lê o material KEM que se aposenta — o CORRENTE ou, na bandeira (§39.4), o da retida escondida (`retainedAccount`) — a leitura que pede Face ID, fora do lock.
    private func readRetiringKEM(account: String, context: borrowing AuthGrant) throws -> Data {
        try readSecret(account, context: context)
    }

    /// Fase 2 da retenção (§20.4, §20.13), sob o lock: acrescenta a entrada da retida (id novo, épocas) ao índice em memória —
    /// abre a janela §11 (mensagem cifrada pro epoch antigo ainda decifra, até o burn do `KeyRotation`). O índice é gravado antes
    /// do item (`persistRetainedKEM`), para retida fora do índice não existir. `introducedAt` `nil` é a introdução do ponteiro de hoje;
    /// a convergência da rotação parada passa a da escondida que a retida nova refaz (§39.4).
    private func registerRetainedKEM(_ key: RotatableKey, retiredAt: UInt32, introducedAt: UInt32?, publicKey: Data?,
                                     index: inout RotationIndex) throws -> OldKeyID {
        guard let introducedAt = introducedAt ?? index.currentIntroducedAt[key.rawValue] else {
            throw KeychainEnclaveKeyStoreError.corruptedStore   // o índice nasce completo
        }
        let id = OldKeyID()
        index.retained.append(RotationIndex.Retained(
            id: id, key: key, introducedAtEpoch: introducedAt, retiredAtEpoch: retiredAt, publicKey: publicKey))
        return id
    }

    /// Grava o material lido da KEM que se aposenta em `retained.<id>`, DEPOIS de o índice já ter a entrada (§20.13). Zera o
    /// material (o `persistSecret`).
    private func persistRetainedKEM(id: OldKeyID, material: inout Data) throws {
        try persistSecret(&material, account: Self.retainedAccount(id))
    }
}

#if DEBUG
/// A SONDA da §20 (24/09/2026) — só em DEBUG, sem log nenhum: o que o teste no aparelho precisa ler e provocar. A contagem das
/// retidas no Keychain × no índice (uma órfã aparece como diferença) e a espera que segura o lock na fase 2 da rotação.
extension KeychainEnclaveKeyStore {
    @_spi(SealboxInternal) public struct DebugRetainedCounts: Equatable, Sendable {
        public let keychain: Int   // retidas no Keychain
        public let indexed: Int    // retidas no índice
        public let orphans: Int    // contas listadas em `orphans` (§20.14), à espera da varredura
        public let unowned: Int    // itens `op.*`/`retained.*` que nenhum ponteiro alcança e que não estão em `orphans`: a sobra de verdade
        public init(keychain: Int, indexed: Int, orphans: Int, unowned: Int) {
            self.keychain = keychain; self.indexed = indexed; self.orphans = orphans; self.unowned = unowned
        }
    }

    /// Só lê: nada é apagado. Lista o Keychain, e por isso PEDE Face ID no aparelho (medido 24/09): só o botão da sonda a chama.
    @_spi(SealboxInternal) public func debugRetainedCounts() throws -> DebugRetainedCounts {
        let listed = try accountsInKeychain()
        let snapshot = try accountsSnapshot()
        let owned = Set(snapshot.current.values).union(snapshot.retained).union(snapshot.orphans)
        let candidates = listed.filter { $0.hasPrefix("op.") || $0.hasPrefix("retained.") }
        return DebugRetainedCounts(keychain: listed.filter { $0.hasPrefix("retained.") }.count, indexed: snapshot.retained.count,
                                   orphans: snapshot.orphans.count, unowned: candidates.filter { !owned.contains($0) }.count)
    }

    /// As contas do serviço presentes no Keychain, listadas por atributos. PEDE Face ID (as retidas são protegidas por
    /// biometria; medido 24/09) — só a sonda a usa, em DEBUG; a produção não lista o Keychain (§20.13).
    fileprivate func accountsInKeychain() throws -> [String] {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: Self.service,
                                    kSecMatchLimit as String: kSecMatchLimitAll,
                                    kSecReturnAttributes as String: true]
        let (status, result) = itemStore.copyMatching(query, under: .absent)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let found = result.attributeList() else {
            throw KeychainEnclaveKeyStoreError.persistenceFailed(status)
        }
        return found.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// TASK-112, a sonda do G58-3 (card 23): o status CRU da consulta de existência do bundle que a guarda estrita `requireNoIdentity` faz — a MESMA
    /// função (`identityBundleStatus`), sem o lock e sem o `switch` da guarda. Só consulta: nada se grava nem se apaga.
    @_spi(SealboxInternal) public func deviceProbeIdentityBundleStatus() -> OSStatus {
        identityBundleStatus()
    }

    /// A espera da fase 2 da rotação (0 = produção) e o que roda no começo dela, com o lock na mão (o teste confere que é sob
    /// o lock). Sob lock próprio: a tela da sonda liga na main, a rotação lê na thread dela.
    @_spi(SealboxInternal) public final class DebugPhaseTwoHold: @unchecked Sendable {
        private let lock = NSLock()
        private var seconds: TimeInterval = 0
        private var onHold: (() -> Void)?
        public init() {}
        public func set(_ seconds: TimeInterval, onHold: (() -> Void)? = nil) {
            lock.lock(); defer { lock.unlock() }
            self.seconds = seconds
            self.onHold = onHold
        }
        public var current: (seconds: TimeInterval, onHold: (() -> Void)?) {
            lock.lock(); defer { lock.unlock() }
            return (seconds, onHold)
        }
    }

    /// A sonda de aparelho, v3 (P2): quem quer saber quando a seção crítica da criação e do restore (o `lock.withExclusiveLock` seguido de
    /// `requireNoIdentity`) começa e termina. Sob lock próprio: a tela da sonda liga na main, a seção roda na thread de quem cria ou restaura.
    /// O observador roda DENTRO da seção, com o lock do App Group na mão: ele só anota o instante.
    @_spi(SealboxInternal) public final class DeviceProbeSectionObserver: @unchecked Sendable {
        private let lock = NSLock()
        private var observer: ((Bool) -> Void)?
        public init() {}
        public func set(_ observer: ((Bool) -> Void)?) {
            lock.lock(); defer { lock.unlock() }
            self.observer = observer
        }
        public func fire(_ entering: Bool) {
            lock.lock(); let current = observer; lock.unlock()
            current?(entering)
        }
    }
}
#endif
