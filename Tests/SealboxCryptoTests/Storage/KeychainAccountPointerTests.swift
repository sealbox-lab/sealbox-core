import Testing
import Foundation
import Security
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §20.14 — a troca das correntes sem janela: a corrente nova numa conta nova, o ponteiro no índice (o commit) e as contas sem
/// dono listadas (`orphans`) para a varredura. Invariantes: I1 a corrente de cada chave tem item; I2 todo item `op.*`/`retained.*`
/// é alcançável ou está em `orphans`; I3 nenhuma conta alcançável está em `orphans`.
@Suite("KeychainEnclaveKeyStore — a corrente nova ao lado e o ponteiro no índice (§20.14)")
struct KeychainAccountPointerTests {
    typealias Observing = KeychainIndexLockTests.ObservingItemStore
    private static let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly

    private func make(_ mode: HardwareMode = .software) throws -> (keyStore: KeychainEnclaveKeyStore, items: Observing) {
        let lock = InMemoryAppGroupFileSystem()
        let items = Observing(lock: lock)
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: mode)
        return (keyStore, items)
    }

    /// Os três invariantes, contra os itens presentes no dublê. Devolve a lista das violações (vazia = ok).
    private func violations(_ keyStore: KeychainEnclaveKeyStore, _ items: Observing) throws -> [String] {
        let s = try keyStore.accountsSnapshot()
        let reachable = Set(s.current.values).union(s.retained)
        var out: [String] = []
        for (key, account) in s.current where !items.present.contains(account) { out.append("I1 \(key): \(account) sem item") }
        for account in items.present where account.hasPrefix("op.") || account.hasPrefix("retained.") {
            if !reachable.contains(account) && !s.orphans.contains(account) { out.append("I2 \(account) sem dono") }
        }
        for account in s.orphans where reachable.contains(account) { out.append("I3 \(account) alcançável e em orphans") }
        return out
    }

    /// A pessoa ainda consegue abrir a época antiga e exportar, e assinar — salvo no estado parado (§39.2), em que a assinatura RECUSA.
    private func stillWorks(_ keyStore: KeychainEnclaveKeyStore, sealedToEpoch1 sealed: (enc: Data, ct: Data),
                            signingRefused: Bool) throws {
        if signingRefused {
            #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete) { _ = try keyStore.messageSigningOperations(forMode: .compact) }
        } else {
            _ = try keyStore.messageSigningOperations(forMode: .compact).sign(Data("tbs".utf8))
        }
        let dec = try keyStore.hpkeOperations(forMode: .compact, atEpoch: 1)
        _ = try dec.open(ciphersuite: Self.suite, encapsulatedKey: sealed.enc, ciphertext: sealed.ct,
                         info: Data("i".utf8), authenticating: Data("a".utf8))
        _ = try keyStore.exportableForBackup(context: .absent)
    }

    private func sealToCurrentCompact(_ keyStore: KeychainEnclaveKeyStore) throws -> (enc: Data, ct: Data) {
        var sender = try HPKE.Sender(recipientKey: try keyStore.currentBundle().kemCompact, ciphersuite: Self.suite,
                                     info: Data("i".utf8))
        let ct = try sender.seal(Data("m".utf8), authenticating: Data("a".utf8))
        return (sender.encapsulatedKey, ct)
    }

    @Test("a corrente nunca fica sem item: a queda em cada escrita da fase 2 deixa assinar, abrir a época antiga e exportar")
    func crashAtEveryWrite() throws {
        // quantas escritas uma rotação completa faz (medido, não chutado)
        let probe = try make()
        let before = probe.items.writes.count
        _ = try probe.keyStore.rotate([.kemCompact, .signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let total = probe.items.writes.count - before
        #expect(total > 4)
        var refusals = 0
        for n in 1...total {
            let (keyStore, items) = try make()
            let sealed = try sealToCurrentCompact(keyStore)
            let signPointer = try keyStore.accountsSnapshot().current[.signClassic]
            items.failWrite(at: n)
            _ = try? keyStore.rotate([.kemCompact, .signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
            #expect(try violations(keyStore, items) == [], "queda na escrita \(n)")
            // o estado parado (§39.2), pelo oráculo independente do predicado de produção: o ponteiro virou e o bundle não andou
            let stalled = try keyStore.accountsSnapshot().current[.signClassic] != signPointer && keyStore.currentBundle().certEpoch == 1
            refusals += stalled ? 1 : 0
            do { try stillWorks(keyStore, sealedToEpoch1: sealed, signingRefused: stalled) } catch {
                Issue.record("queda na escrita \(n) de \(total): \(error)")
            }
        }
        #expect(refusals > 0, "nenhuma queda caiu entre o commit e o bundle: o teste não exercitou o estado parado")
    }

    @Test("I1–I3 e o I5 depois de cada escrita de uma rotação completa (KEM e assinatura) e de uma só de assinatura, do estado limpo e do parado")
    func invariantsAfterEveryWrite() throws {
        for keys: Set<RotatableKey> in [[.kemCompact, .signClassic], [.signClassic]] {
            for fromStalled in [false, true] {
                let (keyStore, items) = try make()
                var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
                if fromStalled { try stall(keys, keyStore, items) }
                var broken: [String] = []
                items.afterWrite = { _ in
                    broken += (try? violations(keyStore, items)) ?? ["snapshot ilegível"]
                    broken += i5Violations(keyStore, &sealed)
                }
                _ = try keyStore.rotate(keys, certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
                items.afterWrite = nil
                #expect(broken.isEmpty, "\(keys), do parado: \(fromStalled): \(broken)")
            }
        }
    }

    @Test("rotação completa: as correntes antigas saem já na varredura do fim, e orphans fica vazio")
    func sweepAtEndOfRotation() throws {
        let (keyStore, items) = try make()
        _ = try keyStore.rotate([.kemCompact, .signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let s = try keyStore.accountsSnapshot()
        #expect(s.orphans.isEmpty)
        #expect(!items.present.contains("op.kemCompact.raw") && !items.present.contains("op.signClassic.raw"))
        #expect(s.current[.kemCompact]?.hasPrefix("op.kemCompact.raw.") == true)
    }

    @Test("a varredura do fim que falha não desfaz a rotação: as antigas ficam em orphans e a próxima varredura as tira")
    func failedEndSweepIsRetried() throws {
        let (keyStore, items) = try make()
        // a primeira remoção da varredura do fim (o `delete` do nome fixo antigo) falha
        let probe = try make()
        let base = probe.items.writes.count
        _ = try probe.keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let firstSweepWrite = try #require(probe.items.writes.dropFirst(base).firstIndex { $0.account == "op.signClassic.raw" })
        items.failWrite(at: firstSweepWrite - base + 1)
        let bundle = try keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(bundle.certEpoch == 2)
        #expect(try keyStore.accountsSnapshot().orphans == ["op.signClassic.raw"])
        #expect(items.present.contains("op.signClassic.raw"))
        try keyStore.sweepOrphans()
        #expect(try keyStore.accountsSnapshot().orphans.isEmpty)
        #expect(!items.present.contains("op.signClassic.raw"))
    }

    @Test("o leitor que resolveu a conta antes do commit assina com a chave nova (a releitura do índice)")
    func readerResolvedBeforeCommit() throws {
        let (keyStore, items) = try make()
        items.onUnlockedIndexRead = { _ = try? keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        let signature = try keyStore.messageSigningOperations(forMode: .compact).sign(Data("tbs".utf8))
        #expect(try keyStore.currentBundle().certEpoch == 2)
        #expect(try keyStore.currentBundle().signClassic.isValidSignature(signature, for: Data("tbs".utf8)))
    }

    @Test("a fase 1 com o ponteiro mudando no meio: esta rotação falha sem gravar nada, e o estado é o da outra")
    func phaseOneRace() throws {
        let (keyStore, items) = try make()
        items.onUnlockedIndexRead = { _ = try? keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(try keyStore.currentBundle().certEpoch == 2)
        #expect(try violations(keyStore, items) == [])
        #expect(try keyStore.accountsSnapshot().orphans.isEmpty)
    }

    @Test("compatibilidade: o índice sem os campos novos decodifica, e a identidade com nomes fixos rotaciona")
    func legacyIndexDecodesAndRotates() throws {
        let (keyStore, items) = try make()
        // o índice como a versão anterior o gravava: só currentIntroducedAt e retained
        let legacy = Data(#"{"currentIntroducedAt":{"kemQuantum":1,"kemClassic":1,"kemCompact":1,"signQuantum":1,"signClassic":1},"retained":[]}"#.utf8)
        _ = items.update([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                          kSecAttrAccount as String: KeychainEnclaveKeyStore.rotationIndexAccount],
                         [kSecValueData as String: legacy], under: .absent)
        #expect(try keyStore.accountsSnapshot().current[.kemCompact] == "op.kemCompact.raw")
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(try violations(keyStore, items) == [])
        #expect(!items.present.contains("op.kemCompact.raw"))
    }

    // MARK: - §39 — a assinatura e as retidas no estado parado (U39-1)

    private static let tbs = Data("tbs".utf8)

    /// Planta o estado parado (§39.8): a rotação cai na escrita do bundle (o `update`, TASK-114 U7), depois do commit do índice. O oráculo não usa o predicado
    /// de produção: o ponteiro de cada chave mudou e o bundle segue na época de antes.
    private func stall(_ keys: Set<RotatableKey>, _ keyStore: KeychainEnclaveKeyStore, _ items: Observing) throws {
        let epoch = try keyStore.currentBundle().certEpoch
        let pointers = try keyStore.accountsSnapshot().current
        items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
        #expect(throws: (any Error).self) { _ = try keyStore.rotate(keys, certEpoch: epoch + 1, notAfter: 1_830_000_000, context: .absent) }
        #expect(try keyStore.currentBundle().certEpoch == epoch, "o bundle andou: não é o estado parado")
        let now = try keyStore.accountsSnapshot().current
        for key in keys { #expect(now[key] != pointers[key], "\(key): o ponteiro não virou") }
    }

    /// A assinatura do modo verifica contra o bundle PUBLICADO (o que o destinatário confere).
    private func verifiesAgainstBundle(_ keyStore: KeychainEnclaveKeyStore, _ mode: CryptoMode, _ signature: Data) throws -> Bool {
        let bundle = try keyStore.currentBundle()
        switch mode {
        case .classic, .compact: return bundle.signClassic.isValidSignature(signature, for: Self.tbs)
        case .quantum: return MLDSA65SignatureVerifying(publicKey: bundle.signQuantum).isValidSignature(signature, for: Self.tbs)
        }
    }

    private func signsAndVerifies(_ keyStore: KeychainEnclaveKeyStore, _ mode: CryptoMode) throws -> Bool {
        try verifiesAgainstBundle(keyStore, mode, try keyStore.messageSigningOperations(forMode: mode).sign(Self.tbs))
    }

    @Test("(a) §39.2 — no estado parado a assinatura da chave parada recusa (rotationIncomplete): Compacto, Clássico, Quântico em software e em hardware")
    func signingRefusesStalled() throws {
        for (mode, key, hardware) in [(CryptoMode.compact, RotatableKey.signClassic, HardwareMode.software),
                                      (.classic, .signClassic, .software),
                                      (.quantum, .signQuantum, .software),
                                      (.quantum, .signQuantum, .hardware)] {
            let (keyStore, items) = try make(hardware)
            try stall([key], keyStore, items)
            #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete, "\(mode) \(hardware)") {
                _ = try keyStore.messageSigningOperations(forMode: mode)
            }
        }
    }

    @Test("(b1) §39.2 — depois de uma rotação COMPLETA cuja varredura do fim falhou (orphans não vazio), a assinatura sai e verifica contra o bundle")
    func signsWithOrphansAfterCompleteRotation() throws {
        // a primeira remoção da varredura do fim (o `delete` do nome fixo antigo) falha — a medição do `failedEndSweepIsRetried`
        let probe = try make()
        let base = probe.items.writes.count
        _ = try probe.keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let firstSweepWrite = try #require(probe.items.writes.dropFirst(base).firstIndex { $0.account == "op.signClassic.raw" })
        let (keyStore, items) = try make()
        items.failWrite(at: firstSweepWrite - base + 1)
        _ = try keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(try keyStore.accountsSnapshot().orphans == ["op.signClassic.raw"], "a varredura do fim não falhou: não é o controle")
        #expect(try signsAndVerifies(keyStore, .compact))
    }

    @Test("(b2–b4) §39.2 — parado só de OUTRA chave, a assinatura do modo sai e verifica: KEM do Compacto, ML-DSA no Compacto, Ed25519 no Quântico")
    func signsWhenOnlyAnotherKeyIsStalled() throws {
        for (stalled, mode) in [(RotatableKey.kemCompact, CryptoMode.compact),
                                (.signQuantum, .compact),
                                (.signClassic, .quantum)] {
            let (keyStore, items) = try make()
            try stall([stalled], keyStore, items)
            #expect(try signsAndVerifies(keyStore, mode), "parado \(stalled), assinando \(mode)")
        }
    }

    @Test("(c) §39.0 — o instante único: a rotação que para depois de o messageSigningOperations ler o índice não muda a conta nem a decisão; a assinatura verifica contra o bundle E (Compacto e Quântico)")
    func singleInstantOfTheIndex() throws {
        for (mode, key) in [(CryptoMode.compact, RotatableKey.signClassic), (.quantum, .signQuantum)] {
            let (keyStore, items) = try make()
            let pointers = try keyStore.accountsSnapshot().current
            items.onUnlockedIndexRead = {
                items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
                _ = try? keyStore.rotate([key], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
            }
            let signature = try keyStore.messageSigningOperations(forMode: mode).sign(Self.tbs)
            #expect(try keyStore.accountsSnapshot().current[key] != pointers[key], "o gancho não disparou: \(mode)")
            #expect(try keyStore.currentBundle().certEpoch == 1)
            #expect(try verifiesAgainstBundle(keyStore, mode, signature), "\(mode)")
        }
    }

    @Test("(c2) §39.0 — a ordem índice → bundle: a rotação saudável completa depois de o messageSigningOperations ler o bundle não gera recusa espúria; a assinatura sai pela conta nova (Compacto e Quântico)")
    func indexIsReadBeforeTheBundle() throws {
        for (mode, key) in [(CryptoMode.compact, RotatableKey.signClassic), (.quantum, .signQuantum)] {
            let (keyStore, items) = try make()
            items.onUnlockedBundleRead = { _ = try? keyStore.rotate([key], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
            let signature = try keyStore.messageSigningOperations(forMode: mode).sign(Self.tbs)
            #expect(try keyStore.currentBundle().certEpoch == 2, "o gancho não disparou: \(mode)")
            #expect(try verifiesAgainstBundle(keyStore, mode, signature), "\(mode)")
        }
    }

    @Test("(c3) §39.0 — o retry da leitura otimista decide de novo: a rotação que para antes do bundle, com a conta antiga apagada no commit, dá rotationIncomplete — a conta antiga lida uma vez, a nova nunca")
    func retryDecidesAgain() throws {
        let (keyStore, items) = try make()
        let old = "op.signClassic.raw"
        let pointers = try keyStore.accountsSnapshot().current
        var indexWrites = 0
        var deleting = false
        items.onUnlockedIndexRead = {
            items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
            items.afterWrite = { account in
                // o commit (e) é a 2ª gravação do índice (a 1ª é o (c)); a guarda impede a reentrada pelo próprio apagar
                guard account == KeychainEnclaveKeyStore.rotationIndexAccount, !deleting else { return }
                indexWrites += 1
                guard indexWrites == 2 else { return }
                deleting = true
                _ = items.delete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: KeychainEnclaveKeyStore.service,
                                  kSecAttrAccount as String: old])
                deleting = false
            }
            _ = try? keyStore.rotate([.signClassic], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
            items.afterWrite = nil
        }
        #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete) { _ = try keyStore.messageSigningOperations(forMode: .compact) }
        #expect(try keyStore.accountsSnapshot().current[.signClassic] != pointers[.signClassic], "o gancho não disparou")
        #expect(try keyStore.currentBundle().certEpoch == 1)
        let reads = items.secretReads.map(\.account)
        #expect(reads.filter { $0 == old }.count == 1, "a conta antiga: \(reads)")
        #expect(reads.filter { $0.hasPrefix(old + ".") }.isEmpty, "a conta nova foi lida: \(reads)")
    }

    private func retainedID(_ account: String) throws -> OldKeyID {
        try #require(UUID(uuidString: String(account.dropFirst("retained.".count))))
    }

    @Test("(e) §39.3 — a retida escondida (a KEM que o bundle ainda publica) não aparece em retainedOldKEMKeys, o deleteOldKEMKey a recusa (rotationIncomplete) e a época E abre")
    func hiddenRetainedIsNotOld() throws {
        let (keyStore, items) = try make()
        let sealed = try sealToCurrentCompact(keyStore)   // selada para a pública da época E, antes da rotação parada
        try stall([.kemCompact], keyStore, items)
        let hidden = try #require(try keyStore.accountsSnapshot().retained.first)   // o índice, pelo oráculo independente
        #expect(try keyStore.retainedOldKEMKeys().isEmpty)
        #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete) { try keyStore.deleteOldKEMKey(try retainedID(hidden)) }
        #expect(items.retainedAccounts == [hidden], "o item foi apagado")
        #expect(try keyStore.accountsSnapshot().retained == [hidden], "a entrada saiu do índice")
        #expect(try keyStore.hpkeOperations(forMode: .compact, atEpoch: 1).open(ciphersuite: Self.suite, encapsulatedKey: sealed.enc, ciphertext: sealed.ct,
                                                                                info: Data("i".utf8), authenticating: Data("a".utf8)) == Data("m".utf8))   // a época E segue abrindo
    }

    @Test("(f2) §39.3 — o lado da época do predicado: a retida ANTIGA de uma rotação completa, mesmo com a mesma chave parada depois, aparece e sai pelo id")
    func oldRetainedStaysVisibleWhenSameKeyStalls() throws {
        let (keyStore, items) = try make()
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        let r0 = try #require(try keyStore.retainedOldKEMKeys().first).id
        try stall([.kemCompact], keyStore, items)
        #expect(try keyStore.accountsSnapshot().retained.count == 2, "não é o estado de duas retidas")
        #expect(try keyStore.retainedOldKEMKeys().map(\.id) == [r0])
        try keyStore.deleteOldKEMKey(r0)
        #expect(try keyStore.retainedOldKEMKeys().isEmpty)
        #expect(try keyStore.accountsSnapshot().retained.count == 1)
    }

    // MARK: - §39.4 — a rotação sobre a rotação parada (U39-2)

    private typealias Sealed = (enc: Data, ct: Data)

    private static let notAfter: UInt64 = 1_830_000_000

    private func opens(_ keyStore: KeychainEnclaveKeyStore, _ sealed: Sealed, atEpoch epoch: UInt32) -> Bool {
        guard let dec = try? keyStore.hpkeOperations(forMode: .compact, atEpoch: epoch) else { return false }
        return (try? dec.open(ciphersuite: Self.suite, encapsulatedKey: sealed.enc, ciphertext: sealed.ct,
                              info: Data("i".utf8), authenticating: Data("a".utf8))) != nil
    }

    /// As épocas até a do bundle que NÃO abrem. `sealed` guarda uma mensagem selada à pública de cada época, tirada do bundle no
    /// instante em que a época aparece como a publicada (a primeira, pela chamada de quem planta).
    private func closedEpochs(_ keyStore: KeychainEnclaveKeyStore, _ sealed: inout [UInt32: Sealed]) -> [UInt32] {
        guard let current = try? keyStore.currentBundle().certEpoch else { return [0] }
        if sealed[current] == nil, let message = try? sealToCurrentCompact(keyStore) { sealed[current] = message }
        return sealed.keys.sorted().filter { $0 <= current && !opens(keyStore, sealed[$0]!, atEpoch: $0) }
    }

    /// O I5 (§39.9) pelas APIs públicas: ou a assinatura recusa, ou assina e verifica contra o bundle publicado; e toda época abre.
    private func i5Violations(_ keyStore: KeychainEnclaveKeyStore, _ sealed: inout [UInt32: Sealed]) -> [String] {
        var out: [String] = []
        do {
            if !(try signsAndVerifies(keyStore, .compact)) { out.append("assinou com chave que o bundle não publica") }
        } catch KeychainEnclaveKeyStoreError.rotationIncomplete {
        } catch {
            out.append("assinatura: \(error)")
        }
        return out + closedEpochs(keyStore, &sealed).map { "época \($0) não abre" }
    }

    private func sameState(_ keyStore: KeychainEnclaveKeyStore,
                           _ before: (current: [RotatableKey: String], orphans: [String], retained: [String])) throws -> Bool {
        let now = try keyStore.accountsSnapshot()
        return now.current == before.current && now.orphans == before.orphans && now.retained == before.retained
    }

    /// O índice como o JSON o grava, lido à mão (o molde do `legacyIndexDecodesAndRotates`); o teste troca só o que quer.
    private func indexJSON(_ items: Observing) throws -> [String: Any] {
        let (status, result) = items.inner.copyMatching(SecretItemAttributes.query(
            service: KeychainEnclaveKeyStore.service, account: KeychainEnclaveKeyStore.rotationIndexAccount, returnData: true), under: .absent)
        #expect(status == errSecSuccess)
        let data = try #require(result.take())
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func writeIndex(_ json: [String: Any], _ items: Observing) throws {
        let status = items.inner.update(SecretItemAttributes.baseQuery(service: KeychainEnclaveKeyStore.service,
                                                                       account: KeychainEnclaveKeyStore.rotationIndexAccount),
                                        [kSecValueData as String: try JSONSerialization.data(withJSONObject: json)], under: .absent)
        #expect(status == errSecSuccess)
    }

    /// Uma entrada de retida de `kemCompact` escrita à mão, com a pública dada e, se `items`, o item (um material qualquer).
    private func handRetained(introducedAt: UInt32, publicKey: Data, withItem items: Observing? = nil) throws -> [String: Any] {
        let id = UUID()
        if let items {
            let status = items.inner.add(try SecretItemAttributes.add(service: KeychainEnclaveKeyStore.service,
                                                                      account: "retained.\(id.uuidString)",
                                                                      data: Data(repeating: 7, count: 32)))
            #expect(status == errSecSuccess)
        }
        return ["id": id.uuidString, "key": "kemCompact", "introducedAtEpoch": introducedAt, "retiredAtEpoch": 2,
                "publicKey": publicKey.base64EncodedString()]
    }

    @Test("(g) §39.4 — o Renovar do estado parado converge e refaz a retida (a KEM publicada, não a do ponteiro); toda leitura de segredo com o lock livre")
    func renewConvergesAndRebuildsTheRetained() throws {
        let (keyStore, items) = try make()
        let epoch1 = try sealToCurrentCompact(keyStore)
        try stall([.kemCompact, .signClassic], keyStore, items)
        let r = try #require(try keyStore.accountsSnapshot().retained.first)
        let publishedPublic = try #require(try keyStore.chavesVivas(modo: .compact).first).publica   // a r_k é a KEM que o bundle E publica
        var anchored: [OldKeyID] = []
        let reads = items.secretReads.count
        let bundle = try keyStore.rotate([.kemCompact, .signClassic], certEpoch: 2, notAfter: Self.notAfter, context: .absent,
                                         anchoring: { anchored += $0 })
        #expect(bundle.certEpoch == 2)
        let new = try #require(try keyStore.retainedOldKEMKeys().first)   // a época 2 é a publicada: a retida deixa de estar escondida
        #expect(try keyStore.retainedOldKEMKeys().count == 1)
        #expect(new.id != (try retainedID(r)), "a retida é a da parada, não uma nova")
        #expect(anchored == [new.id], "o anchoring não recebeu o id novo")
        #expect(new.key == .kemCompact && new.introducedAtEpoch == 1 && new.retiredAtEpoch == 2)
        #expect(try keyStore.accountsSnapshot().retained == ["retained.\(new.id.uuidString)"], "a r_k ficou, ou há retida de janela vazia")
        #expect(!items.present.contains(r), "a conta da r_k não foi varrida")
        let vivas = try keyStore.chavesVivas(modo: .compact)
        #expect(vivas.map(\.publica) == [bundle.kemPublicKey(mode: .compact).rawRepresentation, publishedPublic])
        #expect(vivas.map(\.introduzidaEm) == [2, 1])
        #expect(opens(keyStore, epoch1, atEpoch: 1), "a época E não abre")
        #expect(opens(keyStore, try sealToCurrentCompact(keyStore), atEpoch: 2))
        #expect(try signsAndVerifies(keyStore, .compact))
        #expect(items.secretReads.dropFirst(reads).allSatisfy { !$0.locked }, "leitura de segredo com o lock na mão")
        #expect(try violations(keyStore, items) == [])
    }

    @Test("(g, hardware) §39.4 — a fase 1 lê as escondidas de TODA KEM (kemClassic, kemQuantum, kemQuantumHW), não só as de software, e a convergência as refaz")
    func renewConvergesInHardwareMode() throws {
        let (keyStore, items) = try make(.hardware)
        let keys: Set<RotatableKey> = [.kemClassic, .kemQuantum, .kemQuantumHW, .signQuantum]
        try stall(keys, keyStore, items)
        let hidden = Set(try keyStore.accountsSnapshot().retained)
        #expect(hidden.count == 3, "esperava uma escondida por KEM do conjunto")
        let reads = items.secretReads.count
        _ = try keyStore.rotate(keys, certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        let now = try keyStore.retainedOldKEMKeys()
        #expect(Set(now.map(\.key)) == [.kemClassic, .kemQuantum, .kemQuantumHW])
        #expect(now.allSatisfy { $0.introducedAtEpoch == 1 && $0.retiredAtEpoch == 2 })
        #expect(Set(try keyStore.accountsSnapshot().retained) == Set(now.map { "retained.\($0.id.uuidString)" }))
        #expect(hidden.isDisjoint(with: items.present), "a r_k de alguma KEM ficou")
        #expect(items.secretReads.dropFirst(reads).allSatisfy { !$0.locked }, "leitura de segredo com o lock na mão")
    }

    @Test("(k) §39.4 — o subconjunto que não cobre a bandeira lança rotationIncomplete sem gravar; o que a cobre exatamente converge")
    func subsetMustCoverTheFlag() throws {
        let (keyStore, items) = try make()
        try stall([.kemCompact, .signClassic], keyStore, items)
        let before = try keyStore.accountsSnapshot()
        let writes = items.writes.count
        #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete) {
            _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        }
        #expect(items.writes.count == writes, "gravou")
        #expect(try sameState(keyStore, before))
        #expect(try keyStore.currentBundle().certEpoch == 1)

        let (only, onlyItems) = try make()
        try stall([.kemCompact], only, onlyItems)
        #expect(try only.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent).certEpoch == 2)
        #expect(try signsAndVerifies(only, .compact))
    }

    @Test("(l) §39.4 — o Renovar que para de novo deixa UMA escondida (a nova; a r_k em orphans), a época E abre, e o seguinte converge")
    func stallAgainThenConverge() throws {
        let (keyStore, items) = try make()
        var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
        try stall([.kemCompact, .signClassic], keyStore, items)
        let rk = try #require(try keyStore.accountsSnapshot().retained.first)
        try stall([.kemCompact, .signClassic], keyStore, items)
        let s = try keyStore.accountsSnapshot()
        #expect(s.retained.count == 1 && s.retained != [rk], "esperava só a retida nova: \(s.retained)")
        #expect(s.orphans.contains(rk), "a r_k não foi para orphans")
        #expect(s.retained.allSatisfy { items.retainedAccounts.contains($0) })
        #expect(try keyStore.retainedOldKEMKeys().isEmpty)
        #expect(closedEpochs(keyStore, &sealed) == [])

        let bundle = try keyStore.rotate([.kemCompact, .signClassic], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        #expect(bundle.certEpoch == 2)
        let kept = try keyStore.retainedOldKEMKeys()
        #expect(kept.count == 1 && kept[0].introducedAtEpoch == 1 && kept[0].retiredAtEpoch == 2)
        #expect(try keyStore.accountsSnapshot().retained == ["retained.\(kept[0].id.uuidString)"])
        #expect(closedEpochs(keyStore, &sealed) == [])
        #expect(try signsAndVerifies(keyStore, .compact))
    }

    @Test("(m2) §39.8 — a queda em cada escrita do Renovar, a partir do estado parado: toda época até a do bundle abre, depois de uma partida também, e o Renovar seguinte converge")
    func crashAtEveryWriteOfTheRenewal() throws {
        let keys: Set<RotatableKey> = [.kemCompact, .signClassic]
        let probe = try make()
        try stall(keys, probe.keyStore, probe.items)
        let before = probe.items.writes.count
        _ = try probe.keyStore.rotate(keys, certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        let total = probe.items.writes.count - before
        #expect(total > 4)
        for n in 1...total {
            let (keyStore, items) = try make()
            var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
            try stall(keys, keyStore, items)
            items.failWrite(at: n)
            _ = try? keyStore.rotate(keys, certEpoch: 2, notAfter: Self.notAfter, context: .absent)
            #expect(try violations(keyStore, items) == [], "queda na escrita \(n)")
            #expect(closedEpochs(keyStore, &sealed) == [], "queda na escrita \(n) de \(total)")
            try keyStore.sweepOrphans()   // a partida
            #expect(try violations(keyStore, items) == [], "partida depois da escrita \(n)")
            #expect(closedEpochs(keyStore, &sealed) == [], "partida depois da escrita \(n) de \(total)")
            _ = try keyStore.rotate(keys, certEpoch: try keyStore.currentBundle().certEpoch + 1, notAfter: Self.notAfter, context: .absent)
            #expect(try signsAndVerifies(keyStore, .compact), "Renovar depois da escrita \(n)")
            #expect(closedEpochs(keyStore, &sealed) == [], "Renovar depois da escrita \(n) de \(total)")
        }
    }

    @Test("(p) §39.4 — o resíduo da queda entre o índice e o item seguido de uma parada, ou de uma rotação completa: uma retida só, e a época E abre")
    func residueBetweenIndexAndItemThenStallOrComplete() throws {
        for thenComplete in [false, true] {
            let (keyStore, items) = try make()
            var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
            items.failAdd(accountPrefix: "retained.")
            #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent) }
            #expect(try keyStore.accountsSnapshot().retained.count == 1 && items.retainedAccounts.isEmpty, "não é a entrada sem item")
            if thenComplete {
                _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
            } else {
                try stall([.kemCompact], keyStore, items)
            }
            let s = try keyStore.accountsSnapshot()
            #expect(s.retained.count == 1 && items.retainedAccounts == Set(s.retained),
                    "completa=\(thenComplete): \(s.retained) × \(items.retainedAccounts)")
            #expect(closedEpochs(keyStore, &sealed) == [], "completa=\(thenComplete)")
            if !thenComplete {
                #expect(try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent).certEpoch == 2)
                #expect(closedEpochs(keyStore, &sealed) == [])
            }
        }
    }

    @Test("(r) §39.4 — o estado herdado sem escondida legível (a entrada apagada, ou o item apagado): o Renovar lança rotationIncomplete e nada é gravado")
    func inheritedStateWithoutAReadableHidden() throws {
        for dropEntry in [true, false] {
            let (keyStore, items) = try make()
            try stall([.kemCompact], keyStore, items)
            let hidden = try #require(try keyStore.accountsSnapshot().retained.first)
            if dropEntry {
                var json = try indexJSON(items)
                json["retained"] = [[String: Any]]()
                try writeIndex(json, items)
            }
            _ = items.inner.delete(SecretItemAttributes.baseQuery(service: KeychainEnclaveKeyStore.service, account: hidden))
            let before = try keyStore.accountsSnapshot()
            let writes = items.writes.count
            #expect(throws: KeychainEnclaveKeyStoreError.rotationIncomplete, "entrada apagada: \(dropEntry)") {
                _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
            }
            #expect(items.writes.count == writes, "gravou")
            #expect(try sameState(keyStore, before))
            #expect(try keyStore.currentBundle().certEpoch == 1)
        }
    }

    @Test("(s) §39.4 — a fase 1 só pula o item AUSENTE: Face ID cancelado ou app em segundo plano na leitura da escondida sobe, nada é gravado, e a escondida segue")
    func phaseOneSkipsOnlyTheAbsentItem() throws {
        for status in [errSecUserCanceled, errSecInteractionNotAllowed] {
            let (keyStore, items) = try make()
            try stall([.kemCompact], keyStore, items)
            let before = try keyStore.accountsSnapshot()
            let hidden = try #require(before.retained.first)
            let writes = items.writes.count
            items.failRead(accountPrefix: "retained.", status: status)
            #expect(throws: KeychainEnclaveKeyStoreError.persistenceFailed(status), "status \(status)") {
                _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
            }
            #expect(items.writes.count == writes, "gravou")
            #expect(try sameState(keyStore, before) && items.present.contains(hidden))
        }
    }

    @Test("(t) §39.4 — o estado herdado com duas escondidas: a fase 1 pula a sem item e a de janela vazia (N3) e toma a legítima; a retida nova tem a janela e a pública dela")
    func inheritedStateWithTwoHiddenEntries() throws {
        for withEmptyWindow in [false, true] {
            let (keyStore, items) = try make()
            let epoch1 = try sealToCurrentCompact(keyStore)
            try stall([.kemCompact], keyStore, items)
            var json = try indexJSON(items)
            let legit = try #require(json["retained"] as? [[String: Any]])
            let legitPublic = try #require(try keyStore.chavesVivas(modo: .compact).first).publica
            var entries = [try handRetained(introducedAt: 1, publicKey: Data(repeating: 1, count: 32))] + legit   // sem item, ANTES da legítima
            if withEmptyWindow {   // o N3: janela vazia (introdução acima da época publicada), item legível, antes de tudo
                entries.insert(try handRetained(introducedAt: 2, publicKey: Data(repeating: 2, count: 32), withItem: items), at: 0)
            }
            json["retained"] = entries
            try writeIndex(json, items)

            _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
            let kept = try keyStore.retainedOldKEMKeys()
            #expect(kept.count == 1 && kept[0].introducedAtEpoch == 1 && kept[0].retiredAtEpoch == 2, "janela vazia: \(withEmptyWindow)")
            let vivas = try keyStore.chavesVivas(modo: .compact)
            #expect(vivas.count == 2 && vivas[1].publica == legitPublic && vivas[1].introduzidaEm == 1, "janela vazia: \(withEmptyWindow)")
            #expect(opens(keyStore, epoch1, atEpoch: 1), "janela vazia: \(withEmptyWindow)")
            #expect(try keyStore.accountsSnapshot().retained == ["retained.\(kept[0].id.uuidString)"])
        }
    }

    @Test("(v1) §39.4 — outro rotador PARA uma rotação entre as fases de uma que viu a KEM publicada: a segunda lança epochNotMonotonic, nada é gravado, e a época E abre")
    func conferenceRefusesPublishedThatStalledBetweenPhases() throws {
        let (keyStore, items) = try make()
        var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
        var writesAfterTheOther = -1
        items.lock.beforeNextAcquisition = {
            items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
            _ = try? keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)   // o outro: para entre o índice e o bundle
            writesAfterTheOther = items.writes.count
        }
        #expect(throws: KeychainEnclaveKeyStoreError.epochNotMonotonic(2)) {
            _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        }
        #expect(writesAfterTheOther > 0, "o outro rotador não rodou")
        #expect(items.writes.count == writesAfterTheOther, "a segunda gravou")
        #expect(try keyStore.currentBundle().certEpoch == 1)
        #expect(try keyStore.accountsSnapshot().retained.count == 1)
        #expect(closedEpochs(keyStore, &sealed) == [])
    }

    @Test("(v2) §39.4 — outro rotador troca a escondida entre as fases de uma que viu .hidden(id): a segunda lança epochNotMonotonic, e nada é gravado")
    func conferenceRefusesHiddenThatChangedBetweenPhases() throws {
        let (keyStore, items) = try make()
        var sealed = [UInt32(1): try sealToCurrentCompact(keyStore)]
        try stall([.kemCompact], keyStore, items)
        let first = try #require(try keyStore.accountsSnapshot().retained.first)
        var writesAfterTheOther = -1
        items.lock.beforeNextAcquisition = {
            items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
            _ = try? keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)   // o outro Renovar: para de novo e troca a escondida
            writesAfterTheOther = items.writes.count
        }
        #expect(throws: KeychainEnclaveKeyStoreError.epochNotMonotonic(2)) {
            _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: Self.notAfter, context: .absent)
        }
        #expect(writesAfterTheOther > 0, "o outro rotador não rodou")
        #expect(items.writes.count == writesAfterTheOther, "a segunda gravou")
        let s = try keyStore.accountsSnapshot()
        #expect(s.retained.count == 1 && s.retained != [first], "a escondida não foi trocada")
        #expect(closedEpochs(keyStore, &sealed) == [])
    }
}
