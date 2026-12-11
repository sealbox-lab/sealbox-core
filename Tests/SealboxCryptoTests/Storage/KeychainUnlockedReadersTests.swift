import Testing
import Foundation
import Security
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §20.13b — os leitores sem lock do Keychain da identidade: a ordem da fase 2 da rotação (as âncoras antes do índice, o índice
/// final antes da troca das correntes, o bundle por último), a época que sobe de um em um, e o export que relê o bundle e pula a
/// retida sem item.
@Suite("KeychainEnclaveKeyStore — os leitores sem lock (§20.13b)")
struct KeychainUnlockedReadersTests {
    typealias Observing = KeychainIndexLockTests.ObservingItemStore

    private func make() throws -> (keyStore: KeychainEnclaveKeyStore, items: Observing, lock: InMemoryAppGroupFileSystem) {
        let lock = InMemoryAppGroupFileSystem()
        let items = Observing(lock: lock)
        let keyStore = KeychainEnclaveKeyStore(itemStore: items, keyFactory: SoftwareOperationKeyFactory(), lock: lock,
                                               certEpoch: 1, notAfter: 1_820_000_000)
        _ = try keyStore.generateIdentity(name: "Eu", hardwareMode: .software)
        return (keyStore, items, lock)
    }

    private static let compactAccount = "op.kemCompact.raw"
    private static let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly

    // MARK: - item 1 e item 5: a ordem da fase 2

    @Test("fase 2: as âncoras com o lock na mão e antes do índice; índice → itens → índice final → bundle → varredura (§20.14)")
    func phaseTwoOrder() throws {
        let (keyStore, items, lock) = try make()
        var names: [String] = []   // as escritas que deram certo, em ordem (o upsert faz `add` e, na duplicata, `update`)
        items.afterWrite = { names.append($0) }
        var anchored: (ids: [OldKeyID], writesBefore: Int, locked: Bool)?
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) { ids in
            anchored = (ids, names.count, lock.isLocked)
        }
        items.afterWrite = nil
        let a = try #require(anchored)
        #expect(a.locked, "as âncoras foram gravadas sem o lock")
        #expect(a.writesBefore == 0, "o Keychain foi gravado antes das âncoras")
        #expect(a.ids == (try keyStore.retainedOldKEMKeys().map(\.id)))

        // §20.14: índice (c) → retida e corrente NOVA (conta nova) → índice final (e, o commit) → bundle (g) → varredura (h)
        let index = KeychainEnclaveKeyStore.rotationIndexAccount
        let indexWrites = names.indices.filter { names[$0] == index }
        let retained = try #require(names.firstIndex { $0.hasPrefix("retained.") })
        let newCurrent = try #require(names.firstIndex { $0.hasPrefix(Self.compactAccount + ".") })
        let bundle = try #require(names.firstIndex(of: KeychainEnclaveKeyStore.bundleAccount))
        let oldCurrentDeleted = try #require(names.firstIndex(of: Self.compactAccount))
        #expect(indexWrites.count == 3, "\(names)")
        #expect(indexWrites[0] < retained && retained < indexWrites[1], "\(names)")
        #expect(indexWrites[0] < newCurrent && newCurrent < indexWrites[1], "a corrente nova depois do commit: \(names)")
        #expect(indexWrites[1] < bundle && bundle < oldCurrentDeleted, "o bundle não veio antes da varredura: \(names)")
        #expect(oldCurrentDeleted < indexWrites[2], "\(names)")
    }

    @Test("a época antiga abre em cada janela da fase 2 (depois de cada gravação), e a nova depois do bundle")
    func oldEpochOpensInEveryWindow() throws {
        let (keyStore, items, _) = try make()
        let oldPublic = try keyStore.currentBundle().kemCompact
        var sender = try HPKE.Sender(recipientKey: oldPublic, ciphersuite: Self.suite, info: Data("i".utf8))
        let sealed = try sender.seal(Data("m".utf8), authenticating: Data("a".utf8))
        let enc = sender.encapsulatedKey
        var failures: [String] = []
        var published = false      // o bundle novo já foi gravado
        var newOpenings: [String] = []   // as gravações, do bundle em diante, depois das quais a época nova abriu
        items.afterWrite = { account in
            if account == KeychainEnclaveKeyStore.bundleAccount { published = true }
            if published {
                do {
                    var fresh = try HPKE.Sender(recipientKey: try keyStore.currentBundle().kemCompact, ciphersuite: Self.suite, info: Data("i".utf8))
                    let box: Data = try fresh.seal(Data("nova".utf8), authenticating: Data("a".utf8))
                    let opened: Data = try keyStore.hpkeOperations(forMode: .compact, atEpoch: 2)
                        .open(ciphersuite: Self.suite, encapsulatedKey: fresh.encapsulatedKey, ciphertext: box,
                              info: Data("i".utf8), authenticating: Data("a".utf8))
                    if opened == Data("nova".utf8) { newOpenings.append(account) } else { failures.append("época 2, \(account): outro texto") }
                } catch {
                    failures.append("época 2, \(account): \(error)")
                }
            }
            do {
                let dec = try keyStore.hpkeOperations(forMode: .compact, atEpoch: 1)
                _ = try dec.open(ciphersuite: Self.suite, encapsulatedKey: enc, ciphertext: sealed,
                                 info: Data("i".utf8), authenticating: Data("a".utf8))
            } catch {
                failures.append("\(account): \(error)")
            }
        }
        _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        items.afterWrite = nil
        #expect(failures.isEmpty, "uma época não abriu depois de: \(failures)")
        #expect(newOpenings.first == KeychainEnclaveKeyStore.bundleAccount && newOpenings.count > 1,
                "a época nova não abriu do bundle em diante: \(newOpenings)")
        #expect(try keyStore.currentBundle().kemCompact.rawRepresentation != oldPublic.rawRepresentation, "o cenário não aconteceu: a KEM não girou")
    }

    // MARK: - item 6: a época sobe de um em um

    @Test("rotate com salto de época: epochNotMonotonic, e nada é gravado")
    func epochJumpRefused() throws {
        let (keyStore, items, _) = try make()
        let before = items.writes.count
        #expect(throws: KeychainEnclaveKeyStoreError.epochNotMonotonic(3)) {
            _ = try keyStore.rotate([.kemCompact], certEpoch: 3, notAfter: 1_830_000_000, context: .absent)
        }
        #expect(items.writes.count == before)
        #expect(try keyStore.currentBundle().certEpoch == 1)
    }

    @Test("rotate com salto de época decidido dentro do lock (outra rotação entre as duas guardas): epochNotMonotonic")
    func epochJumpRefusedInsideLock() throws {
        let (keyStore, items, _) = try make()
        // a guarda de fora vê a época 1 e aceita a 2; a outra rotação sobe para 2 antes do lock; a de dentro recusa a 2 (não é 3)
        items.onUnlockedSecretRead = { _ = try? keyStore.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(throws: KeychainEnclaveKeyStoreError.epochNotMonotonic(2)) {
            _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        }
        #expect(try keyStore.currentBundle().certEpoch == 2)
    }

    // MARK: - item 3 e item 6: o export

    private func compactPublic(_ material: ExportableKeyMaterial) throws -> Curve25519.KeyAgreement.PublicKey {
        try material.kemCompactoPriv.withUnsafeBytes {
            try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data($0)).publicKey
        }
    }

    @Test("uma rotação inteira no meio do export: o pacote sai com a época e o material da mesma versão")
    func exportRereadsBundle() throws {
        let (keyStore, items, _) = try make()
        items.onUnlockedSecretRead = { _ = try? keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        let material = try keyStore.exportableForBackup(context: .absent)
        let bundle = try keyStore.currentBundle()
        #expect(bundle.certEpoch == 2)
        #expect(material.certEpoch == bundle.certEpoch)
        #expect(try compactPublic(material).rawRepresentation == bundle.kemCompact.rawRepresentation)
    }

    @Test("o bundle muda a cada leitura: exportRaced na terceira, com um ato só")
    func exportRacedAfterThreeAttempts() throws {
        let (keyStore, items, _) = try make()
        var rotating = false, rotations = 0
        func arm() {
            items.onUnlockedSecretRead = {
                // uma rotação por tentativa: na leitura da primeira conta que o export lê (a raiz); a própria rotação também a lê
                guard !rotating, items.secretReads.last?.account == "root.mldsa.seed" else { arm(); return }
                rotating = true
                defer { rotating = false; arm() }
                let next = (try? keyStore.currentBundle().certEpoch).map { $0 + 1 } ?? 0
                if (try? keyStore.rotate([.kemCompact], certEpoch: next, notAfter: 1_830_000_000, context: .absent)) != nil { rotations += 1 }
            }
        }
        arm()
        var raced: (any Error)?   // fora do `#expect`: a macro não recebe o fecho com o passe
        do { _ = try AuthContextScope.run(.counted(by: AuthBook())) { grant in try keyStore.exportableForBackup(context: grant) } } catch { raced = error }
        #expect(raced as? KeychainEnclaveKeyStoreError == .exportRaced)
        items.onUnlockedSecretRead = nil
        #expect(rotations == 3)
        #expect(items.authenticationContexts.count == 1, "o export usou mais de um ato")
    }

    @Test("um renomear no meio do export não repete a leitura")
    func renameDoesNotRepeatExport() throws {
        let (keyStore, items, _) = try make()
        let baseline = items.secretReads.count
        _ = try keyStore.exportableForBackup(context: .absent)
        let onePass = items.secretReads.count - baseline
        items.onUnlockedSecretRead = { _ = try? keyStore.renameIdentity(to: "Outro") }
        let start = items.secretReads.count
        let material = try keyStore.exportableForBackup(context: .absent)
        #expect(items.secretReads.count - start == onePass)
        #expect(material.certEpoch == 1)
    }

    @Test("o export com uma entrada sem item (a queda entre o índice e o item) sai, sem aquela retida")
    func exportSkipsAbsentRetained() throws {
        let (keyStore, items, _) = try make()
        items.failAdd(accountPrefix: "retained.")
        #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(try keyStore.retainedOldKEMKeys().count == 1)
        let material = try keyStore.exportableForBackup(context: .absent)
        #expect(material.retainedOldKEMKeys.isEmpty)
    }

    @Test("a rotação parada entre a troca das correntes e o bundle, deixada em repouso, não impede o backup")
    func exportAfterStopBeforeBundle() throws {
        let (keyStore, items, _) = try make()
        items.failWrite(accountPrefix: KeychainEnclaveKeyStore.bundleAccount)
        #expect(throws: (any Error).self) { _ = try keyStore.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent) }
        #expect(try keyStore.currentBundle().certEpoch == 1)
        let material = try keyStore.exportableForBackup(context: .absent)
        #expect(material.certEpoch == 1)
        #expect(material.retainedOldKEMKeys.count == 1)
    }
}
