import Testing
import CryptoKit
import Foundation
import Security
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §37.2 — o selo em repouso: UMA chave por rodada, AES-GCM por texto com a AAD `"sealbox.atrest.v1" ‖ 0x00 ‖ dono ‖ 0x00 ‖ campo`.
/// A chave da rodada vai embrulhada pela SUK do cache (nunca a busca) ou, com a SUK fria, num item próprio `atrest.<id>` que o
/// abrir apaga depois de ler. A fonte da chave entra por `init`, para o teste medir a zeragem do transiente (o molde do F-05).
@Suite("AtRestSealer — o selo do que não tem fonte (§37.2)")
struct AtRestSealerTests {
    private struct Rig {
        let sealer: AtRestSealer
        let suk: SessionUnlock
        let items: InMemoryKeychainItemStore
    }

    private func makeRig(keySource: (() -> Data)? = nil, itemStore: (any KeychainItemStore)? = nil,
                         items: InMemoryKeychainItemStore = InMemoryKeychainItemStore()) -> Rig {
        let suk = SessionUnlock(itemStore: items, beforeFetch: {})
        let store: any KeychainItemStore = itemStore ?? items
        let sealer = keySource.map { AtRestSealer(unlock: suk, itemStore: store, keySource: $0) }
            ?? AtRestSealer(unlock: suk, itemStore: store)
        return Rig(sealer: sealer, suk: suk, items: items)
    }

    private func text(_ s: String) -> SecureText { SecureText(copying: s) }
    private func plain(_ t: SecureText) -> String { t.withText { $0 } }

    private func aad(_ owner: String, _ field: String) -> Data {
        Data("sealbox.atrest.v1".utf8) + Data([0]) + Data(owner.utf8) + Data([0]) + Data(field.utf8)
    }

    // MARK: - (b) a SUK quente: nenhum item nasce

    @Test("(b) SUK quente: a chave da rodada vai embrulhada pela SUK, nenhum item atrest.* nasce, e os textos voltam na ordem")
    func warmSUKSealsWithoutItem() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let fetches = rig.items.copyQueries.count

        let seal = try rig.sealer.seal([("compor.pager", "texto", text("rascunho do pager")),
                                        ("leitura", "chave", text("Plantão"))])

        guard case .wrapped = seal.key else { Issue.record("com a SUK quente a chave devia sair embrulhada, saiu \(seal.key)"); return }
        #expect(rig.items.copyQueries.count == fetches, "selar pela SUK buscou a SUK no Keychain")
        let opened = try rig.sealer.open(seal)
        #expect(opened.map(plain) == ["rascunho do pager", "Plantão"])
        #expect(rig.items.copyQueries.count == fetches, "abrir pela SUK buscou a SUK no Keychain")
        #expect(rig.items.atRestAccounts.isEmpty, "nasceu um item atrest.* com a SUK quente")   // a listagem é um copyMatching: por último
    }

    @Test("o selo CIFRA (não-vácuo): o texto em claro não aparece nos bytes do selo, e a mesma busca o acha onde ele está")
    func sealHoldsNoPlaintext() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let sentinel = "SENTINELA-do-compor-0123456789"

        let seal = try rig.sealer.seal([("compor.lista", "texto", text(sentinel))])

        let needle = Data(sentinel.utf8)
        for entry in seal.entries { #expect(entry.sealed.range(of: needle) == nil, "o texto sobrou em claro no selo") }
        #expect((Data([0x00]) + needle).range(of: needle) != nil)   // controle positivo da busca
    }

    // MARK: - (c) a SUK fria: o item nasce e sai depois de aberto

    @Test("(c) SUK fria: o item atrest.<id> nasce com o controle de acesso; abrir lê o item, o APAGA, e não toca a SUK")
    func coldSUKUsesItemAndDeletesItAfterOpening() throws {
        let rig = makeRig()

        let seal = try rig.sealer.seal([("pareamento", "convite", text("o convite exibido")),
                                        ("pareamento", "texto", text("o colado"))])

        guard case .item(let account) = seal.key else { Issue.record("com a SUK fria a chave devia ir ao item, saiu \(seal.key)"); return }
        #expect(rig.items.atRestAccounts == [account], "o item da rodada não existe")
        let attributes = try #require(rig.items.addedAttributes.last)
        #expect(attributes[kSecAttrService as String] as? String == SessionUnlock.service)
        #expect(attributes[kSecAttrAccount as String] as? String == account)
        #expect(attributes[kSecAttrAccessControl as String] != nil, "o item nasceu sem o controle de acesso (.biometryCurrentSet)")
        #expect(rig.items.addedAttributes.count == 1, "o selo com a SUK fria não pode criar a SUK")

        let opened = try rig.sealer.open(seal)

        #expect(opened.map(plain) == ["o convite exibido", "o colado"])
        #expect(rig.items.atRestAccounts.isEmpty, "o item de uma rodada aberta continua no Keychain")
        #expect(rig.items.addedAttributes.count == 1, "o abrir pelo item tocou a SUK")
        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(seal) }   // o item some: o selo não abre duas vezes
    }

    @Test("cada rodada tem a sua chave e o seu item: dois selos frios não dividem a conta")
    func eachRoundHasItsOwnItem() throws {
        let rig = makeRig()

        let a = try rig.sealer.seal([("leitura", "texto", text("a"))])
        let b = try rig.sealer.seal([("leitura", "texto", text("b"))])

        #expect(Set(rig.items.atRestAccounts).count == 2)
        #expect(try rig.sealer.open(a).map(plain) == ["a"])
        #expect(try rig.sealer.open(b).map(plain) == ["b"])
    }

    // MARK: - (d) a AAD separa dono e campo

    @Test("a AAD é exatamente \"sealbox.atrest.v1\" ‖ 0x00 ‖ dono ‖ 0x00 ‖ campo: um verificador independente abre com a chave conhecida")
    func aadIsTheSpecifiedBytes() throws {
        let known = Data((0..<32).map { UInt8(0x10 &+ $0) })
        let rig = makeRig(keySource: { known })
        let seal = try rig.sealer.seal([("compor.lista", "chave", text("nome da chave"))])

        let entry = try #require(seal.entries.first)
        let opened = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.sealed), using: SymmetricKey(data: known),
                                      authenticating: aad("compor.lista", "chave"))
        #expect(opened == Data("nome da chave".utf8))
        #expect(throws: (any Error).self) {
            _ = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.sealed), using: SymmetricKey(data: known),
                                 authenticating: aad("compor.lista", "texto"))
        }
    }

    /// TASK-98 (D8 (a)): a vaga do compositor é um dono a mais; o selo dela liga o nome `compor.vaga` na AAD, então não abre como o
    /// compor da lista (o mesmo campo), e o inverso também não — o molde de `aadIsTheSpecifiedBytes`.
    @Test("compor.vaga: o selo da vaga abre com a AAD da vaga e não com a de compor.lista, nem o inverso")
    func vagaSealIsBoundToItsOwnerName() throws {
        let known = Data((0..<32).map { UInt8(0x30 &+ $0) })
        let rig = makeRig(keySource: { known })
        _ = try rig.suk.key()   // SUK quente: a chave da rodada vai embrulhada, e o `open` pode repetir sem item a apagar
        let seal = try rig.sealer.seal([("compor.vaga", "texto", text("retido da vaga")), ("compor.lista", "texto", text("da lista"))])

        let vaga = try #require(seal.entries.first)
        let lista = try #require(seal.entries.dropFirst().first)
        let key = SymmetricKey(data: known)
        #expect(try AES.GCM.open(try AES.GCM.SealedBox(combined: vaga.sealed), using: key, authenticating: aad("compor.vaga", "texto"))
                == Data("retido da vaga".utf8))   // o controle: a AAD da vaga abre
        #expect(throws: (any Error).self) {
            _ = try AES.GCM.open(try AES.GCM.SealedBox(combined: vaga.sealed), using: key, authenticating: aad("compor.lista", "texto"))
        }
        #expect(throws: (any Error).self) {
            _ = try AES.GCM.open(try AES.GCM.SealedBox(combined: lista.sealed), using: key, authenticating: aad("compor.vaga", "texto"))
        }
        // pelo `open` do sealer: a entrada da vaga com o dono trocado falha fechado
        let forged = AtRestSeal(key: seal.key, entries: [.init(owner: "compor.lista", field: vaga.field, sealed: vaga.sealed), lista])
        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(forged) }
        #expect(try rig.sealer.open(seal).map(plain) == ["retido da vaga", "da lista"])
    }

    @Test("(d) o selo de um dono não abre com a AAD de outro: dono ou campo trocado, ou os cifrados trocados, falham fechado")
    func sealOfOneOwnerDoesNotOpenAsAnother() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let seal = try rig.sealer.seal([("compor.pager", "texto", text("do pager")), ("leitura", "texto", text("da leitura"))])
        // SEM index no array: o append ausente (mutante) dá `entries` vazio → RED no #require, nunca crash:
        let first = try #require(seal.entries.first)
        let second = try #require(seal.entries.dropFirst().first)
        #expect(try rig.sealer.open(seal).map(plain) == ["do pager", "da leitura"])   // o controle: o original abre

        let otherOwner = AtRestSeal(key: seal.key, entries: [.init(owner: "leitura", field: first.field, sealed: first.sealed), second])
        let otherField = AtRestSeal(key: seal.key, entries: [.init(owner: first.owner, field: "chave", sealed: first.sealed), second])
        let swapped = AtRestSeal(key: seal.key, entries: [.init(owner: first.owner, field: first.field, sealed: second.sealed),
                                                          .init(owner: second.owner, field: second.field, sealed: first.sealed)])
        for forged in [otherOwner, otherField, swapped] {
            #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(forged) }
        }
    }

    @Test("(d) dono ou campo fora dos conjuntos: lança, e a rodada inteira falha sem criar item")
    func labelsOutsideTheSetsThrow() throws {
        let rig = makeRig()   // SUK fria: se passasse da validação, nasceria um item

        #expect(throws: AtRestError.invalidLabel) { _ = try rig.sealer.seal([("compor", "texto", text("x"))]) }
        #expect(throws: AtRestError.invalidLabel) { _ = try rig.sealer.seal([("leitura", "segredo", text("x"))]) }
        #expect(throws: AtRestError.invalidLabel) {   // um item ruim derruba a rodada toda
            _ = try rig.sealer.seal([("leitura", "texto", text("bom")), ("leitura", "", text("ruim"))])
        }
        #expect(rig.items.atRestAccounts.isEmpty)
        #expect(rig.items.addedAttributes.isEmpty)

        let forged = AtRestSeal(key: .wrapped(Data(repeating: 1, count: 60)), entries: [.init(owner: "outro", field: "texto", sealed: Data(repeating: 2, count: 40))])
        #expect(throws: AtRestError.invalidLabel) { _ = try rig.sealer.open(forged) }
    }

    @Test("os seis donos e os cinco campos da spec são aceitos (o `audio`: TASK-129, spec-audio-compor §7; o dono `arquivo.aberto`: TASK-129, 18/11)")
    func everyOwnerAndFieldIsAccepted() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let owners = ["compor.pager", "compor.lista", "compor.vaga", "leitura", "pareamento", "arquivo.aberto"]
        let fields = ["texto", "chave", "wire", "convite", "audio"]

        let seal = try rig.sealer.seal(owners.flatMap { o in fields.map { f in (o, f, text("\(o)/\(f)")) } })

        #expect(try rig.sealer.open(seal).map(plain) == owners.flatMap { o in fields.map { "\(o)/\($0)" } })
    }

    // MARK: - (e) F-05: o transiente da chave da rodada sai zerado

    /// O molde do `BackupServiceTests.generatedPhraseTransientIsScrubbed`: a fonte devolve um `Data` sobre um buffer DESTE teste, com
    /// referência única — dá para medir no lugar se o transiente saiu zerado (com a zeragem universal do alocador, um bloco solto
    /// sai zerado de qualquer jeito, e só a medição no lugar discrimina).
    @Test("(e) F-05: depois do selar, os 32 bytes do buffer da fonte estão zerados (SUK quente e fria) e o selo abre com a chave certa",
          arguments: [true, false])
    func roundKeyTransientIsScrubbed(warm: Bool) throws {
        let bytes = (0..<32).map { UInt8(0xA0 &+ $0) }
        let raw = UnsafeMutableRawPointer.allocate(byteCount: 32, alignment: 1)
        defer { raw.deallocate() }
        raw.copyMemory(from: bytes, byteCount: 32)
        let rig = makeRig(keySource: { Data(bytesNoCopy: raw, count: 32, deallocator: .none) })
        if warm { _ = try rig.suk.key() }
        #expect((0..<32).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == bytes[$0] })   // o controle: o buffer nasce cheio

        let seal = try rig.sealer.seal([("compor.pager", "texto", text("texto do compor"))])

        let survivors = (0..<32).filter { raw.load(fromByteOffset: $0, as: UInt8.self) != 0 }.count
        #expect(survivors == 0, "a chave da rodada sobreviveu no transiente: \(survivors)/32 bytes")
        #expect(try rig.sealer.open(seal).map(plain) == ["texto do compor"], "o selo não abre: a chave cifrada não era a da fonte")
    }

    @Test("a fonte que devolve o tamanho errado falha fechado (nunca AES-128 em silêncio) e não deixa item")
    func wrongSizedKeyFailsClosed() throws {
        let rig = makeRig(keySource: { Data(repeating: 0x33, count: 16) })
        #expect(throws: AtRestError.keychainFailed(errSecParam)) { _ = try rig.sealer.seal([("leitura", "texto", text("x"))]) }
        #expect(rig.items.atRestAccounts.isEmpty)
    }

    // MARK: - (g) o cache frio no abrir pela SUK

    @Test("(g) abrir pela SUK com o cache frio lança coldCache, sem copyMatching; o selo fica e abre quando a SUK volta")
    func coldCacheOnOpenThrowsWithoutFetching() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let seal = try rig.sealer.seal([("leitura", "texto", text("mensagem aberta"))])
        rig.suk.lock()   // o didEnterBackground que chega no meio do Face ID (SessionUnlock.swift: o registro da corrida)
        let fetches = rig.items.copyQueries.count

        #expect(throws: AtRestError.coldCache) { _ = try rig.sealer.open(seal) }

        #expect(rig.items.copyQueries.count == fetches, "o abrir pela SUK buscou a SUK com o cache frio")
        _ = try rig.suk.key()   // a SUK volta (o Face ID da próxima tentativa)
        #expect(try rig.sealer.open(seal).map(plain) == ["mensagem aberta"], "o selo não sobreviveu ao cache frio")
    }

    // MARK: - 37.4 — os erros tipados do abrir pelo item

    /// Um Keychain que devolve um status escolhido nas leituras e nos apagares das contas `atrest.*` — o Face ID cancelado, a biometria
    /// bloqueada, o item que sumiu. (O status exato no aparelho é medição da §37.2; aqui, a classificação do kit.)
    private final class StatusItemStore: KeychainItemStore, @unchecked Sendable {
        let inner: InMemoryKeychainItemStore
        var readStatus: OSStatus?
        var deleteStatus: OSStatus?
        init(_ inner: InMemoryKeychainItemStore) { self.inner = inner }
        private func isAtRest(_ q: [String: Any]) -> Bool { (q[kSecAttrAccount as String] as? String)?.hasPrefix("atrest.") == true }
        func add(_ a: [String: Any]) -> OSStatus { inner.add(a) }
        func update(_ q: [String: Any], _ u: [String: Any], under context: borrowing AuthGrant) -> OSStatus { inner.update(q, u, under: context) }
        func delete(_ q: [String: Any]) -> OSStatus {
            if isAtRest(q), let deleteStatus { return deleteStatus }
            return inner.delete(q)
        }
        func copyMatching(_ q: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
            if isAtRest(q), (q[kSecReturnData as String] as? Bool) == true, let readStatus { return (readStatus, KeychainResult(nil)) }
            return inner.copyMatching(q, under: context)
        }
        func copyMatchingQuiet(_ q: [String: Any]) -> OSStatus { inner.copyMatchingQuiet(q) }
    }

    @Test("Face ID cancelado ou biometria bloqueada na leitura do item: erro tipado de interrupção, o item e o selo ficam, e a próxima tentativa abre")
    func interruptedReadKeepsTheSeal() throws {
        let items = InMemoryKeychainItemStore()
        let store = StatusItemStore(items)
        let rig = makeRig(itemStore: store, items: items)
        let seal = try rig.sealer.seal([("compor.pager", "texto", text("ainda aqui"))])

        for status in [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed] {
            store.readStatus = status
            #expect(throws: AtRestError.interrupted(status)) { _ = try rig.sealer.open(seal) }
            #expect(items.atRestAccounts.count == 1, "a leitura interrompida apagou o item")
        }
        store.readStatus = nil
        #expect(try rig.sealer.open(seal).map(plain) == ["ainda aqui"])
    }

    @Test("outro status do Keychain na leitura: keychainFailed com o status; o item ausente e o item que não é uma chave: notMatching")
    func permanentReadFailures() throws {
        let items = InMemoryKeychainItemStore()
        let store = StatusItemStore(items)
        let rig = makeRig(itemStore: store, items: items)
        let seal = try rig.sealer.seal([("leitura", "texto", text("x"))])
        guard case .item(let account) = seal.key else { Issue.record("esperava o item"); return }

        store.readStatus = errSecDecode
        #expect(throws: AtRestError.keychainFailed(errSecDecode)) { _ = try rig.sealer.open(seal) }

        store.readStatus = errSecItemNotFound
        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(seal) }

        store.readStatus = nil
        #expect(items.update(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: account),
                             [kSecValueData as String: Data(repeating: 9, count: 16)], under: .absent) == errSecSuccess)
        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(seal) }   // ≠ 32 B: corruptedKey
        #expect(items.atRestAccounts.isEmpty, "o item que não confere continua no Keychain")
    }

    @Test("o item lido mas não apagado (status do apagar): o abrir lança o erro tipado do status e não entrega o texto; apagado, o selo abre")
    func deleteFailureIsNotSilent() throws {
        let items = InMemoryKeychainItemStore()
        let store = StatusItemStore(items)
        let rig = makeRig(itemStore: store, items: items)
        let seal = try rig.sealer.seal([("leitura", "texto", text("x"))])

        store.deleteStatus = errSecDecode
        #expect(throws: AtRestError.keychainFailed(errSecDecode)) { _ = try rig.sealer.open(seal) }
        store.deleteStatus = errSecInteractionNotAllowed
        #expect(throws: AtRestError.interrupted(errSecInteractionNotAllowed)) { _ = try rig.sealer.open(seal) }
        #expect(items.atRestAccounts.count == 1, "o item recusado pelo apagar não pode ter sumido")
        store.deleteStatus = nil
        #expect(try rig.sealer.open(seal).map(plain) == ["x"])
        #expect(items.atRestAccounts.isEmpty)
    }

    // MARK: - o `opensWithItem`: a ordem do abrir do guardião do app (§37.3, a tabela do abrir)

    @Test("opensWithItem: falso com a SUK quente (a chave embrulhada pela SUK), verdadeiro com a SUK fria (a chave no item próprio)")
    func opensWithItemFollowsWhereTheKeyIs() throws {
        let warm = makeRig()
        _ = try warm.suk.key()
        let wrapped = try warm.sealer.seal([("leitura", "texto", text("x"))])
        #expect(wrapped.opensWithItem == false, "a SUK quente: a chave está embrulhada, o abrir é pelo cache")

        let cold = makeRig()
        let itemSeal = try cold.sealer.seal([("leitura", "texto", text("x"))])
        #expect(itemSeal.opensWithItem == true, "a SUK fria: a chave está no item próprio, o abrir é pela marca")
    }

    @Test("o embrulho que não confere (SUK trocada ou embrulho adulterado) lança notMatching")
    func tamperedWrapThrowsNotMatching() throws {
        let rig = makeRig()
        _ = try rig.suk.key()
        let seal = try rig.sealer.seal([("leitura", "texto", text("x"))])
        guard case .wrapped(let blob) = seal.key else { Issue.record("esperava o embrulho"); return }
        var flipped = [UInt8](blob)
        flipped[flipped.count / 2] ^= 0x01

        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(AtRestSeal(key: .wrapped(Data(flipped)), entries: seal.entries)) }
        var cipher = [UInt8](try #require(seal.entries.first).sealed)   // SEM index: o append ausente (mutante) dá `entries` vazio → RED, nunca crash
        cipher[cipher.count / 2] ^= 0x01
        let bad = AtRestSeal(key: seal.key, entries: [.init(owner: "leitura", field: "texto", sealed: Data(cipher))])
        #expect(throws: AtRestError.notMatching) { _ = try rig.sealer.open(bad) }
    }

    // MARK: - os conjuntos fixos da §37.2

    @Test("dono e campo aceitos são exatamente os seis e os cinco da spec: nenhum a mais (o sexto dono, `arquivo.aberto`: a guarda do arquivo aberto, decisão do dono de 18/11, TASK-129)")
    func setsAreExactlyTheSpecifiedOnes() {
        #expect(AtRestSealer.owners == ["compor.pager", "compor.lista", "compor.vaga", "leitura", "pareamento", "arquivo.aberto"])
        #expect(AtRestSealer.fields == ["texto", "chave", "wire", "convite", "audio"])
    }
}
