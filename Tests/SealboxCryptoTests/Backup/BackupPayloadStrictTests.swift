import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// G4 r25 (K2-1 e K2-3) — o `BackupPayload.decode` é ESTRITO, e cada regra tem o teste dela (antes só o fuzz a pegava): sem sobra,
/// cada flag só 0/1, string em UTF-8 estrito, contagem forjada recusada antes de reservar, a chave retida conhecida; e (K2-1) o
/// `keyId` do cofre e das compartilhadas com 8 B e a chave com 32 B nos DOIS laços. As posições dos campos saem do LAYOUT calculado a
/// partir do material, e o próprio teste o confere contra o `encode` (o cursor termina no fim do payload, e cada flag e contagem lida
/// ali é a do material) — o `visit` do encoder é o oráculo, nunca um offset digitado.
@Suite("BackupPayload.decode — as regras da estrita, uma por uma (K2-1, K2-3)")
struct BackupPayloadStrictTests {
    private static let epochs: [String: UInt32] = ["kemQuantum": 2, "kemClassic": 1, "kemCompact": 1, "signQuantum": 1, "signClassic": 1]

    /// O material com TODOS os campos opcionais e todas as listas preenchidos (cada flag nasce 1, cada lista com itens).
    private func material(hardware: Bool = false,
                          vaultKeyId: Data = Data(repeating: 7, count: 8), vaultKey: SymmetricKey = SymmetricKey(size: .bits256),
                          sharedKeyId: Data = Data(repeating: 9, count: 8), sharedKey: SymmetricKey = SymmetricKey(size: .bits256),
                          retainedKey: RotatableKey = .kemQuantum, retainedMaterial: SymmetricKey = SymmetricKey(size: .bits256),
                          retainedIntroducedAt: UInt32 = 1, retainedRetiredAt: UInt32 = 2,
                          epochs: [String: UInt32]? = nil, drafts: [ExportableDraft]? = nil) -> ExportableKeyMaterial {
        let contact = ExportableContact(
            name: "Contato-unico", bundleWire: Data(repeating: 0xAB, count: 20),
            verificationState: .verified, myEpochKnownToThem: 3, isStaleOnMyKeys: true,
            openingState: ContactOpeningState(
                used: [OpeningRef(mode: 0x03, series: 1), OpeningRef(mode: 0x01, series: 1)],
                reposted: [InviteOpening(key: .compact(Curve25519.KeyAgreement.PrivateKey().publicKey), series: 3)],
                issuedHighWater: [0x03: 2, 0x01: 5]))
        let retained = ExportableRetainedKEMKey(id: OldKeyID(), key: retainedKey, introducedAtEpoch: retainedIntroducedAt,
                                                retiredAtEpoch: retainedRetiredAt, rotatedAt: 1_800_000_000, material: retainedMaterial)
        return ExportableKeyMaterial(
            identityRootPriv: SymmetricKey(size: SymmetricKeySize(bitCount: 512)), kemCompactoPriv: SymmetricKey(size: .bits256),
            kemQuantumPriv: SymmetricKey(size: .bits256), signClassicoPriv: SymmetricKey(size: .bits256),
            signQuantumPriv: hardware ? nil : SymmetricKey(size: .bits256), retainedOldKEMKeys: [retained],
            certEpoch: 2,
            // o conjunto é o do modo (KS14): sem ele o decode recusa pela regra do conjunto, e não pela da flag do `hardware`
            currentKeyEpochs: epochs ?? (hardware ? Dictionary(uniqueKeysWithValues: RotatableKey.operationKeys(for: .hardware).map { ($0.rawValue, UInt32(1)) })
                                       : Self.epochs),
            name: "Nome-unico", hardwareMode: hardware ? .hardware : .software,
            contacts: [contact],
            recoverableVaultKeys: [ExportableVaultKey(keyId: vaultKeyId, name: "Cofre-unico", key: vaultKey)],
            recoverableSharedKeys: [ExportableSharedKey(keyId: sharedKeyId, label: "Grupo-unico", key: sharedKey)],
            recoverableDrafts: drafts ?? [ExportableDraft(id: UUID(), title: "Titulo-unico", customTitle: "Custom-unico",
                                                         content: SymmetricKey(data: Data("texto".utf8)), createdAt: 1_800_000_000, updatedAt: 1_800_000_100)])
    }

    /// Onde cada campo mora no payload do `encode`: os sete booleanos, as nove contagens (com o valor que o material tem) e o prefixo
    /// de cada string.
    private struct Layout {
        var flags: [(name: String, at: Int, expected: UInt8)] = []
        var counts: [(name: String, at: Int, expected: UInt32)] = []
        var strings: [(name: String, at: Int)] = []
        var retainedKeyString = 0
    }

    private func layout(of m: ExportableKeyMaterial, payload: Data) -> Layout {
        var l = Layout()
        var c = 0
        func secret(_ k: SymmetricKey) { c += 4 + k.bitCount / 8 }
        func string(_ name: String, _ s: String) { l.strings.append((name, c)); c += 4 + s.utf8.count }
        secret(m.identityRootPriv); secret(m.kemCompactoPriv); secret(m.kemQuantumPriv); secret(m.signClassicoPriv)
        l.flags.append(("signQuantum", c, m.signQuantumPriv != nil ? 1 : 0)); c += 1
        if let k = m.signQuantumPriv { secret(k) }
        l.counts.append(("retidas", c, UInt32(m.retainedOldKEMKeys.count))); c += 4
        for r in m.retainedOldKEMKeys {
            c += 16
            l.retainedKeyString = c
            string("retida.chave", r.key.rawValue)
            c += 4 + 4 + 8
            secret(r.material)
        }
        c += 4   // certEpoch
        l.counts.append(("épocas", c, UInt32(m.currentKeyEpochs.count))); c += 4
        for (key, _) in m.currentKeyEpochs.sorted(by: { $0.key < $1.key }) { string("época.\(key)", key); c += 4 }
        string("nome", m.name)
        l.flags.append(("hardware", c, m.hardwareMode == .hardware ? 1 : 0)); c += 1
        l.counts.append(("contatos", c, UInt32(m.contacts.count))); c += 4
        for ct in m.contacts {
            string("contato.nome", ct.name)
            c += 4 + ct.bundleWire.count
            l.flags.append(("verificado", c, ct.verificationState == .verified ? 1 : 0)); c += 1
            c += 4
            l.flags.append(("defasado", c, ct.isStaleOnMyKeys ? 1 : 0)); c += 1
            l.counts.append(("usadas", c, UInt32(ct.openingState.used.count))); c += 4 + 5 * ct.openingState.used.count
            l.counts.append(("repostas", c, UInt32(ct.openingState.reposted.count)))
            c += 4 + ct.openingState.reposted.count * (1 + 4 + 4 + 32)   // modo + série + LP(32 B da pública compacta)
            l.counts.append(("marca d'água", c, UInt32(ct.openingState.issuedHighWater.count))); c += 4 + 5 * ct.openingState.issuedHighWater.count
        }
        l.counts.append(("cofre", c, UInt32(m.recoverableVaultKeys.count))); c += 4
        for v in m.recoverableVaultKeys { c += 4 + v.keyId.count; string("cofre.nome", v.name); secret(v.key) }
        l.counts.append(("compartilhadas", c, UInt32(m.recoverableSharedKeys.count))); c += 4
        for s in m.recoverableSharedKeys { c += 4 + s.keyId.count; string("compartilhada.rótulo", s.label); secret(s.key) }
        l.counts.append(("rascunhos", c, UInt32(m.recoverableDrafts.count))); c += 4
        for d in m.recoverableDrafts {
            c += 16
            l.flags.append(("título", c, d.title != nil ? 1 : 0)); c += 1
            if let t = d.title { string("rascunho.título", t) }
            l.flags.append(("título próprio", c, d.customTitle != nil ? 1 : 0)); c += 1
            if let t = d.customTitle { string("rascunho.título próprio", t) }
            secret(d.content)
            l.flags.append(("áudio", c, d.audio != nil ? 1 : 0)); c += 1   // 0x04 (TASK-129, §9.2)
            if let a = d.audio { secret(a) }
            c += 8 + 8
        }
        #expect(c == payload.count, "o layout não fecha com o payload do encode: \(c) ≠ \(payload.count)")
        return l
    }

    private func u32(_ d: Data, at: Int) -> UInt32 { d[at..<at + 4].reduce(0) { $0 << 8 | UInt32($1) } }

    private func patched(_ d: Data, at: Int, _ bytes: [UInt8]) -> Data {
        var out = d
        out.replaceSubrange(at..<at + bytes.count, with: bytes)
        return out
    }

    /// O pacote válido, o layout e o controle: o payload do próprio `encode` decodifica, e o layout confere flags e contagens.
    private func fixture(hardware: Bool = false) throws -> (payload: Data, layout: Layout) {
        let m = material(hardware: hardware)
        let payload = try BackupPayload.encode(m)
        _ = try BackupPayload.decode(payload)
        let l = layout(of: m, payload: payload)
        for f in l.flags { #expect(payload[f.at] == f.expected, "a flag \(f.name) não está onde o layout diz") }
        for c in l.counts { #expect(u32(payload, at: c.at) == c.expected, "a contagem \(c.name) não está onde o layout diz") }
        return (payload, l)
    }

    // MARK: - K2-3: uma regra por teste

    @Test("sem sobra (BackupCrypto.swift, `guard offset == data.endIndex`): o pacote válido mais 1 byte → malformedPayload")
    func trailingByteIsMalformed() throws {
        let (payload, _) = try fixture()
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(payload + Data([0x00])) }
    }

    @Test("flag só 0/1 (`bool()`, o `default: throw`): cada um dos sete booleanos do formato (o do áudio: TASK-129) com o valor 2 → malformedPayload")
    func everyFlagRejectsTwo() throws {
        // nos dois modos: no Software a flag do `hardware` = 2 já cai pela regra do conjunto de épocas; no Hardware (flag 1, conjunto
        // do modo) só a regra da flag a recusa
        for hardware in [false, true] {
            let (payload, l) = try fixture(hardware: hardware)
            #expect(l.flags.count == 7)
            for f in l.flags {
                let bad = patched(payload, at: f.at, [2])
                #expect(throws: BackupCryptoError.malformedPayload, "a flag \(f.name) = 2 foi aceita (hardware: \(hardware))") {
                    try BackupPayload.decode(bad)
                }
            }
        }
    }

    @Test("UTF-8 estrito (`string()`): o byte 0xFF no começo de cada string do formato → malformedPayload")
    func invalidUTF8InAnyStringIsMalformed() throws {
        let (payload, l) = try fixture()
        #expect(l.strings.count == 12)   // retida, 5 épocas, nome, contato, cofre, compartilhada, 2 títulos
        for s in l.strings {
            let bad = patched(payload, at: s.at + 4, [0xFF])
            #expect(throws: BackupCryptoError.malformedPayload, "a string \(s.name) com 0xFF foi aceita") { try BackupPayload.decode(bad) }
        }
    }

    @Test("a contagem forjada (`itemCount`, o guard contra os bytes restantes): 0xFFFFFFFF em cada uma das nove listas → malformedPayload")
    func forgedCountIsMalformedInEveryList() throws {
        let (payload, l) = try fixture()
        #expect(l.counts.count == 9)
        for c in l.counts {
            let bad = patched(payload, at: c.at, [0xFF, 0xFF, 0xFF, 0xFF])
            #expect(throws: BackupCryptoError.malformedPayload, "a lista \(c.name) com 0xFFFFFFFF foi aceita") { try BackupPayload.decode(bad) }
        }
    }

    @Test("a retida de chave desconhecida (`RotatableKey(rawValue:)`): a chave \"foo\" → malformedPayload; a mesma reescrita com a chave de volta decodifica")
    func unknownRetainedKeyIsMalformed() throws {
        let (payload, l) = try fixture()
        let known = RotatableKey.kemQuantum.rawValue
        func rewriting(_ key: String) -> Data {
            var out = payload[..<l.retainedKeyString]
            out += BE.u32(UInt32(key.utf8.count)) + Data(key.utf8)
            out += payload[(l.retainedKeyString + 4 + known.utf8.count)...]
            return Data(out)
        }
        _ = try BackupPayload.decode(rewriting(known))   // controle: a reescrita em si não quebra o payload
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(rewriting("foo")) }
    }

    // MARK: - R28 K2-2: a retida só é .kemQuantum ou .kemCompact, com 32 B e a época de entrada antes da de saída

    @Test("a retida que o exportador nunca produz (`readExportSnapshot` só filtra .kemQuantum e .kemCompact; o material é a seed X-Wing ou o raw X25519, 32 B; a retirada vem depois da entrada): as duas chaves válidas decodificam; .kemClassic, 31 B, 33 B e as épocas iguais ou invertidas → malformedPayload")
    func retainedKeyTypeSizeAndEpochsAreStrict() throws {
        for key in [RotatableKey.kemQuantum, .kemCompact] {
            let decoded = try BackupPayload.decode(try BackupPayload.encode(material(retainedKey: key)))
            #expect(decoded.retainedOldKEMKeys.first?.key == key, "a retida \(key) válida não decodificou")
        }
        let bad: [(String, ExportableKeyMaterial)] = [
            ("chave .kemClassic", material(retainedKey: .kemClassic)),
            ("chave .signClassic", material(retainedKey: .signClassic)),
            ("material de 31 B", material(retainedMaterial: SymmetricKey(size: SymmetricKeySize(bitCount: 248)))),
            ("material de 33 B", material(retainedMaterial: SymmetricKey(size: SymmetricKeySize(bitCount: 264)))),
            ("épocas invertidas (entrada 3, saída 2)", material(retainedIntroducedAt: 3, retainedRetiredAt: 2)),
            ("épocas iguais (2 e 2)", material(retainedIntroducedAt: 2, retainedRetiredAt: 2)),
        ]
        for (what, m) in bad {
            let payload = try BackupPayload.encode(m)   // o `visit` não valida: o pacote autêntico sai
            #expect(throws: BackupCryptoError.malformedPayload, "a retida com \(what) foi aceita") { try BackupPayload.decode(payload) }
        }
    }

    // MARK: - K2-1: o tamanho do keyId e da chave, nos dois laços

    @Test("o cofre e as compartilhadas: keyId com 7 ou 9 B, ou chave com 16 B → malformedPayload; o válido (8 B e 32 B) restaura")
    func keyIdAndKeySizesAreStrictInBothLoops() throws {
        let short = SymmetricKey(size: SymmetricKeySize(bitCount: 128))
        let valid = try BackupPayload.decode(try BackupPayload.encode(material()))
        #expect(valid.recoverableVaultKeys.first?.keyId.count == SBXVCodec.keyIdLength)
        #expect(valid.recoverableSharedKeys.first?.keyId.count == SBXVCodec.keyIdLength)
        let bad: [(String, ExportableKeyMaterial)] = [
            ("cofre, keyId de 7 B", material(vaultKeyId: Data(repeating: 7, count: 7))),
            ("cofre, keyId de 9 B", material(vaultKeyId: Data(repeating: 7, count: 9))),
            ("cofre, chave de 16 B", material(vaultKey: short)),
            ("compartilhada, keyId de 7 B", material(sharedKeyId: Data(repeating: 9, count: 7))),
            ("compartilhada, keyId de 9 B", material(sharedKeyId: Data(repeating: 9, count: 9))),
            ("compartilhada, chave de 16 B", material(sharedKey: short)),
        ]
        for (what, m) in bad {
            let payload = try BackupPayload.encode(m)   // o `visit` não valida tamanho: o pacote autêntico sai
            #expect(throws: BackupCryptoError.malformedPayload, "\(what) foi restaurado") { try BackupPayload.decode(payload) }
        }
    }

    // MARK: - G4 r31, K2-1: o modo e a entrada do estado de abertura, estritos como a época repetida

    private func at(_ l: Layout, _ name: String) throws -> Int { try #require(l.counts.first { $0.name == name }).at }

    @Test("a entrada `usada` repetida (`guard used.insert(…).inserted`): o modo 3 trocado por 1 dá (1, 1) duas vezes → malformedPayload; o controle (o byte reescrito com o mesmo valor) decodifica")
    func repeatedUsedEntryIsMalformed() throws {
        let (payload, l) = try fixture()
        let first = try at(l, "usadas") + 4
        let i = try #require((0..<2).first { payload[first + 5 * $0] == 0x03 }, "a montagem não tem a entrada de modo 3")
        _ = try BackupPayload.decode(patched(payload, at: first + 5 * i, [0x03]))
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(patched(payload, at: first + 5 * i, [0x01])) }
    }

    @Test("o modo repetido da marca d'água (`guard high.updateValue(…) == nil`): o modo 3 trocado por 1 → malformedPayload")
    func repeatedHighWaterModeIsMalformed() throws {
        let (payload, l) = try fixture()
        let first = try at(l, "marca d'água") + 4
        let i = try #require((0..<2).first { payload[first + 5 * $0] == 0x03 }, "a montagem não tem a entrada de modo 3")
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(patched(payload, at: first + 5 * i, [0x01])) }
    }

    @Test("o modo fora de {1, 2, 3} nos três laços do contato (`usadas`, `repostas`, `marca d'água`): 0x00 e 0x04 → malformedPayload")
    func modeOutsideOneToThreeIsMalformedInEveryLoop() throws {
        let (payload, l) = try fixture()
        for name in ["usadas", "repostas", "marca d'água"] {
            let modeAt = try at(l, name) + 4   // o primeiro item de cada lista: o byte do modo vem na frente
            for bad: UInt8 in [0x00, 0x04] {
                #expect(throws: BackupCryptoError.malformedPayload, "\(name) com o modo \(bad) foi aceita") {
                    try BackupPayload.decode(patched(payload, at: modeAt, [bad]))
                }
            }
        }
    }

    @Test("a `reposta` cuja pública a prova da §19.16.11 recusa (`SessionKEM.validate`, como o `InviteOpening(reposted:mode:)`): a pública compacta zero (ponto de ordem baixa, que passa no parse) → malformedPayload")
    func repostedKeyMustPassTheProofOperation() throws {
        let (payload, l) = try fixture()
        let keyAt = try at(l, "repostas") + 4 + 1 + 4 + 4   // modo + série + o prefixo do LP
        let zero = patched(payload, at: keyAt, [UInt8](repeating: 0, count: 32))
        let parsed = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(count: 32))
        #expect(throws: SessionKEMError.invalidKey) { try SessionKEM.validate(.compact(parsed)) }   // a premissa: o parse aceita e a prova recusa
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(zero) }
    }

    // MARK: - TASK-117 (U1), KO3: o decode dos rascunhos aceita EXATAMENTE o que o decode aceita

    /// Três rascunhos: o 1º com os dois títulos, o 2º só com o título, o 3º só com o título próprio. Cada rodada do KO3 pede um
    /// conjunto (nenhum, todos, só o 1º): o título e o título próprio de um rascunho PULADO e de um pedido entram no corpus.
    private static func threeDrafts() -> [ExportableDraft] {
        [ExportableDraft(id: UUID(), title: "Titulo-um", customTitle: "Custom-um", content: SymmetricKey(data: Data("primeiro".utf8)),
                         createdAt: 1_800_000_000, updatedAt: 1_800_000_100),
         ExportableDraft(id: UUID(), title: "Titulo-dois", customTitle: nil, content: SymmetricKey(size: .bits256),
                         createdAt: 1_800_000_200, updatedAt: 1_800_000_300),
         ExportableDraft(id: UUID(), title: nil, customTitle: "Custom-tres", content: SymmetricKey(data: Data(repeating: 0xAB, count: 48)),
                         createdAt: 1_800_000_400, updatedAt: 1_800_000_500)]
    }

    /// Os rascunhos iguais campo a campo, o conteúdo pelos bytes (comparação de TESTE).
    private func sameDrafts(_ a: [ExportableDraft], _ b: [ExportableDraft]) -> Bool {
        a.count == b.count && zip(a, b).allSatisfy { x, y in
            x.id == y.id && x.title == y.title && x.customTitle == y.customTitle && x.createdAt == y.createdAt && x.updatedAt == y.updatedAt
                && x.content.withUnsafeBytes { Data($0) } == y.content.withUnsafeBytes { Data($0) }
        }
    }

    @Test("TASK-117 U1, KO3 — o corpus: o válido devolve os rascunhos do decode filtrados por `ids`; o truncado, o comprimento forjado, a contagem forjada, o byte a mais, o UTF-8 inválido em CADA string, a flag 2 em CADA flag e cada recusa semântica do decode são recusados também pelo decode dos rascunhos, com os rascunhos pulados e com os pedidos")
    func draftsDecodeRefusesTheWholeCorpus() throws {
        let drafts = Self.threeDrafts()
        let m = material(drafts: drafts)
        let payload = try BackupPayload.encode(m)
        let l = layout(of: m, payload: payload)
        // as flags: as 4 fixas (signQuantum, hardware, verificado, defasado) + 3 por rascunho (título, título próprio, áudio: TASK-129, §9.2)
        #expect(l.strings.count == 14 && l.flags.count == 13 && l.counts.count == 9, "o layout dos três rascunhos não é o esperado")
        let requests: [Set<UUID>] = [[], Set(drafts.map(\.id)), [drafts[0].id]]

        // o válido: o decode dos rascunhos devolve os do decode inteiro filtrados por `ids`, na ordem do pacote
        let full = try BackupPayload.decode(payload)
        for ids in requests + [[drafts[1].id, drafts[2].id], [UUID()]] {
            let got = try BackupPayload.decodeDrafts(payload, ids: ids)
            #expect(sameDrafts(got, full.recoverableDrafts.filter { ids.contains($0.id) }), "o válido, pedido \(ids.count) id(s): os rascunhos divergem")
        }

        var corpus: [(String, Data)] = []
        // o enquadramento: o truncado em todo comprimento, o comprimento forjado de cada string, a contagem forjada de cada lista, o byte a mais
        corpus += (0..<payload.count).map { ("truncado em \($0) B", payload.prefix($0)) }
        corpus += l.strings.map { ("o comprimento de \($0.name) forjado", patched(payload, at: $0.at, [0xFF, 0xFF, 0xFF, 0xFF])) }
        corpus += l.counts.map { ("a contagem de \($0.name) forjada", patched(payload, at: $0.at, [0xFF, 0xFF, 0xFF, 0xFF])) }
        corpus.append(("um byte a mais", payload + Data([0x00])))
        // o UTF-8 inválido em cada string (as retidas, as épocas, o nome, o contato, o cofre, a compartilhada e os títulos dos três rascunhos)
        corpus += l.strings.map { ("\($0.name) fora do UTF-8", patched(payload, at: $0.at + 4, [0xFF])) }
        // a flag 2 em cada flag, nos dois modos (no Hardware, a flag do `hardware` = 1 é a do conjunto: só a regra da flag a recusa)
        corpus += l.flags.map { ("a flag \($0.name) = 2", patched(payload, at: $0.at, [2])) }
        let hm = material(hardware: true, drafts: drafts)
        let hp = try BackupPayload.encode(hm)
        _ = try BackupPayload.decode(hp)   // controle: o válido do modo Hardware decodifica
        corpus += layout(of: hm, payload: hp).flags.map { ("a flag \($0.name) = 2 (Hardware)", patched(hp, at: $0.at, [2])) }
        // as recusas semânticas: as retidas (a chave, o tamanho, as épocas), os cofres e as compartilhadas (o keyId e a chave de 256 bits)
        let short = SymmetricKey(size: SymmetricKeySize(bitCount: 128))
        let semantic: [(String, ExportableKeyMaterial)] = [
            ("a retida .kemClassic", material(retainedKey: .kemClassic, drafts: drafts)),
            ("a retida .signClassic", material(retainedKey: .signClassic, drafts: drafts)),
            ("a retida de 31 B", material(retainedMaterial: SymmetricKey(size: SymmetricKeySize(bitCount: 248)), drafts: drafts)),
            ("a retida de 33 B", material(retainedMaterial: SymmetricKey(size: SymmetricKeySize(bitCount: 264)), drafts: drafts)),
            ("a retida com as épocas invertidas", material(retainedIntroducedAt: 3, retainedRetiredAt: 2, drafts: drafts)),
            ("a retida com as épocas iguais", material(retainedIntroducedAt: 2, retainedRetiredAt: 2, drafts: drafts)),
            ("o cofre com keyId de 7 B", material(vaultKeyId: Data(repeating: 7, count: 7), drafts: drafts)),
            ("o cofre com keyId de 9 B", material(vaultKeyId: Data(repeating: 7, count: 9), drafts: drafts)),
            ("o cofre com chave de 16 B", material(vaultKey: short, drafts: drafts)),
            ("a compartilhada com keyId de 7 B", material(sharedKeyId: Data(repeating: 9, count: 7), drafts: drafts)),
            ("a compartilhada com keyId de 9 B", material(sharedKeyId: Data(repeating: 9, count: 9), drafts: drafts)),
            ("a compartilhada com chave de 16 B", material(sharedKey: short, drafts: drafts)),
            // as épocas: o conjunto que não é o do modo (a faltar, a mais desconhecida, a de outro modo)
            ("as épocas sem a signClassic", material(epochs: Self.epochs.filter { $0.key != "signClassic" }, drafts: drafts)),
            ("as épocas com a desconhecida \"x\"", material(epochs: Self.epochs.merging(["x": 1]) { a, _ in a }, drafts: drafts)),
            ("as épocas com a kemQuantumHW no Software", material(epochs: Self.epochs.merging([RotatableKey.kemQuantumHW.rawValue: 2]) { a, _ in a },
                                                                  drafts: drafts)),
        ]
        for (what, bad) in semantic { corpus.append((what, try BackupPayload.encode(bad))) }   // o `visit` não valida: o pacote autêntico sai
        // a chave retida desconhecida («foo» no lugar de «kemQuantum»)
        let known = RotatableKey.kemQuantum.rawValue
        corpus.append(("a retida de chave \"foo\"", Data(payload[..<l.retainedKeyString] + BE.u32(3) + Data("foo".utf8)
                                                         + payload[(l.retainedKeyString + 4 + known.utf8.count)...])))
        // a época repetida: «kemClassic» reescrita como «kemCompact» (o mesmo tamanho; o conjunto do Set não a vê)
        let classic = try #require(l.strings.first { $0.name == "época.kemClassic" }).at
        corpus.append(("a época kemCompact repetida", patched(payload, at: classic + 4, Array("kemCompact".utf8))))
        // o contato: a usada e o modo da marca d'água repetidos, o modo fora de {1, 2, 3} nos três laços, a reposta que não é chave e a que a prova recusa
        let usedAt = try at(l, "usadas") + 4, highAt = try at(l, "marca d'água") + 4, repostAt = try at(l, "repostas") + 4
        let usedThree = try #require((0..<2).first { payload[usedAt + 5 * $0] == 0x03 }, "a montagem não tem a usada de modo 3")
        let highThree = try #require((0..<2).first { payload[highAt + 5 * $0] == 0x03 }, "a montagem não tem a marca d'água de modo 3")
        corpus.append(("a usada repetida", patched(payload, at: usedAt + 5 * usedThree, [0x01])))
        corpus.append(("o modo da marca d'água repetido", patched(payload, at: highAt + 5 * highThree, [0x01])))
        for (name, modeAt) in [("usadas", usedAt), ("repostas", repostAt), ("marca d'água", highAt)] {
            for bad: UInt8 in [0x00, 0x04] { corpus.append(("\(name) com o modo \(bad)", patched(payload, at: modeAt, [bad]))) }
        }
        corpus.append(("a reposta de modo 1 (32 B não são uma P-256 comprimida)", patched(payload, at: repostAt, [0x01])))
        corpus.append(("a reposta com a pública zero", patched(payload, at: repostAt + 1 + 4 + 4, [UInt8](repeating: 0, count: 32))))

        for (what, bad) in corpus {
            #expect(throws: BackupCryptoError.malformedPayload, "\(what): o decode inteiro (o controle) aceitou") { try BackupPayload.decode(bad) }
            for ids in requests {
                #expect(throws: BackupCryptoError.malformedPayload, "\(what): o decode dos rascunhos (pedido \(ids.count) id(s)) aceitou o que o inteiro recusa") {
                    try BackupPayload.decodeDrafts(bad, ids: ids)
                }
            }
        }
    }
}
