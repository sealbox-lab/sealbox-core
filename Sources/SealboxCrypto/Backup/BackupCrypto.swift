import CryptoKit
import Foundation
import Security

/// Erros da cifragem do backup — gêmeos do cofre onde a semântica coincide; o `commitmentMismatch`
/// (frase errada para ESTE pacote) é distinto do `decryptionFailed` (pacote adulterado).
@_spi(SealboxInternal) public enum BackupCryptoError: Error, Equatable {
    case commitmentMismatch    // a chave derivada não produziu este commitment — frase errada (N7)
    case decryptionFailed      // AEAD falhou (tamper no box/AAD)
    case sealFailed            // combined indisponível (inatingível com nonce padrão — anti-regressão)
    case malformedPayload      // decifrou mas o conteúdo interno não decodifica (o payload binário do `BackupPayload`)
    case packageTooLarge       // acima do teto do pacote (`BackupPackage.maxBytes`), antes de qualquer parse (TASK-117, `openDrafts`)
}

/// Cifragem do `BackupPackage` (§12): **simétrica e committing, NUNCA KEM/HPKE** (ovo-e-galinha:
/// a privada do KEM estaria dentro do backup). `key ‖ commitment = Argon2id(frase, sal, tag=64B)`
/// — o commitment vem do PRÓPRIO KDF (§12; a diferença para o §12.5/UtC-HKDF, onde a chave é
/// aleatória e não passa por KDF de senha) — verificado CONSTANT-TIME antes de decifrar. PQ por
/// construção (AEAD simétrico; Grover só corta pela metade). **Roda SÓ no app principal** (m=64MiB
/// é o custo que o app principal paga, o único processo do produto — §12, restrição de runtime; calibrado na F2-A, `SBXKCodec.kdfMemoryKiB`).
@_spi(SealboxInternal) public struct BackupCrypto {
    private let codec = SBXKCodec()
    private let kdf: any KeyDerivation
    private let random: SecureRandom

    /// O kdf SEM default (F6.1): o sodium não existe neste módulo — quem monta injeta
    /// (produção: o make do umbrella com Argon2id; o core, sem o sodium: sem impl por construção). O `random` (o sal) entra só para o
    /// teste do caminho de falha (G4 r23, KC1).
    @_spi(SealboxInternal) public init(kdf: any KeyDerivation, random: SecureRandom = .system) {
        self.kdf = kdf
        self.random = random
    }

    /// Cifra o material no container SBXK derivando da FRASE com sal NOVO (o backup manual).
    /// `aeadID` é a agilidade da spec (§12 lista AES-GCM e ChaCha no header): a casa EMITE 0x01
    /// por default; o decode aceita ambos.
    @_spi(SealboxInternal) public func seal(_ material: ExportableKeyMaterial, protectedBy secret: BackupSecret,
              aeadID: UInt8 = SBXKCodec.aeadAESGCM) throws -> Data {
        let salt = try random.bytes(16)
        let (kEnc, commitment) = try derive(secret: secret, salt: salt)
        return try seal(material, kEnc: kEnc, commitment: commitment, salt: salt, aeadID: aeadID)
    }

    /// O caminho do AUTOMÁTICO (§12): K/commitment/sal vêm do CACHE (derivados 1× no enable; sal
    /// ESTÁVEL) — re-sela com nonce novo sem pedir a frase. MESMO container/AAD do manual.
    @_spi(SealboxInternal) public func seal(_ material: ExportableKeyMaterial, kEnc: SymmetricKey, commitment: Data, salt: Data,
              aeadID: UInt8 = SBXKCodec.aeadAESGCM) throws -> Data {
        let header = codec.header(aeadID: aeadID, salt: salt, commitment: commitment)
        let aad = SBXKCodec.aad(aeadID: aeadID, salt: salt, commitment: commitment)
        var plaintext = try BackupPayload.encode(material)
        defer { plaintext.secureScrub() }   // o payload transiente carrega TODOS os segredos
        let box: Data
        switch aeadID {
        case SBXKCodec.aeadAESGCM:
            guard let combined = try AES.GCM.seal(plaintext, using: kEnc, authenticating: aad).combined else {
                throw BackupCryptoError.sealFailed
            }
            box = combined
        case SBXKCodec.aeadChaCha:
            box = try ChaChaPoly.seal(plaintext, using: kEnc, authenticating: aad).combined
        default:
            throw SBXKDecodeError.unsupportedAEAD(aeadID)
        }
        return header + box
    }

    @_spi(SealboxInternal) public func open(_ package: Data, using secret: BackupSecret) throws -> ExportableKeyMaterial {
        let c = try codec.decode(package)   // ESTRITO: params fixados conferidos ANTES de derivar
        let (kEnc, commitment) = try derive(secret: secret, salt: c.salt)
        guard isConstantTimeEqual(commitment, c.commitment) else {
            throw BackupCryptoError.commitmentMismatch   // frase errada — ANTES do AEAD (N7)
        }
        return try decrypt(c, kEnc: kEnc) { try BackupPayload.decode($0, version: c.version) }   // a versão LIDA (0x03 sem áudio, 0x04 com)
    }

    /// TASK-117 (U1): abre o pacote do AUTOMÁTICO com a chave GUARDADA (o blob `sal ‖ K ‖ commitment` do Keychain, o mesmo do selo do
    /// automático), sem a frase, e devolve SÓ os rascunhos. O sal e o commitment do cabeçalho têm de ser os guardados (o pacote de outro
    /// ligar, ou o do restore por frase, tem outro sal) — conferidos ANTES do AEAD, como o commitment da frase no `open(_:using:)`. O
    /// `box` é um texto cifrado só (o AEAD não decifra um trecho): decifra-se inteiro no mesmo buffer zerado do `open(_:using:)` e se
    /// DECODIFICA só a seção dos rascunhos (`BackupPayload.decodeDrafts`, que recusa o que o `decode` recusa): nenhuma chave privada nem
    /// contato das seções anteriores se constrói, e dos rascunhos só os de `ids` voltam (a chave do conteúdo só nasce para eles).
    @_spi(SealboxInternal) public func openDrafts(_ package: Data, kEnc: SymmetricKey, commitment: Data, salt: Data,
                                                  ids: Set<UUID>) throws -> [ExportableDraft] {
        guard package.count <= BackupPackage.maxBytes else { throw BackupCryptoError.packageTooLarge }   // o teto da leitura, inclusivo
        let c = try codec.decode(package)   // ESTRITO: magic, versão, AEAD e params conferidos
        guard isConstantTimeEqual(salt, c.salt), isConstantTimeEqual(commitment, c.commitment) else {
            throw BackupCryptoError.commitmentMismatch   // outra chave guardada — ANTES do AEAD
        }
        return try decrypt(c, kEnc: kEnc) { try BackupPayload.decodeDrafts($0, ids: ids, version: c.version) }
    }

    /// O comum das duas aberturas: o AEAD do `box` com a AAD do cabeçalho e o `decode` sobre o plaintext, que carrega TODOS os segredos e
    /// é zerado em todo caminho de saída (o `defer` nasce junto com ele, antes de qualquer `throw` do decode).
    private func decrypt<T>(_ c: SBXKContainer, kEnc: SymmetricKey, _ decode: (Data) throws -> T) throws -> T {
        var plaintext: Data
        do {
            switch c.aeadID {
            case SBXKCodec.aeadAESGCM:
                plaintext = try AES.GCM.open(try AES.GCM.SealedBox(combined: c.box), using: kEnc, authenticating: c.aad)
            case SBXKCodec.aeadChaCha:
                plaintext = try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: c.box), using: kEnc, authenticating: c.aad)
            default:
                throw BackupCryptoError.decryptionFailed   // inatingível (decode barra) — anti-regressão
            }
        } catch {
            throw BackupCryptoError.decryptionFailed
        }
        defer { plaintext.secureScrub() }
        return try decode(plaintext)
    }

    /// `key(32) ‖ commitment(32) = Argon2id(frase, sal, params do `SBXKCodec`, tag=64B)` — §12;
    /// m/t vêm do CODEC (dono único do wire): a derivação e o header nunca divergem.
    /// `internal` (não-private): o enable do auto-backup deriva 1× com SAL ESTÁVEL e cacheia
    /// (§12 — "K derivada uma vez e cacheada; re-cifra com K + novo nonce"); o dono da derivação
    /// continua sendo este tipo.
    @_spi(SealboxInternal) public func derive(secret: BackupSecret, salt: Data) throws -> (kEnc: SymmetricKey, commitment: Data) {
        var password = secret.withBytes { Data($0) }
        defer { password.secureScrub() }
        let tag = try kdf.deriveKey(password: password, salt: salt,
                                    iterations: SBXKCodec.kdfIterations,
                                    memoryKiB: SBXKCodec.kdfMemoryKiB, tagLength: 64)
        var tagBytes = tag.withUnsafeBytes { Data($0) }
        defer { tagBytes.secureScrub() }
        return (SymmetricKey(data: tagBytes.prefix(32)), Data(tagBytes.suffix(32)))
    }
}

/// Serialização INTERNA do plaintext do SBXK — **BINÁRIA à mão** desde a v0x02 (revisão
/// adversarial 04/07: o JSON da v0x01 materializava uma `String` base64 NÃO-ZERÁVEL por
/// campo-segredo DENTRO do `JSONEncoder`, a cada auto-backup — fora do alcance de qualquer
/// scrub nosso). Agora cada segredo flui `SymmetricKey → withUnsafeBytes → buffer final`
/// (encode) e `slice-do-plaintext → SymmetricKey` (decode) — ZERO transiente intermediário
/// nosso, e o plaintext único é scrubbed pelo chamador (`BackupCrypto`). Não é wire público,
/// nada o assina (canonicidade não exigida); versionado pelo `version` do SBXK (0x04 = a versão corrente, o áudio do rascunho, TASK-129 §9.2; 0x03 = as
/// aberturas do contato, §19.15, ainda lida, sem áudio; o 0x01/JSON e o 0x02 falham FECHADO em `unsupportedVersion`).
/// Forma: campos em ORDEM FIXA; LP(u32 BE) em campos variáveis; listas = count(u32) + itens;
/// opcionais = flag(u8 0/1) + valor; strings UTF-8 ESTRITAS (inválida → `malformedPayload`).
enum BackupPayload {

    /// Visita os campos na ORDEM DO FORMATO, emitindo cada pedaço — o MESMO caminho mede
    /// (1ª passada) e escreve (2ª): tamanho e conteúdo nunca divergem por construção.
    private static func visit(_ m: ExportableKeyMaterial, _ emit: (UnsafeRawBufferPointer) -> Void) {
        func put(_ data: Data) { data.withUnsafeBytes { emit($0) } }
        func putU8(_ v: UInt8) { put(Data([v])) }
        func putU32(_ v: UInt32) { put(BE.u32(v)) }
        func putU64(_ v: UInt64) { put(BE.u64(v)) }
        func putLP(_ data: Data) { putU32(UInt32(data.count)); put(data) }
        func putString(_ s: String) { putLP(Data(s.utf8)) }
        // O segredo vai DIRETO do SymmetricKey pro emit — nenhum Data intermediário nosso.
        func putSecret(_ key: SymmetricKey) {
            putU32(UInt32(key.withUnsafeBytes { $0.count }))
            key.withUnsafeBytes { emit($0) }
        }
        func putBool(_ b: Bool) { putU8(b ? 1 : 0) }
        func putUUID(_ id: UUID) {
            withUnsafeBytes(of: id.uuid) { emit($0) }
        }
        func putOptionalString(_ s: String?) {
            putBool(s != nil)
            if let s { putString(s) }
        }

        putSecret(m.identityRootPriv)
        putSecret(m.kemCompactoPriv)
        putSecret(m.kemQuantumPriv)
        putSecret(m.signClassicoPriv)
        putBool(m.signQuantumPriv != nil)
        if let k = m.signQuantumPriv { putSecret(k) }
        putU32(UInt32(m.retainedOldKEMKeys.count))
        for r in m.retainedOldKEMKeys {
            putUUID(r.id); putString(r.key.rawValue)
            putU32(r.introducedAtEpoch); putU32(r.retiredAtEpoch); putU64(r.rotatedAt)
            putSecret(r.material)
        }
        putU32(m.certEpoch)
        let epochs = m.currentKeyEpochs.sorted { $0.key < $1.key }   // ordem estável (dict não tem)
        putU32(UInt32(epochs.count))
        for (key, value) in epochs { putString(key); putU32(value) }
        putString(m.name)
        putBool(m.hardwareMode == .hardware)
        putU32(UInt32(m.contacts.count))
        for c in m.contacts {
            putString(c.name); putLP(c.bundleWire)
            putBool(c.verificationState == .verified)
            putU32(c.myEpochKnownToThem); putBool(c.isStaleOnMyKeys)
            // aberturas do contato (§19.15): usadas ‖ repostas ‖ marca d'água — ordem estável (o dicionário não tem)
            let used = c.openingState.used.sorted { ($0.mode, $0.series) < ($1.mode, $1.series) }
            putU32(UInt32(used.count))
            for u in used { putU8(u.mode); putU32(u.series) }
            putU32(UInt32(c.openingState.reposted.count))
            for r in c.openingState.reposted { putU8(r.key.modeTag); putU32(r.series); putLP(r.key.rawRepresentation) }
            let high = c.openingState.issuedHighWater.sorted { $0.key < $1.key }
            putU32(UInt32(high.count))
            for h in high { putU8(h.key); putU32(h.value) }
        }
        putU32(UInt32(m.recoverableVaultKeys.count))
        for v in m.recoverableVaultKeys { putLP(v.keyId); putString(v.name); putSecret(v.key) }
        putU32(UInt32(m.recoverableSharedKeys.count))
        for s in m.recoverableSharedKeys { putLP(s.keyId); putString(s.label); putSecret(s.key) }
        putU32(UInt32(m.recoverableDrafts.count))
        for d in m.recoverableDrafts {
            putUUID(d.id); putOptionalString(d.title); putOptionalString(d.customTitle)
            putSecret(d.content)   // texto puro do usuário OU SBXV — segredo igual (B2-a)
            putU8(d.audio == nil ? 0 : BackupPayload.sealedAudioFlag)   // 0x04 (§16.3.1): o flag 2 do áudio selado, segredo como o conteúdo
            if let a = d.audio { putSecret(a) }
            putU64(d.createdAt); putU64(d.updatedAt)
        }
    }

    @_spi(SealboxInternal) public static func encode(_ m: ExportableKeyMaterial) throws -> Data {
        var total = 0
        visit(m) { total += $0.count }
        var out = Data(count: total)   // alocado INTEIRO upfront: nenhum append realoca prefixo órfão
        var written = 0
        out.withUnsafeMutableBytes { dst in
            var at = 0
            visit(m) { src in
                guard src.count > 0 else { return }
                precondition(at + src.count <= total)   // trava da invariante medição==escrita —
                dst.baseAddress!.advanced(by: at).copyMemory(from: src.baseAddress!, byteCount: src.count)
                at += src.count
            }
            written = at
        }
        precondition(written == total)   // — uma edição futura que quebre a pureza do visit TRAVA, não corrompe
        return out
    }

    /// `version`: a do SBXK lido (`SBXKCodec.readableVersions`); só o 0x04 lê o par flag/áudio do rascunho (TASK-129, §9.2).
    @_spi(SealboxInternal) public static func decode(_ data: Data, version: UInt8 = SBXKCodec.version) throws -> ExportableKeyMaterial {
        guard let material = try read(data, draftsOnly: false, ids: nil, version: version).material else {
            throw BackupCryptoError.malformedPayload   // inatingível: com `draftsOnly: false` o material sempre nasce — anti-regressão
        }
        return material
    }

    /// TASK-117 (U1): SÓ os rascunhos, pelo MESMO caminho do `decode`, que recusa exatamente o que ele recusa (o parse estrito: comprimentos,
    /// contagens, flags, modos, tamanhos de chave, épocas, o UTF-8 dos nomes, a pública reposta construída e provada, a sobra). As seções
    /// anteriores não se materializam: nenhuma `SymmetricKey` das privadas, das retidas, dos cofres e das compartilhadas, nenhum contato,
    /// nenhum material. O que a conferência constrói (o nome em `String`, a pública reposta) é descartado na hora; nenhum é segredo. Dos
    /// rascunhos, só os de `ids` voltam; os outros se conferem como no `decode` e se pulam, sem a chave do conteúdo.
    static func decodeDrafts(_ data: Data, ids: Set<UUID>, version: UInt8 = SBXKCodec.version) throws -> [ExportableDraft] {
        try read(data, draftsOnly: true, ids: ids, version: version).drafts
    }

    /// `ids`: os rascunhos que voltam (nil: todos, o `decode` inteiro). `version`: a do SBXK; fora das legíveis, `malformedPayload` (o codec já
    /// recusou antes, com `unsupportedVersion`: anti-regressão).
    private static func read(_ data: Data, draftsOnly: Bool, ids: Set<UUID>?,
                             version: UInt8) throws -> (material: ExportableKeyMaterial?, drafts: [ExportableDraft]) {
        guard SBXKCodec.readableVersions.contains(version) else { throw BackupCryptoError.malformedPayload }
        let carriesAudio = version >= 0x04
        // Leitura à MÃO sobre o plaintext (que o BackupCrypto scrubba no defer): range validado e
        // avançado; segredo vira SymmetricKey DIRETO da slice efêmera (cópia da Camada 1 — nenhum
        // Data intermediário nosso morre por ARC com material); público copia com `subdata`.
        var offset = data.startIndex
        func take(_ count: Int) throws -> Range<Int> {
            guard count >= 0, data.endIndex - offset >= count else { throw BackupCryptoError.malformedPayload }
            defer { offset += count }
            return offset..<offset + count
        }
        func u8() throws -> UInt8 {
            guard let byte = data[try take(1)].first else { throw BackupCryptoError.malformedPayload }
            return byte
        }
        func u32() throws -> UInt32 { data[try take(4)].reduce(0) { $0 << 8 | UInt32($1) } }
        func u64() throws -> UInt64 { data[try take(8)].reduce(0) { $0 << 8 | UInt64($1) } }
        func lpRange() throws -> Range<Int> { try take(Int(try u32())) }
        func string() throws -> String {
            guard let s = String(bytes: data[try lpRange()], encoding: .utf8) else {
                throw BackupCryptoError.malformedPayload   // UTF-8 ESTRITO (≥ que o JSON antigo)
            }
            return s
        }
        // O que vem ANTES dos rascunhos se lê por estes: o range se toma e se confere igual nos dois modos; com `draftsOnly`, o valor
        // devolvido é nil — nenhuma `SymmetricKey`, nenhum `Data` (o nome se constrói para conferir o UTF-8 e se solta na hora) (TASK-117, U1).
        func key() throws -> SymmetricKey? {
            let r = try lpRange()
            return draftsOnly ? nil : SymmetricKey(data: data[r])
        }
        func key256() throws -> SymmetricKey? {
            let r = try lpRange()
            guard r.count == 32 else { throw BackupCryptoError.malformedPayload }   // 256 bits (o `bitCount` da chave que nasceria)
            return draftsOnly ? nil : SymmetricKey(data: data[r])
        }
        func blob() throws -> Data? {
            let r = try lpRange()
            return draftsOnly ? nil : data.subdata(in: r)
        }
        func text() throws -> String? {
            let s = try string()   // o UTF-8 se confere nos dois modos, pela MESMA função: o pacote que o `decode` recusa, aqui também
            return draftsOnly ? nil : s
        }
        func bool() throws -> Bool {
            switch try u8() {
            case 0: false
            case 1: true
            default: throw BackupCryptoError.malformedPayload   // flag só 0/1 (estrito)
            }
        }
        func uuid() throws -> UUID {
            data[try take(16)].withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        }
        // Anti-reserve hostil (revisão 04/07): `(0..<n).map` reserva capacidade pelo count ANTES
        // de iterar — um count forjado de 4 bi pediria GBs antes de o take barrar. O count é
        // validado contra os bytes RESTANTES (cada item ocupa ≥ minItemBytes no wire).
        func itemCount(minItemBytes: Int) throws -> Int {
            let n = Int(try u32())
            guard n <= (data.endIndex - offset) / minItemBytes else {
                throw BackupCryptoError.malformedPayload
            }
            return n
        }

        let identityRootPriv = try key()
        let kemCompactoPriv = try key()
        let kemQuantumPriv = try key()
        let signClassicoPriv = try key()
        let signQuantumPriv: SymmetricKey? = try bool() ? try key() : nil
        // minItemBytes = o piso REAL de cada item no wire (só campos fixos, sem os variáveis).
        let retained: [ExportableRetainedKEMKey] = try (0..<itemCount(minItemBytes: 40)).compactMap { _ -> ExportableRetainedKEMKey? in
            let id = try uuid()
            guard let key = RotatableKey(rawValue: try string()) else {
                throw BackupCryptoError.malformedPayload
            }
            // O que o exportador produz (`readExportSnapshot`: só a KEM de software, seed X-Wing ou raw X25519, 32 B; a retirada vem
            // depois da entrada, porque a época sobe de um em um): o resto é recusado aqui, e não vira retida sem pública no restore.
            guard key == .kemQuantum || key == .kemCompact else { throw BackupCryptoError.malformedPayload }
            let introducedAtEpoch = try u32(), retiredAtEpoch = try u32()
            let rotatedAt = try u64(), material = try key256()
            guard introducedAtEpoch < retiredAtEpoch else { throw BackupCryptoError.malformedPayload }
            guard let material else { return nil }   // `draftsOnly`: a retida não nasce
            return ExportableRetainedKEMKey(id: id, key: key, introducedAtEpoch: introducedAtEpoch, retiredAtEpoch: retiredAtEpoch,
                                            rotatedAt: rotatedAt, material: material)
        }
        let certEpoch = try u32()
        var currentKeyEpochs: [String: UInt32] = [:]
        for _ in 0..<(try itemCount(minItemBytes: 8)) {
            let k = try string(), v = try u32()
            guard currentKeyEpochs.updateValue(v, forKey: k) == nil else { throw BackupCryptoError.malformedPayload }   // chave repetida
        }
        let name = try text()
        let hardware = try bool()
        // o conjunto é o do modo, nem a mais nem a menos: o produtor nasce o índice com `operationKeys(for:)` e só atualiza valores
        guard Set(currentKeyEpochs.keys) == Set(RotatableKey.operationKeys(for: hardware ? .hardware : .software).map(\.rawValue)) else {
            throw BackupCryptoError.malformedPayload
        }
        func openingKey(mode: UInt8, raw: Data) throws -> InviteOpeningKey {
            do {
                let key: InviteOpeningKey
                switch mode {
                case 0x01: key = .classic(try P256.KeyAgreement.PublicKey(compressedRepresentation: raw))
                case 0x02: key = .compact(try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw))
                case 0x03: key = .quantum(try XWingMLKEM768X25519.PublicKey(rawRepresentation: raw))
                default: throw BackupCryptoError.malformedPayload
                }
                try SessionKEM.validate(key)   // G4 r31, K2-1: a operação de prova da §19.16.11, a mesma do `InviteOpening(reposted:mode:)`
                return key
            } catch {
                throw BackupCryptoError.malformedPayload
            }
        }
        // por contato: 14 B fixos + 3 contadores de 4 B = 26 B no mínimo
        let contacts: [ExportableContact] = try (0..<itemCount(minItemBytes: 26)).compactMap { _ -> ExportableContact? in
            let name = try text()
            let bundleWire = try blob()
            let verified = try bool()
            let myEpoch = try u32()
            let stale = try bool()
            var used = Set<OpeningRef>()
            for _ in 0..<(try itemCount(minItemBytes: 5)) {
                let mode = try u8()
                guard (0x01...0x03).contains(mode) else { throw BackupCryptoError.malformedPayload }   // G4 r31, K2-1: modo só 1/2/3
                guard used.insert(OpeningRef(mode: mode, series: try u32())).inserted else { throw BackupCryptoError.malformedPayload }   // entrada repetida
            }
            var reposted: [InviteOpening] = []
            for _ in 0..<(try itemCount(minItemBytes: 9)) {
                let mode = try u8()
                let series = try u32()
                // a PÚBLICA reposta se constrói e se prova nos dois modos (é a conferência do `decode`); com `draftsOnly`, sai descartada
                let key = try openingKey(mode: mode, raw: data.subdata(in: try lpRange()))
                if !draftsOnly { reposted.append(InviteOpening(key: key, series: series)) }
            }
            var high: [UInt8: UInt32] = [:]
            for _ in 0..<(try itemCount(minItemBytes: 5)) {
                let mode = try u8()
                guard (0x01...0x03).contains(mode) else { throw BackupCryptoError.malformedPayload }   // G4 r31, K2-1: modo só 1/2/3
                guard high.updateValue(try u32(), forKey: mode) == nil else { throw BackupCryptoError.malformedPayload }   // modo repetido
            }
            guard let name, let bundleWire else { return nil }   // `draftsOnly`: o contato não nasce
            return ExportableContact(name: name, bundleWire: bundleWire,
                                     verificationState: verified ? .verified : .unverified,
                                     myEpochKnownToThem: myEpoch, isStaleOnMyKeys: stale,
                                     openingState: ContactOpeningState(used: used, reposted: reposted, issuedHighWater: high))
        }
        // O tamanho do que vira chave de cofre (G4 r25, K2-1), nos dois laços: o `keyId` com o do `SBXVCodec` e a chave com 32 B. Um id
        // fora do tamanho restauraria e a primeira cifra emitiria um SBXV que o próprio decode recusa; uma chave curta viraria chave
        // fraca. Um único item fora recusa o restore INTEIRO (fail-closed).
        let vaults: [ExportableVaultKey] = try (0..<itemCount(minItemBytes: 12)).compactMap { _ -> ExportableVaultKey? in
            let keyId = try lpRange(), name = try text(), key = try key256()
            guard keyId.count == SBXVCodec.keyIdLength else { throw BackupCryptoError.malformedPayload }
            guard let name, let key else { return nil }   // `draftsOnly`: a chave do cofre não nasce
            return ExportableVaultKey(keyId: data.subdata(in: keyId), name: name, key: key)
        }
        let shared: [ExportableSharedKey] = try (0..<itemCount(minItemBytes: 12)).compactMap { _ -> ExportableSharedKey? in
            let keyId = try lpRange(), label = try text(), key = try key256()
            guard keyId.count == SBXVCodec.keyIdLength else { throw BackupCryptoError.malformedPayload }
            guard let label, let key else { return nil }   // `draftsOnly`: a compartilhada não nasce
            return ExportableSharedKey(keyId: data.subdata(in: keyId), label: label, key: key)
        }
        // O título e o título próprio de TODO rascunho se conferem (o UTF-8 e a flag, como no `decode`); a chave do conteúdo só nasce para os
        // de `ids`. O de fora é pulado: conferido e descartado, nenhuma `SymmetricKey` dele (TASK-117, U1).
        // TASK-129 (§9.2): no 0x04, depois do conteúdo, `flag ‖ LP(áudio)`; o áudio válido por si (§16.4.1, sem a soma), e o SBXV (o
        // rascunho cifrado por chave, a regra do `restore`: o que decodifica de verdade) nunca tem o par: o áudio do selado vai DENTRO do SBXV
        // 0x02, conteúdo opaco (TASK-129 D1/D2). O 0x03 não tem o par: sem áudio.
        let drafts: [ExportableDraft] = try (0..<itemCount(minItemBytes: carriesAudio ? 39 : 38)).compactMap { _ -> ExportableDraft? in
            let id = try uuid()
            let title = try bool() ? try string() : nil, customTitle = try bool() ? try string() : nil
            let content = try lpRange()
            var audio = try carriesAudio && Self.audioFlag(try u8()) ? try lpRange() : nil
            var audioDiscarded = false
            if let found = audio {
                // o critério do disco (revisão da K3, achado 1): a mesma função do parse do registro. K8b (§16.4.1): só a ESTRUTURA derruba o
                // pacote (R-5e); o áudio recusado sai sozinho, o rascunho fica com o texto e o sinal (R-5a)
                switch AudioClip.draftCheck(text: data[content], audio: data[found]) {
                case .kept: break
                case .discarded: audio = nil; audioDiscarded = true
                case .malformed: throw BackupCryptoError.malformedPayload
                }
            }
            let createdAt = try u64(), updatedAt = try u64()
            guard ids?.contains(id) ?? true else { return nil }   // pulado: fora de `ids`
            return ExportableDraft(id: id, title: title, customTitle: customTitle, content: SymmetricKey(data: data[content]),
                                   audio: audio.map { SymmetricKey(data: data[$0]) }, audioDiscarded: audioDiscarded,
                                   createdAt: createdAt, updatedAt: updatedAt)
        }
        guard offset == data.endIndex else { throw BackupCryptoError.malformedPayload }   // sem sobra
        guard let identityRootPriv, let kemCompactoPriv, let kemQuantumPriv, let signClassicoPriv, let name else {
            return (nil, drafts)   // `draftsOnly`: nenhuma seção anterior nasceu
        }

        return (ExportableKeyMaterial(
            identityRootPriv: identityRootPriv, kemCompactoPriv: kemCompactoPriv,
            kemQuantumPriv: kemQuantumPriv, signClassicoPriv: signClassicoPriv,
            signQuantumPriv: signQuantumPriv, retainedOldKEMKeys: retained,
            certEpoch: certEpoch, currentKeyEpochs: currentKeyEpochs,
            name: name, hardwareMode: hardware ? .hardware : .software,
            contacts: contacts, recoverableVaultKeys: vaults,
            recoverableSharedKeys: shared, recoverableDrafts: drafts), drafts)
    }
}

extension BackupPayload {
    /// O flag do áudio do rascunho no `0x04` (spec-audio-compor §16.3.1): `2` = o áudio selado; o `1` (o ADPCM de antes) não se reutiliza.
    static let sealedAudioFlag: UInt8 = 2

    /// `0` = sem áudio, `2` = com; o `1` de antes e qualquer outro ⇒ `malformedPayload` do pacote inteiro (estrito, a ESTRUTURA, R-5e).
    static func audioFlag(_ byte: UInt8) throws -> Bool {
        switch byte {
        case 0: false
        case sealedAudioFlag: true
        default: throw BackupCryptoError.malformedPayload
        }
    }
}
