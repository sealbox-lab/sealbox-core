import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// KAT das PRIMITIVAS FECHADAS (CryptoKit) contra VETORES OFICIAIS — ancorar o binário fechado a
/// uma referência independente (a mesma classe do `MLDSA65ACVPTests` já existente; o que a régua
/// veta é REIMPLEMENTAR primitiva, não ancorá-la). R.16 P3. Cada recurso carrega `_source`
/// (repo/commit/sha256/url) — ver `plano-tratamento-r16.md` e §R.16. Cobre os lados
/// DETERMINÍSTICOS das primitivas do Sealbox:
///   • **HKDF-SHA256** (RFC 5869) — a derivação de subchaves (key-commitment, envelope).
///   • **HPKE Base X25519/HKDF-SHA256/ChaChaPoly** (RFC 9180 A.2) — a suite EXATA do modo Compacto,
///     ponta-a-ponta (KEM decap + KDF + AEAD open) contra o vetor do RFC.
///   • **AES-256-GCM** (Wycheproof) — o AEAD do Clássico/Quantum, com casos NEGATIVOS (tag
///     adulterada → open LANÇA). Wycheproof e não ACVP porque a ACVP `internalProjection` de
///     AES-GCM só publica sample AES-**128**; o Wycheproof traz o 256 + os negativos.
///   • **HPKE Base A.3 (DHKEM P-256 + HKDF-SHA256)** — o KEM/KDF do Clássico ponta-a-ponta
///     (reconciliação W7; o AEAD do vetor é AES-128, que não é o do produto).
///   • **X-Wing** (draft-connolly == CryptoKit XWingMLKEM768X25519) — o KEM do Quantum:
///     seed→pk byte-equal + decapsulate(sk, ct)→ss.
///
/// Lacuna nomeada (§R.16; REDUZIDA na reconciliação W7): a TRIPLA exata do Clássico
/// (P-256+HKDF-SHA256+**AES-256**-GCM) não tem vetor HPKE no RFC 9180 — mas o A.3 ancora
/// DHKEM(P-256)+HKDF-SHA256 ponta-a-ponta e o AES-256-GCM fica no Wycheproof; resta sem vetor
/// só a COMBINAÇÃO exata. ML-KEM-768 puro decap não entra: a ACVP dá a `dk`
/// EXPANDIDA (2400 B) e o CryptoKit só importa a seed (64 B) ou o formato Apple — barrado por API
/// (o X-Wing, que o Sealbox de fato usa, é coberto pela seed de 32 B).
@Suite("Primitivas — KAT de vetor oficial (CryptoKit contra RFC/NIST/Wycheproof)")
struct PrimitiveKATTests {

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }
    static func load<T: Decodable>(_ name: String, as: T.Type) -> T {
        let url = Bundle.module.url(forResource: name, withExtension: "json")!
        return try! JSONDecoder().decode(T.self, from: Data(contentsOf: url))
    }

    // MARK: - HKDF-SHA256 (RFC 5869)

    struct HKDFVectors: Decodable {
        struct Case: Decodable { let tc: Int; let IKM: String; let salt: String; let info: String; let L: Int; let PRK: String; let OKM: String }
        let cases: [Case]
    }

    @Test("HKDF-SHA256 — extract→PRK e expand→OKM byte-equal (RFC 5869 TC1-3)")
    func hkdfRFC5869() {
        let v = Self.load("hkdf_rfc5869", as: HKDFVectors.self)
        #expect(v.cases.count == 3)
        for c in v.cases {
            let salt = Self.hex(c.salt)   // vazio no TC3 (== chave HMAC de zeros, o "não fornecido" do RFC)
            let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: Self.hex(c.IKM)), salt: salt)
            #expect(Data(prk) == Self.hex(c.PRK), "PRK TC\(c.tc)")
            let okm = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Self.hex(c.info), outputByteCount: c.L)
            #expect(okm.withUnsafeBytes { Data($0) } == Self.hex(c.OKM), "OKM TC\(c.tc)")
        }
    }

    // MARK: - HPKE Base X25519/HKDF-SHA256/ChaChaPoly (RFC 9180 A.2) — a suite do Compacto

    struct HPKEVectors: Decodable {
        struct Enc: Decodable { let aad: String; let ct: String; let pt: String }
        let info: String; let enc: String; let pkRm: String; let skRm: String; let encryptions: [Enc]
    }

    @Test("HPKE Base (suite do Compacto) — Recipient abre as encryptions do RFC 9180 A.2, plaintext byte-equal")
    func hpkeRFC9180A2() throws {
        let v = Self.load("hpke_rfc9180_a2", as: HPKEVectors.self)
        let skRm = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Self.hex(v.skRm))
        // a pub derivada da priv importada bate a pkRm do vetor — o KEM X25519 está ancorado:
        #expect(skRm.publicKey.rawRepresentation == Self.hex(v.pkRm))
        var recipient = try HPKE.Recipient(privateKey: skRm, ciphersuite: .Curve25519_SHA256_ChachaPoly,
                                           info: Self.hex(v.info), encapsulatedKey: Self.hex(v.enc))
        #expect(v.encryptions.count == 10)
        for (i, e) in v.encryptions.enumerated() {   // sequencial (nonce = seq⊕base): abrir em ordem
            let pt = try recipient.open(Self.hex(e.ct), authenticating: Self.hex(e.aad))
            #expect(pt == Self.hex(e.pt), "encryption seq \(i)")
        }
    }

    @Test("HPKE Base A.3 (DHKEM P-256 + HKDF-SHA256 — o KEM/KDF do Clássico) — pub derivada == pkRm e Recipient abre as encryptions")
    func hpkeRFC9180A3P256() throws {
        let v = Self.load("hpke_rfc9180_a3", as: HPKEVectors.self)
        let skRm = try P256.KeyAgreement.PrivateKey(rawRepresentation: Self.hex(v.skRm))
        // a pub derivada da priv importada bate a pkRm (65 B uncompressed = x963) — KEM ancorado:
        #expect(skRm.publicKey.x963Representation == Self.hex(v.pkRm))
        let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
        var recipient = try HPKE.Recipient(privateKey: skRm, ciphersuite: suite,
                                           info: Self.hex(v.info), encapsulatedKey: Self.hex(v.enc))
        #expect(v.encryptions.count == 10)
        for (i, e) in v.encryptions.enumerated() {   // sequencial (nonce = seq⊕base): abrir em ordem
            let pt = try recipient.open(Self.hex(e.ct), authenticating: Self.hex(e.aad))
            #expect(pt == Self.hex(e.pt), "encryption seq \(i)")
        }
    }

    // MARK: - AES-256-GCM (Wycheproof) — o AEAD do Clássico/Quantum, com negativos

    struct AESVectors: Decodable {
        struct Case: Decodable { let tcId: Int; let key: String; let iv: String; let aad: String; let msg: String; let ct: String; let tag: String; let result: String }
        let cases: [Case]
    }

    @Test("AES-256-GCM — open casa o plaintext (válidos) e LANÇA em tag/ct adulterado (Wycheproof, 256-bit)")
    func aes256GCMWycheproof() {
        let v = Self.load("aesgcm_wycheproof256", as: AESVectors.self)
        #expect(v.cases.contains { $0.result == "valid" } && v.cases.contains { $0.result == "invalid" })
        // A contagem e a unicidade presas (G4 RR4): esvaziar o arquivo ou repetir casos não passa calado.
        #expect(v.cases.count == 59)
        #expect(v.cases.filter { $0.result == "valid" }.count == 39)
        #expect(v.cases.filter { $0.result == "invalid" }.count == 20)
        #expect(Set(v.cases.map(\.tcId)).count == 59)
        for c in v.cases {
            let key = SymmetricKey(data: Self.hex(c.key))
            let aad = Self.hex(c.aad)
            if c.result == "valid" {
                let nonce = try! AES.GCM.Nonce(data: Self.hex(c.iv))
                let box = try! AES.GCM.SealedBox(nonce: nonce, ciphertext: Self.hex(c.ct), tag: Self.hex(c.tag))
                let pt = try! AES.GCM.open(box, using: key, authenticating: aad)
                #expect(pt == Self.hex(c.msg), "tcId \(c.tcId)")
            } else {
                // inválido: o init do nonce/SealedBox OU o open têm de falhar — nunca devolve plaintext.
                #expect(throws: (any Error).self, "tcId \(c.tcId) deveria falhar") {
                    let nonce = try AES.GCM.Nonce(data: Self.hex(c.iv))
                    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: Self.hex(c.ct), tag: Self.hex(c.tag))
                    _ = try AES.GCM.open(box, using: key, authenticating: aad)
                }
            }
        }
    }

    /// V13(iii) — MEDIDO no simulador iOS (não no aparelho): o piso do `SealedBox(combined:)` é nonce 12 + tag 16 = 28 B
    /// (texto vazio); 27 B lança. É o AEAD de dentro quem recusa o corpo curto, não o decode do envelope de sessão.
    @Test("AES-256-GCM — SealedBox(combined:) com 27 bytes LANÇA (CryptoKitError.incorrectParameterSize) e com 28 (nonce 12 + tag 16, texto vazio) constrói")
    func aesGCMSealedBoxCombinedFloor() throws {
        #expect {
            _ = try AES.GCM.SealedBox(combined: Data(repeating: 0xA5, count: 27))
        } throws: { error in
            if case CryptoKitError.incorrectParameterSize = error { return true }
            return false
        }
        let box = try AES.GCM.SealedBox(combined: Data(repeating: 0xA5, count: 28))
        #expect(box.ciphertext.isEmpty && box.tag.count == 16)
    }

    // MARK: - X-Wing (draft-connolly == CryptoKit XWingMLKEM768X25519) — o KEM do Quantum

    struct XWingVectors: Decodable {
        struct Vector: Decodable { let seed: String; let pk: String; let ct: String; let ss: String }
        let vectors: [Vector]
    }

    @Test("X-Wing — seed→pk byte-equal + decapsulate(sk,ct)→ss (draft-connolly test vectors)")
    func xwingKAT() throws {
        let v = Self.load("xwing_kat", as: XWingVectors.self)
        #expect(v.vectors.count == 3)
        for (i, vec) in v.vectors.enumerated() {
            let sk = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Self.hex(vec.seed), publicKey: nil)
            #expect(sk.publicKey.rawRepresentation == Self.hex(vec.pk), "pk vetor \(i)")
            let ss = try sk.decapsulate(Self.hex(vec.ct))
            #expect(ss == SymmetricKey(data: Self.hex(vec.ss)), "ss vetor \(i)")
        }
    }

    // MARK: - SHA3-256/Keccak (NIST FIPS 202) — o hash das 22 chamadas que são escolha nossa (G1,
    // decisoes/agilidade-do-hash.md, 21/09). Vetores oficiais, verificados também por `openssl
    // dgst -sha3-256` fora do Swift: mensagem vazia, "abc" e a de 448 bits do FIPS 202 (múltiplo
    // de bloco, exercita mais de uma absorção do sponge).

    @Test("SHA3-256 — byte-equal contra os vetores oficiais do NIST FIPS 202 (vazio, \"abc\", 448 bits)")
    func sha3_256KAT() {
        #expect(Data(SHA3_256.hash(data: Data()))
                == Self.hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"), "vetor vazio")
        #expect(Data(SHA3_256.hash(data: Data("abc".utf8)))
                == Self.hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"), "vetor \"abc\"")
        #expect(Data(SHA3_256.hash(data: Data("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)))
                == Self.hex("41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"), "vetor 448 bits")
    }
}
