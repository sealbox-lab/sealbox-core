import CryptoKit
import Foundation

/// Erros da cifragem do cofre — o `commitMismatch` é DISTINTO do `decryptionFailed` de propósito:
/// chave-errada-para-este-blob (o que o committing detecta) ≠ blob adulterado.
enum VaultCryptoError: Error, Equatable {
    case commitMismatch     // o commit do header não é o desta (chave, aeadID, keyId) — CMT-1: o compromisso é com a chave
    case decryptionFailed   // AEAD falhou (tamper no box/AAD)
    case sealFailed         // combined indisponível (inatingível com nonce padrão — anti-regressão)
}

/// AEAD committing do cofre (§12.5): AES-256-GCM direto — SEM KEM/HPKE, SEM assinatura (a
/// vaultKey que só o usuário tem já autentica), SEM Argon2id (a chave é aleatória de 256b, não
/// senha) → roda no core, sem o sodium. **Key-commitment via HKDF — transform UtC (Bellare–Hoang,
/// EUROCRYPT 2022):** `(K_enc, commit) = HKDF-SHA3-256(ikm: vaultKey, info: "Sealbox v1 SBXV
/// commit" ‖ aeadID ‖ keyId, L=64)`; o commit (32B) vai no header e é verificado CONSTANT-TIME
/// **antes** de decifrar — **CMT-1** (o compromisso é com a chave; o aeadID e o keyId entram na derivação — o UtC de Bellare–Hoang, 2022). Fecha o *invisible
/// salamanders* (detentor malicioso que CONHECE a chave fabrica 1 ciphertext que abre diferente
/// sob 2 chaves); o *partitioning oracle* não se aplica (chave aleatória de 256b, §12.5).
@_spi(SealboxInternal) public struct VaultCrypto {
    /// O DOMAIN SEPARATION dos dois eixos locais (§12.5/§12.6): o A8 REUSA esta primitiva por
    /// spec ("não é cripto nova" — planta Shared/), mudando SÓ magic + rótulo do commit. Chave
    /// igual + keyId igual ⇒ commits DIFERENTES entre eixos (o info entra no HKDF — CMT-1: o compromisso é com a chave).
    @_spi(SealboxInternal) public enum Domain {
        case vault    // SBXV — cofre pessoal (encrypt-to-self, §12.5)
        case shared   // SBXG — chave compartilhada (A8, §12.6)

        var magic: Data {
            switch self {
            case .vault: SBXVCodec.magicSBXV
            case .shared: SBXVCodec.magicSBXG
            }
        }
        var commitInfo: Data {
            switch self {
            case .vault: Data("Sealbox v1 SBXV commit".utf8)
            case .shared: Data("Sealbox v1 SBXG commit".utf8)   // §12.6 crava o rótulo
            }
        }
    }

    private let domain: Domain
    private let codec: SBXVCodec

    @_spi(SealboxInternal) public init(domain: Domain = .vault) {
        self.domain = domain
        self.codec = SBXVCodec(magic: domain.magic)
    }

    /// Cifra o texto e monta o container 0x01 (o texto cru, o formato de sempre). O header INTEIRO (incl. o commit) é a AAD.
    @_spi(SealboxInternal) public func seal(_ plaintext: Data, vaultKey: SymmetricKey, keyId: VaultKeyID) throws -> Data {
        try seal(plaintext, version: SBXVCodec.version, vaultKey: vaultKey, keyId: keyId)
    }

    /// TASK-129 (D1): o texto com o áudio, no container 0x02 — o plaintext é o corpo do SBX1 com áudio (`MessageBodyCodec`, kind 0x0C, §16.3.1:
    /// a cópia do SBXV/SBXG é sempre bloqueada). O 0x02 só nasce com áudio (o tipo exige o áudio); o que o `AudioClip.check` não aceita (fora
    /// do `fits`, o vazio inclusive, ou o `parse`) ⇒ `MessageBodyError.malformedAudio`, antes de cifrar: o selo nunca leva áudio que não passa.
    @_spi(SealboxInternal) public func seal(text: Data, audio: Data, vaultKey: SymmetricKey, keyId: VaultKeyID) throws -> Data {
        guard case .accepted = AudioClip.check(textCount: text.count, audio: audio) else { throw MessageBodyError.malformedAudio }
        var body = MessageBodyCodec.encode(try MessageBody(kind: .text, copy: .blocked, body: text, audio: audio))
        defer { body.secureScrub() }
        return try seal(body, version: SBXVCodec.versionAudio, vaultKey: vaultKey, keyId: keyId)
    }

    /// O seal de uma versão dada: só os dois de cima chamam em produção (a versão segue o conteúdo); os testes forjam um 0x02 malformado
    /// por aqui, com a chave certa, para provar a recusa do open.
    func seal(_ plaintext: Data, version: UInt8, vaultKey: SymmetricKey, keyId: VaultKeyID) throws -> Data {
        let (kEnc, commit) = derive(vaultKey: vaultKey, aeadID: SBXVCodec.aeadAESGCM, keyId: keyId)
        let header = codec.header(aeadID: SBXVCodec.aeadAESGCM, keyId: keyId, commit: commit, version: version)
        let box = try AES.GCM.seal(plaintext, using: kEnc, authenticating: header)
        guard let combined = box.combined else { throw VaultCryptoError.sealFailed }
        return header + combined
    }

    @_spi(SealboxInternal) public func open(_ container: Data, vaultKey: SymmetricKey) throws -> VaultContent {
        try open(try codec.decode(container), vaultKey: vaultKey)
    }

    /// Abre um container JÁ parseado (o serviço parseia 1× p/ rotear pelo keyId e delega aqui). TASK-129 (D1): a versão LIDA decide o
    /// plaintext — 0x01 é o texto cru; 0x02 é o corpo com áudio, na forma única que o `seal(text:audio:)` grava (kind 0x0C com áudio), e
    /// qualquer outra forma é recusada tipada (`MessageBodyError`), sem devolver nada. O plaintext decifrado é zerado na volta.
    @_spi(SealboxInternal) public func open(_ c: SBXVContainer, vaultKey: SymmetricKey) throws -> VaultContent {
        let (kEnc, commit) = derive(vaultKey: vaultKey, aeadID: c.aeadID, keyId: c.keyId)
        // CMT-1 ANTES do AEAD, constant-time (§8.5): esta chave produziu este header?
        guard isConstantTimeEqual(commit, c.commit) else { throw VaultCryptoError.commitMismatch }
        var plaintext: Data
        do {
            plaintext = try AES.GCM.open(try AES.GCM.SealedBox(combined: c.box), using: kEnc, authenticating: c.aad)
        } catch {
            throw VaultCryptoError.decryptionFailed
        }
        guard c.version == SBXVCodec.versionAudio else { return VaultContent(text: plaintext, audio: nil) }
        defer { plaintext.secureScrub() }
        return try Self.audioContent(plaintext)
    }

    /// O plaintext do 0x02 (TASK-129 D1): o decode estrito do `MessageBodyCodec` e só a forma que o `seal(text:audio:)` grava — o kind
    /// 0x0C (texto, cópia bloqueada) com áudio. O texto sem áudio (o 0x01/0x05 dentro do 0x02), a cópia permitida (0x0D), o key-share e o
    /// código curto ⇒ `malformedAudio`; o resto, o erro do decode (`empty`, `unknownKind` — o 0x08 de antes inclusive —, `malformedAudio`).
    /// O áudio que o `parse` recusa, com a estrutura válida, abre o texto sem ele, com `audioDiscarded` (§16.3.2, R-5a). O conteúdo
    /// devolvido tem buffers próprios; o plaintext é de quem chama, que o zera.
    static func audioContent(_ plaintext: Data, buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> VaultContent {
        var body = try MessageBodyCodec.decode(plaintext, buffers: buffers)
        guard body.kind == .text, body.copy == .blocked, body.audio != nil || body.audioDiscarded != nil else {
            body.scrub()
            throw MessageBodyError.malformedAudio
        }
        var content = VaultContent(text: body.body, audio: body.audio)
        content.audioDiscarded = body.audioDiscarded
        return content
    }

    /// O transform UtC: 64B do HKDF → K_enc (32, SymmetricKey auto-zerável) + commit (32, público
    /// — vai em claro no header). O transiente dos 64B é scrubbed. O `info` é o do DOMAIN.
    private func derive(vaultKey: SymmetricKey, aeadID: UInt8, keyId: VaultKeyID) -> (kEnc: SymmetricKey, commit: Data) {
        let okm = HKDF<SHA3_256>.deriveKey(inputKeyMaterial: vaultKey,
                                         info: domain.commitInfo + Data([aeadID]) + keyId,
                                         outputByteCount: 64)
        var okmBytes = okm.withUnsafeBytes { Data($0) }
        defer { okmBytes.secureScrub() }
        return (SymmetricKey(data: okmBytes.prefix(32)), Data(okmBytes.suffix(32)))
    }
}

/// TASK-129 (D1): o que um SBXV/SBXG aberto carrega — o texto e, só no 0x02, o áudio. Segredo: o `open` o devolve com buffers próprios
/// (nenhuma outra referência viva), e quem o recebe o zera pelo `scrub` (o molde do `MessageBody`). Sem `Equatable`: nunca se compara
/// segredo com `==` (regra 6).
@_spi(SealboxInternal) public struct VaultContent {
    @_spi(SealboxInternal) public private(set) var text: Data
    @_spi(SealboxInternal) public private(set) var audio: Data?
    /// O 0x02 veio com o áudio que o `parse` recusou (a estrutura valia): `audio` é nil e a regra fica aqui (§16.3.2, R-5a).
    @_spi(SealboxInternal) public internal(set) var audioDiscarded: SealedAudioError?

    init(text: Data, audio: Data?) {
        self.text = text
        self.audio = audio
    }

    @_spi(SealboxInternal) public mutating func scrub() {
        text.secureScrub()
        audio?.secureScrub()
    }
}
