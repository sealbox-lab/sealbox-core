import Foundation

/// Erros do decode estrito do wire SBXK (§12) — o `unexpectedKDFParams` é o anti-DoS do KDF:
/// params de Argon2id fora dos FIXADOS são rejeitados ANTES de derivar (nunca queimar 64MiB de
/// memória/CPU com input hostil — o parser "rejeita em vez de adivinhar", §12 literal).
@_spi(SealboxInternal) public enum SBXKDecodeError: Error, Equatable {
    case badMagic
    case unsupportedVersion(UInt8)
    case unsupportedAEAD(UInt8)     // ∉ {0x01 AES-GCM, 0x02 ChaCha} — §12 resolve o "ou" no header
    case unexpectedKDFParams        // kdf_id/v/m/t/p/saltlen ≠ dos fixados (§12)
    case truncated
}

/// O container SBXK parseado. `aad` = **LP por campo** (§12 literal:
/// `LP(magic)‖LP(version)‖LP(aeadID)‖LP(params_KDF)‖LP(sal)‖LP(commitment)` — ≠ SBXV/header-cru).
struct SBXKContainer: Equatable {
    /// A versão LIDA (0x03 ou 0x04): vai à AAD e ao decode do payload, que só lê o áudio no 0x04 (TASK-129, §9.2).
    let version: UInt8
    let aeadID: UInt8
    let salt: Data         // 16B
    let commitment: Data   // 32B — a 2ª metade do tag de 64B do Argon2id (§12; ≠ SBXV/HKDF)
    let box: Data          // combined: nonce(12) ‖ ct ‖ tag(16)
    let aad: Data
}

/// Dono do wire SBXK (§12 "Cifragem do backup"): `magic("SBXK") ‖ version ‖ aeadID ‖ params_KDF ‖
/// sal ‖ commitment ‖ box.combined`. Os params do KDF viajam no header (auditáveis/auto-descritivos)
/// mas são FIXADOS pela v1 — o decode os confere byte-a-byte.
@_spi(SealboxInternal) public struct SBXKCodec {
    static let magic = Data("SBXK".utf8)
    /// 0x02 desde 04/07 (revisão adversarial): o PAYLOAD interno virou binário à mão (o JSON da
    /// 0x01 materializava String base64 não-zerável por segredo dentro do encoder). Um SBXK 0x01
    /// falha FECHADO em `unsupportedVersion` — corte deliberado, pré-lançamento (sem usuários).
    /// 0x03 desde 14/09 (D2.2b): o payload leva as aberturas do contato (§19.15) — usadas, repostas, marca d'água.
    /// 0x04 desde a TASK-129 (spec-audio-compor §9.2): o rascunho leva o áudio (`flag ‖ LP`). É a versão que o escritor grava; o decode lê
    /// também a 0x03 (o backup que o dono já tem segue restaurando, como «sem áudio»), e só versão desconhecida falha FECHADO.
    static let version: UInt8 = 0x04
    /// As versões que o decode aceita: a anterior (0x03, sem áudio) e a corrente.
    static let readableVersions: [UInt8] = [0x03, version]
    @_spi(SealboxInternal) public static let aeadAESGCM: UInt8 = 0x01
    static let aeadChaCha: UInt8 = 0x02
    /// Params do Argon2id — DONO ÚNICO (o header, o decode estrito e a derivação do
    /// `BackupCrypto` derivam todos daqui; mudar o `t` da calibração = mudar SÓ aqui + o
    /// vetor do KAT N6, que referencia estas constantes e quebra se divergirem).
    static let kdfIterations = 4   // calibração F2-A 12/06 (iPhone 17/A19: 193 ms; est.-A13 770 ms)
    static let kdfMemoryKiB = 65_536
    /// `kdf_id(0x01 Argon2id) ‖ v(0x13) ‖ m(u32 BE) ‖ t(u32 BE) ‖ p(1) ‖ saltlen(16)` — §12.
    static let kdfParams = Data([0x01, 0x13]) + BE.u32(UInt32(kdfMemoryKiB))
        + BE.u32(UInt32(kdfIterations)) + Data([0x01, 16])
    private static let saltLength = 16
    private static let minBoxLength = 12 + 16

    /// `version`: a do escritor; o fuzz e os testes re-emitem a versão lida.
    func header(aeadID: UInt8, salt: Data, commitment: Data, version: UInt8 = SBXKCodec.version) -> Data {
        var out = Data()
        out.append(Self.magic)
        out.append(version)
        out.append(aeadID)
        out.append(Self.kdfParams)
        out.append(salt)
        out.append(commitment)
        return out
    }

    /// A AAD do AEAD — length-prefix por campo (§0 princípio 8 / §12; ≠ SBXV/header-cru). `version`: a do cabeçalho (a lida, no decode).
    static func aad(aeadID: UInt8, salt: Data, commitment: Data, version: UInt8 = SBXKCodec.version) -> Data {
        var out = Data()
        out.append(LengthPrefix.lp(magic))
        out.append(LengthPrefix.lp(Data([version])))
        out.append(LengthPrefix.lp(Data([aeadID])))
        out.append(LengthPrefix.lp(kdfParams))
        out.append(LengthPrefix.lp(salt))
        out.append(LengthPrefix.lp(commitment))
        return out
    }

    func decode(_ data: Data) throws -> SBXKContainer {
        var r = ByteReader(data, overread: SBXKDecodeError.truncated)
        guard try r.readBytes(4) == Self.magic else { throw SBXKDecodeError.badMagic }
        let version = try r.readUInt8()
        guard Self.readableVersions.contains(version) else { throw SBXKDecodeError.unsupportedVersion(version) }
        let aeadID = try r.readUInt8()
        guard aeadID == Self.aeadAESGCM || aeadID == Self.aeadChaCha else {
            throw SBXKDecodeError.unsupportedAEAD(aeadID)
        }
        // ESTRITO e ANTES de qualquer derivação: os params têm de ser EXATAMENTE os fixados.
        guard try r.readBytes(Self.kdfParams.count) == Self.kdfParams else {
            throw SBXKDecodeError.unexpectedKDFParams
        }
        let salt = try r.readBytes(Self.saltLength)
        let commitment = try r.readBytes(32)
        let box = r.readRemaining()
        guard box.count >= Self.minBoxLength else { throw SBXKDecodeError.truncated }
        return SBXKContainer(version: version, aeadID: aeadID, salt: salt, commitment: commitment, box: box,
                             aad: Self.aad(aeadID: aeadID, salt: salt, commitment: commitment, version: version))
    }
}
