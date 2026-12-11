import Foundation

/// Erros do decode estrito do wire SBXV (§12.5) — parse posicional, falha FECHADO (gêmeo dos
/// outros magics da casa).
enum SBXVDecodeError: Error, Equatable {
    case badMagic
    case unsupportedVersion(UInt8)
    case unsupportedAEAD(UInt8)    // v1 só 0x01 (AES-256-GCM); agilidade fica no campo, não no código morto
    case truncated
}

/// O container SBXV parseado. `aad` = o header INTEIRO (magic‖version‖aeadID‖keyId‖commit, 46B) —
/// "todo o header entra na AAD" (§12.5 literal).
@_spi(SealboxInternal) public struct SBXVContainer: Equatable {
    /// A versão LIDA (TASK-129 D1): 0x01 = o plaintext é o texto cru; 0x02 = o corpo do SBX1 com áudio. Vai à AAD (está no header) e
    /// decide o decode do plaintext (`VaultCrypto.open`).
    @_spi(SealboxInternal) public let version: UInt8
    @_spi(SealboxInternal) public let aeadID: UInt8
    @_spi(SealboxInternal) public let keyId: Data    // 8B na v1
    @_spi(SealboxInternal) public let commit: Data   // 32B — key-commitment UtC (CMT-1: o compromisso é com a chave; o aeadID e o keyId entram na derivação)
    @_spi(SealboxInternal) public let box: Data      // AES.GCM combined: nonce(12) ‖ ct ‖ tag(16)
    @_spi(SealboxInternal) public let aad: Data      // os 46B do header, como viajam
}

/// Dono do FORMATO dos containers locais — SBXV (§12.5, cofre) e SBXG (§12.6, A8): a estrutura é
/// IDÊNTICA por spec (`magic ‖ version ‖ aeadID ‖ keyId ‖ commit(32) ‖ box.combined`); o magic
/// (injetado) distingue o eixo e roteia o tratamento. **v1 crava `keyId` em 8B** (teto da faixa
/// "4–8B" — parse posicional exige tamanho fixo por version). Sem epochs — é local.
@_spi(SealboxInternal) public struct SBXVCodec {
    @_spi(SealboxInternal) public static let magicSBXV = Data("SBXV".utf8)
    @_spi(SealboxInternal) public static let magicSBXG = Data("SBXG".utf8)
    /// 0x01: o plaintext é o texto cru — lido para sempre, e o que se grava sem áudio.
    static let version: UInt8 = 0x01
    /// 0x02 (TASK-129 D1): o plaintext é o corpo do SBX1 com áudio (`kind ‖ LP(texto) ‖ LP(áudio)`); grava-se só com áudio. O mesmo header de
    /// 46 B: o build que só lê o 0x01 recusa no `unsupportedVersion`, e o header é a AAD (trocar o byte no fio quebra o AEAD).
    @_spi(SealboxInternal) public static let versionAudio: UInt8 = 0x02
    static let aeadAESGCM: UInt8 = 0x01
    @_spi(SealboxInternal) public static let keyIdLength = 8
    static let headerLength = 4 + 1 + 1 + keyIdLength + 32   // 46
    private static let minBoxLength = 12 + 16                // nonce + tag (ct pode ser vazio)

    private let magic: Data

    @_spi(SealboxInternal) public init(magic: Data = SBXVCodec.magicSBXV) {
        self.magic = magic
    }

    /// O header autenticado (é também a AAD do seal/open — dono único da forma). `version`: a do escritor; o fuzz e os testes re-emitem a lida.
    func header(aeadID: UInt8, keyId: Data, commit: Data, version: UInt8 = SBXVCodec.version) -> Data {
        var out = Data(capacity: Self.headerLength)
        out.append(magic)
        out.append(version)
        out.append(aeadID)
        out.append(keyId)
        out.append(commit)
        return out
    }

    @_spi(SealboxInternal) public func decode(_ data: Data) throws -> SBXVContainer {
        var r = ByteReader(data, overread: SBXVDecodeError.truncated)
        guard try r.readBytes(4) == magic else { throw SBXVDecodeError.badMagic }
        let version = try r.readUInt8()
        guard version == Self.version || version == Self.versionAudio else { throw SBXVDecodeError.unsupportedVersion(version) }
        let aeadID = try r.readUInt8()
        guard aeadID == Self.aeadAESGCM else { throw SBXVDecodeError.unsupportedAEAD(aeadID) }
        let keyId = try r.readBytes(Self.keyIdLength)
        let commit = try r.readBytes(32)
        let box = r.readRemaining()
        guard box.count >= Self.minBoxLength else { throw SBXVDecodeError.truncated }
        return SBXVContainer(version: version, aeadID: aeadID, keyId: keyId, commit: commit, box: box,
                             aad: Data(data.prefix(Self.headerLength)))
    }
}
