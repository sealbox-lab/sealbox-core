import Foundation
import CryptoKit

/// O que a raiz assina no convite (§19.13, §40.2). Dono ÚNICO: `InviteSigner` e `InviteChain` montam o MESMO
/// payload byte a byte (a disciplina do `CertPayload`). O literal na 2ª posição separa o domínio de
/// todo outro TBS da casa; `encodedRoot` amarra o convite à identidade; os registros das aberturas são
/// os mesmos bytes do wire (`CanonicalBundleSerializer.openingRecords`); no FIM, a época do cert e o
/// SHA3-256 das chaves de operação (`CanonicalBundleSerializer.operationKeys`) amarram o convite ao bundle
/// que o leva: o cert velho com um convite de outra época ou de outras chaves não verifica.
///
/// **Dois TBS, escolhidos pelo `commitment` (TASK-76, 76.5.1):** sem ele (kind 0x03) o literal é `Sealbox v1 convite` e o payload é o de
/// sempre; com ele (kind 0x04) o literal é `Sealbox v1 convite compromisso` e o `LP(commitment)` entra logo depois do `LP(usedInviteID)`.
/// O literal novo impede que a assinatura de um kind valha no outro.
enum InvitePayload {
    static let domain = Data("Sealbox v1 convite".utf8)
    static let domainWithCommitment = Data("Sealbox v1 convite compromisso".utf8)

    static func build(compositeGen: UInt8, encodedRoot: Data, id: Data, notAfter: UInt64,
                      usedInviteID: Data, commitment: Data?, openingRecords: Data, certEpoch: UInt32, operationKeys: Data) -> Data {
        var out = LengthPrefix.lp(Data([compositeGen]))
            + LengthPrefix.lp(commitment == nil ? domain : domainWithCommitment)
            + LengthPrefix.lp(encodedRoot)
            + LengthPrefix.lp(id)
            + LengthPrefix.lp(BE.u64(notAfter))
            + LengthPrefix.lp(usedInviteID)
        if let commitment { out += LengthPrefix.lp(commitment) }
        out += LengthPrefix.lp(openingRecords)
            + LengthPrefix.lp(BE.u32(certEpoch))
            + LengthPrefix.lp(Data(SHA3_256.hash(data: operationKeys)))
        return out
    }
}
