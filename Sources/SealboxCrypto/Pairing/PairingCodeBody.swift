import Foundation

/// O corpo da confirmação do código curto por TEXTO (TASK-76, 76.4.1 e 76.4.7): `sas(9) ‖ meuInviteID(16) ‖ idDoOutro(16)` = 41 B, dentro do kind `0x07` do `MessageBodyCodec` (42 B de
/// plaintext). Dono único do layout: o `sealPairingCode` o monta, o `openPairingCode` o lê, e o `MessageBodyCodec` só confere o tamanho e a máscara da SAS. No caso cruzado
/// (76.4.7) o corpo é CONSTANTE — tudo zero —, sem layout novo. Nada aqui é segredo: a SAS não é (I6) e os ids viajam em claro nos convites.
@_spi(SealboxInternal) public enum PairingCodeBody {
    static let idLength = 16
    static let bodyLength = PairingSecret.rLength + 2 * idLength
    /// `kind(1) ‖ corpo(41)`.
    static let plaintextLength = 1 + bodyLength

    /// O corpo de um pareamento com papel; `nil` se um dos três não tem o comprimento do wire.
    @_spi(SealboxInternal) public static func make(sas: Data, myInviteID: Data, peerInviteID: Data) -> Data? {
        guard sas.count == PairingSecret.rLength, myInviteID.count == idLength, peerInviteID.count == idLength else { return nil }
        return Data(concatenating: [sas, myInviteID, peerInviteID])
    }

    /// O corpo constante do caso cruzado: a mensagem só diz «sou eu, com esta chave».
    @_spi(SealboxInternal) public static func crossed() -> Data { Data(count: bodyLength) }

    /// Os três campos do corpo de 41 B; `nil` se o tamanho é outro (o codec do corpo já o garante antes).
    @_spi(SealboxInternal) public static func parts(_ body: Data) -> (sas: Data, sender: Data, receiver: Data)? {
        guard body.count == bodyLength else { return nil }
        let start = body.startIndex
        return (Data(body[start ..< start + PairingSecret.rLength]),
                Data(body[start + PairingSecret.rLength ..< start + PairingSecret.rLength + idLength]),
                Data(body[start + PairingSecret.rLength + idLength ..< start + bodyLength]))
    }
}
