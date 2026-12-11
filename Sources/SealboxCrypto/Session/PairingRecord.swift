import Foundation

/// O VÍNCULO de um registro de pareamento (TASK-76, spec v2.11, 76.6.1): a cópia, congelada, do convite do OUTRO a que este registro
/// pertence — o id (16 B), o compromisso (32 B) e o contato. É gravado UMA vez (no nascimento do grupo de resposta, ou no 1º `makeReveal`
/// do iniciador) e a conferência da abertura do outro vale só contra ele, nunca contra o convite do bundle gravado de agora, que o
/// re-pareamento da mesma raiz regrava. Não é segredo (campos do convite do outro, que viaja assinado, e o UUID determinístico da raiz):
/// não pede `secureScrub` e sai do estado com o registro (76.6.5).
@_spi(SealboxInternal) public struct PairingBond: Sendable, Equatable {
    static let inviteIDLength = 16
    static let commitmentLength = 32

    @_spi(SealboxInternal) public let peerInviteID: Data
    @_spi(SealboxInternal) public let peerCommitment: Data
    @_spi(SealboxInternal) public let contact: UUID

    @_spi(SealboxInternal) public init(peerInviteID: Data, peerCommitment: Data, contact: UUID) {
        self.peerInviteID = peerInviteID
        self.peerCommitment = peerCommitment
        self.contact = contact
    }
}

/// O registro do código curto de um grupo de convite (76.6.1): o segredo `R ‖ nonce` (25 B, um `Data` de heap, 76.6.5), o vínculo — `nil` até
/// ser escrito — e o `R` do outro (9 B), já conferido contra o compromisso copiado no vínculo. Mora no `IssuedInviteGroup.pairing` e sai do
/// estado pelos seis pontos de 76.6.5 (`dropGroups` e o fecho), que zeram o segredo.
struct PairingRecord: Sendable, Equatable {
    var secret: PairingSecret
    var bound: PairingBond?
    var peerR: Data?

    /// As invariantes (76.6.1), conferidas pelo `validate()` do grupo — o `init` dele, o encode do SBXT antes de gravar e o decode: (I-a) `peerR`
    /// só existe com vínculo; (I-b) o vínculo é do contato com quem o grupo está pareado; (I-c) o segredo de 25 B com os 2 bits altos de `R` em
    /// zero, o `peerInviteID` de 16 B, o `peerCommitment` de 32 B, o `peerR` de 9 B com os 2 bits altos em zero.
    func validate(pairedContact: UUID?) throws {
        guard secret.bytes.count == PairingSecret.rLength + PairingSecret.nonceLength, secret.bytes[secret.bytes.startIndex] & 0xC0 == 0 else {
            throw SessionStateError.pairingRecordRule
        }
        if let bound {
            guard bound.peerInviteID.count == PairingBond.inviteIDLength, bound.peerCommitment.count == PairingBond.commitmentLength,
                  pairedContact == bound.contact else { throw SessionStateError.pairingRecordRule }
        }
        if let peerR {
            guard bound != nil, peerR.count == PairingSecret.rLength, peerR[peerR.startIndex] & 0xC0 == 0 else {
                throw SessionStateError.pairingRecordRule
            }
        }
    }

    /// Igualdade do estado, para os testes compararem grupos. O segredo vai por `isConstantTimeEqual` (nunca um `==` de `Data` sobre segredo, regra 6); o vínculo e o
    /// `peerR` vão por `==` de `Data` porque não são segredo (campos do convite do outro, que viaja assinado, e o `R` que o outro já revelou). O `&&` curto-circuita:
    /// o tempo ainda diz que o segredo difere, então este `==` NÃO serve para decidir sobre segredo — a abertura do compromisso se confere em `PairingCommitment.opens`, em tempo constante.
    static func == (a: PairingRecord, b: PairingRecord) -> Bool {
        isConstantTimeEqual(a.secret.bytes, b.secret.bytes) && a.bound == b.bound && a.peerR == b.peerR
    }
}
