import Foundation
import Security

/// A raiz assina o convite (§19.13) — como o `OperationCertifier` assina o cert (`ctx = ""`). Devolve o
/// `Invite` completo. As privadas das aberturas ficam com quem chama (store de sessão, §19.12 — D2.2). `commitment` é o do código curto
/// (TASK-76): com ele o convite é o do kind 0x04, com o TBS de outro domínio; `nil` é o legado 0x03.
struct InviteSigner {
    private let serializer = CanonicalBundleSerializer()

    func sign(root: CompositeSigning, encodedRoot: Data, id: Data, notAfter: UInt64, usedInviteID: Data, commitment: Data?,
              openings: [InviteOpening], certEpoch: UInt32, operationKeys: Data,
              compositeGen: UInt8 = CanonicalBundleSerializer.compositeGen) throws -> Invite {
        let payload = InvitePayload.build(compositeGen: compositeGen, encodedRoot: encodedRoot, id: id,
                                          notAfter: notAfter, usedInviteID: usedInviteID, commitment: commitment,
                                          openingRecords: serializer.openingRecords(openings),
                                          certEpoch: certEpoch, operationKeys: operationKeys)
        return try Invite(id: id, notAfter: notAfter, usedInviteID: usedInviteID, commitment: commitment, openings: openings,
                          signature: try root.sign(payload))
    }
}

/// Um convite emitido agora e ainda não gravado (§19.13): o `Invite` assinado pela raiz e as seis aberturas com as privadas.
/// Nasce FORA do lock, porque a raiz pede Face ID (§19.11); a fachada grava as aberturas no estado de sessão sob o lock
/// (`SessionState.addInvite`).
@_spi(SealboxInternal) public struct PreparedInvite: Sendable {
    /// A validade do convite: emissão + 30 dias (§19.13).
    @_spi(SealboxInternal) public static let validity: UInt64 = 30 * 86_400

    @_spi(SealboxInternal) public let invite: Invite
    let openings: [PendingOpening]
    /// O segredo do código curto (TASK-76, 76.6.5, portador 1): `R ‖ nonce`, que nasce ANTES da assinatura — o compromisso entra no TBS que a raiz assina — e
    /// segue para o grupo no `addInvite`, que lhe dá uma CÓPIA própria. Quem tem o `PreparedInvite` o zera (`scrubSecret`) ao fim do ato.
    private(set) var pairingSecret: PairingSecret
    /// A época e a validade do certificado do `KeyBundle` que foi assinado neste convite (AT79-02, AT91-02; D18).
    /// O `KeyBundle` em si não é guardado.
    @_spi(SealboxInternal) public let package: SessionState.IssuedPackage

    /// `usedInviteID` = o convite do outro a que este responde (`Invite.noUsedInviteID` quando não há). Sem entropia para o id ⇒
    /// `SecureRandomError.entropyUnavailable`, e nenhum convite nasce; `random` entra só para o teste desse caminho (G4 r23, KC1). O convite sai com o
    /// compromisso do código curto (kind 0x04): o segredo é gerado aqui, e zerado se a assinatura falha (a Face ID cancelada).
    /// D18: recebe o `bundle` inteiro e extrai dele as chaves de operação, a época e a validade, sem reter o `KeyBundle`.
    @_spi(SealboxInternal) public init(root: CompositeSigning, encodedRoot: Data, usedInviteID: Data,
                                       bundle: KeyBundle, now: Date, random: SecureRandom = .system) throws {
        try self.init(root: root, encodedRoot: encodedRoot, usedInviteID: usedInviteID, bundle: bundle,
                      now: now, random: random, buffers: PlaintextReader.heap)
    }

    /// O `init` com o provedor do buffer do segredo (`PlaintextReader.Buffers`): em produção o heap; num teste, memória dele, para ver se o segredo é zerado.
    init(root: CompositeSigning, encodedRoot: Data, usedInviteID: Data, bundle: KeyBundle, now: Date,
         random: SecureRandom = .system, buffers: PlaintextReader.Buffers) throws {
        let id = try random.bytes(Invite.idLength)
        let openings = try PendingOpening.invite()
        let operationKeys = CanonicalBundleSerializer().operationKeys(bundle)
        var secret = try PairingSecret.generate(random: random, buffers: buffers)
        do {
            invite = try InviteSigner().sign(root: root, encodedRoot: encodedRoot, id: id,
                                             notAfter: UInt64(max(0, now.timeIntervalSince1970)) + Self.validity,
                                             usedInviteID: usedInviteID,
                                             commitment: PairingCommitment.make(encodedRoot: encodedRoot, inviteID: id, secret: secret),
                                             openings: openings.map(\.inviteOpening),
                                             certEpoch: bundle.certEpoch, operationKeys: operationKeys)
        } catch {
            secret.scrub()   // a assinatura lançou (a Face ID cancelada): o convite não existe, e o segredo que nasceu não fica
            throw error
        }
        self.openings = openings
        self.pairingSecret = secret
        self.package = SessionState.IssuedPackage(certEpoch: bundle.certEpoch, notAfter: bundle.notAfter)
    }

    /// Zera o segredo no lugar. O `makePairingInvite` o chama num `defer` logo depois de criar o preparado (a regra `callsites` prende o trecho literal): o grupo
    /// já recebeu a cópia dele, e o do `PreparedInvite` não pode sobreviver ao ato (o corpo que lança, o sucesso).
    @_spi(SealboxInternal) public mutating func scrubSecret() {
        pairingSecret.scrub()
    }
}
