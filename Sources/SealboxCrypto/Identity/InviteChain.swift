import Foundation

/// Resultado da verificação do convite (§19.13) — espelho do `CertificateChain.Status`.
enum InviteStatus: Equatable {
    case valid
    case missing       // bundle sem convite (kind 0x01) — o pareamento passa a exigir convite no D2.3
    case uncertified   // a assinatura da raiz sobre o InvitePayload não fecha
    case expired       // now > conviteNotAfter — a UI pede convite novo, não acusa adulteração
}

/// Verifica o convite contra a raiz do PRÓPRIO bundle (TOFU, como o cert; quem fixa a raiz é o
/// `ContactStore`): a assinatura sobre o `InvitePayload`, depois a validade.
struct InviteChain {
    private let serializer: CanonicalBundleSerializer
    private let verifier: CompositeVerifying

    init(serializer: CanonicalBundleSerializer = CanonicalBundleSerializer(),
         verifier: CompositeVerifying = CompositeIdentityVerifying()) {
        self.serializer = serializer
        self.verifier = verifier
    }

    func validate(_ bundle: KeyBundle, now: Date,
                  compositeGen: UInt8 = CanonicalBundleSerializer.compositeGen) -> InviteStatus {
        guard let invite = bundle.invite else { return .missing }
        let payload = InvitePayload.build(compositeGen: compositeGen,
                                          encodedRoot: serializer.encodeIdentity(bundle.identityRoot),
                                          id: invite.id, notAfter: invite.notAfter, usedInviteID: invite.usedInviteID,
                                          commitment: invite.commitment,
                                          openingRecords: serializer.openingRecords(invite.openings),
                                          certEpoch: bundle.certEpoch, operationKeys: serializer.operationKeys(bundle))
        let rootPK = bundle.identityRoot.mldsa.rawRepresentation + bundle.identityRoot.ed25519.rawRepresentation
        guard verifier.isValid(invite.signature, for: payload, publicKey: rootPK) else { return .uncertified }
        if now.timeIntervalSince1970 > TimeInterval(invite.notAfter) { return .expired }
        return .valid
    }
}
