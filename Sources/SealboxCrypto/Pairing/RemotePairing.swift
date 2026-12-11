import Foundation

/// Pareamento REMOTO (Modo B, §9/§11): o bundle como **texto colável** — base64url do wire SBXB
/// (§8), ~19,8 mil chars (Software; não cabe em SMS; cabe em qualquer app de mensagem). base64URL como o SBX1:
/// tudo que cola no Sealbox compartilha o alfabeto sem `+`/`/` que apps reescrevem.
///
/// O `importBundle` valida o decode ESTRITO (§8) + a **cadeia interna** (`CompositeVerify` do cert
/// contra a raiz do PRÓPRIO bundle): pareamento é TOFU (§11) — a raiz que chega é a que se fixa
/// (`ContactStore`, F4.3); a verificação HUMANA é o código curto de 7 palavras (§65), depois. O
/// `.expired` é distinto do `.invalidCertificate` de propósito: a UI pede um bundle fresco, não
/// acusa adulteração.
@_spi(SealboxInternal) public struct RemotePairing {
    // Espelho do init() sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init() {}

    @_spi(SealboxInternal) public enum ImportError: Error, Equatable {
        case malformedText        // não é base64url
        case invalidBundle        // decode estrito do SBXB falhou (§8), ou o nome não viaja (`SharedKeyLabel`, AT6-02)
        case invalidCertificate   // a cadeia raiz→operação não fecha (CompositeVerify)
        case expiredCertificate   // cadeia OK mas notAfter passou — pedir bundle re-assinado (§11)
        case overlongCertificate  // validade prometida > 12mo (N23) — recusa-duro anti-freeze
        case invalidInvite        // convite presente, assinatura da raiz não fecha (§19.13)
        case expiredInvite        // convite presente, vencido — pedir convite novo (§19.2)
        case missingInvite        // bundle sem convite (kind 0x01): sem abertura não há sessão — pedir convite (§19.13)
    }

    private let serializer = CanonicalBundleSerializer()
    private let chain = CertificateChain()
    private let inviteChain = InviteChain()

    @_spi(SealboxInternal) public func exportText(_ bundle: KeyBundle) -> String {
        serializer.canonicalData(bundle).base64URLEncodedString()
    }

    @_spi(SealboxInternal) public func importBundle(fromText text: String, now: Date) throws -> KeyBundle {
        // E4: teto antes de alocar (o decode é proporcional ao input colado).
        // O teto mede o texto CRU; depois, o aparo das bordas (a tolerância de fronteira da colagem, igual à do Abrir —
        // `PastedInput.classify`) e o decode estrito no miolo (criptografia.md, contrato do encoding).
        guard PastedWireLimit.withinLimit(text),
              let wire = Data(base64URLEncoded: text.trimmingCharacters(in: .whitespacesAndNewlines)) else { throw ImportError.malformedText }
        let bundle: KeyBundle
        do { bundle = try serializer.decode(wire) } catch { throw ImportError.invalidBundle }
        // AT6-02: o nome vem do outro lado e não está em assinatura nenhuma; a regra do nome que viaja vale aqui, a porta de todo convite.
        guard SharedKeyLabel.isShareable(bundle.name) else { throw ImportError.invalidBundle }
        switch chain.validate(bundle, fixedRoot: bundle.identityRoot, now: now) {
        case .valid, .expiringSoon:
            break
        case .expired:
            throw ImportError.expiredCertificate
        case .uncertified:
            throw ImportError.invalidCertificate
        case .validityTooLong:
            throw ImportError.overlongCertificate
        }
        // Convite (§19.13): o pareamento só aceita bundle com convite — sem abertura não há como iniciar sessão.
        switch inviteChain.validate(bundle, now: now) {
        case .valid:
            return bundle
        case .missing:
            throw ImportError.missingInvite
        case .uncertified:
            throw ImportError.invalidInvite
        case .expired:
            throw ImportError.expiredInvite
        }
    }
}
