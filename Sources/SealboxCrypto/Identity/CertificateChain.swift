import CryptoKit
import Foundation

/// Valida a cadeia **raiz→operação** (§5.7 passo 3): a raiz fixada (TOFU) certificou as chaves de
/// operação deste bundle? Recompute o `CertPayload` e exige `CompositeVerify(fixedRoot, payload, cert)`
/// (AND estrito — herda a WNS do composite). É **stateless**: dado `(bundle, fixedRoot, now)`, devolve
/// o estado daquele cert. O anti-rollback (`certEpoch` > o último visto) e o "notAfter mais recente
/// que viu" são STATEFUL → Fase 4 (`theirCertEpoch`/`ContactStore`); aqui não entram.
@_spi(SealboxInternal) public struct CertificateChain {
    /// Janela de aviso de expiração do **cert** (§11, "recusa-duro … avisa ~1 mês antes"). É própria do cert — NÃO é
    /// o `RETENTION_DAYS` da deleção da KEM antiga (§11, "RETENTION_DAYS = 30", Fase 4): ~30 dias por coincidência,
    /// semânticas distintas, fundir acoplaria errado. A VALIDADE de EMISSÃO (~12 meses) não mora
    /// aqui — é o chamador (`KeyRotation`) que escolhe `notAfter = now + validade` ao certificar.
    @_spi(SealboxInternal) public static let certWarnWindow: TimeInterval = 30 * 24 * 3600
    /// Teto de ACEITAÇÃO da validade (N23, anti-freeze): cert prometendo validade além de 12 meses
    /// é recusado-DURO — não confiamos no emissor para limitar o próprio freeze. 372d = a emissão
    /// (`KeyRotation.issuedValidity`, 365d) + 7 dias de folga p/ o desvio entre os relógios dos dois
    /// aparelhos (§32.6: com 1 dia, um relógio do emissor adiantado em mais de 1 dia fazia o cert
    /// novo ser recusado). Público (SPI) porque a fachada o lê no `ownCertificateState` (§32.2).
    @_spi(SealboxInternal) public static let certMaxValidity: TimeInterval = 372 * 24 * 3600

    private let serializer: CanonicalBundleSerializer
    private let verifier: CompositeVerifying

    init(serializer: CanonicalBundleSerializer = CanonicalBundleSerializer(),
         verifier: CompositeVerifying = CompositeIdentityVerifying()) {
        self.serializer = serializer
        self.verifier = verifier
    }

    enum Status: Equatable {
        case valid             // cadeia OK + dentro da validade
        case expiringSoon      // cadeia OK + na janela de aviso (CERT_WARN)
        case expired           // cadeia OK mas notAfter já passou → recusar
        case uncertified       // CompositeVerify falhou (cadeia inválida) → rejeitar
        case validityTooLong   // cadeia OK mas notAfter promete > 12mo (N23) → recusar-DURO (anti-freeze)
    }

    /// O `compositeGen` é default `0x01` (universal na v1 — §5.6 L286, "fixado antes de qualquer raiz",
    /// idêntico draft-19↔RFC). **FLAG cripto-agility:** numa combinação FUTURA (0x02+), o `validate`
    /// deve ler o `compositeGen` da IDENTIDADE FIXADA, não o default — senão rejeitaria-fechado uma
    /// identidade legítima de outra geração. Zero impacto na v1.
    func validate(_ bundle: KeyBundle, fixedRoot: IdentityRootPublicKey, now: Date,
                  compositeGen: UInt8 = CanonicalBundleSerializer.compositeGen) -> Status {
        let payload = CertPayload.build(compositeGen: compositeGen, certEpoch: bundle.certEpoch,
                                        notAfter: bundle.notAfter, operationKeys: serializer.operationKeys(bundle))
        let rootPK = fixedRoot.mldsa.rawRepresentation + fixedRoot.ed25519.rawRepresentation   // 1952 ‖ 32
        guard verifier.isValid(bundle.certificate, for: payload, publicKey: rootPK) else { return .uncertified }
        // Expiração STATELESS: now vs o notAfter DESTE cert (o "mais recente que viu" é Fase 4).
        let na = TimeInterval(bundle.notAfter), nowS = now.timeIntervalSince1970
        if nowS > na { return .expired }
        if na - nowS > Self.certMaxValidity { return .validityTooLong }   // N23: recusa-duro anti-freeze
        if nowS > na - Self.certWarnWindow { return .expiringSoon }
        return .valid
    }
}
