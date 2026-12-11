import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// Re-certificação (§11): a raiz re-assina o `cert` das chaves de operação CORRENTES com `notAfter` renovado, mantendo o
/// `certEpoch` (frescor sem rotação, §11 L712 — "grátis pra quem usa"). SÓ no apoio de teste: em produção quem re-certifica é o
/// `KeychainEnclaveKeyStore.reissueCertificate(notAfter:)`. SEM log — estado pontual no grafo.
@_spi(TestSupport) public struct SignedRotation {
    private let certifier = OperationCertifier()
    private let serializer = CanonicalBundleSerializer()

    @_spi(TestSupport) public init() {}

    /// Re-emite o cert das MESMAS chaves de operação do bundle, com `notAfter` renovado e o mesmo
    /// `certEpoch`. O chamador escolhe `notAfter = now + validade` (a validade não mora no kit).
    @_spi(TestSupport) public func reissueCertificate(root: CompositeSigning, for bundle: KeyBundle, notAfter: UInt64) throws -> Data {
        try certifier.certify(root: root, operationKeys: serializer.operationKeys(bundle),
                              certEpoch: bundle.certEpoch, notAfter: notAfter)
    }
}
