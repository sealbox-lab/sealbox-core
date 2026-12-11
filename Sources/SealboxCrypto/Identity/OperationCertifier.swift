import Foundation

/// A identidade-raiz **certifica** as chaves de operação (§5.5): assina o `CertPayload` →
/// `cert` composite (3373 B). O `compositeGen` (0x01 corrente) entra no payload, atestado pela raiz —
/// trocar qualquer chave de operação, o epoch ou o notAfter invalida o cert.
struct OperationCertifier {
    func certify(root: CompositeSigning, operationKeys: Data, certEpoch: UInt32, notAfter: UInt64,
                 compositeGen: UInt8 = CanonicalBundleSerializer.compositeGen) throws -> Data {
        let payload = CertPayload.build(compositeGen: compositeGen, certEpoch: certEpoch,
                                        notAfter: notAfter, operationKeys: operationKeys)
        return try root.sign(payload)   // CompositeSign (ML-DSA ‖ Ed25519), certificação ⇒ ctx=""
    }
}
