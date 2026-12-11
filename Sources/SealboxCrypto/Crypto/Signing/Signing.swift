import Foundation

/// Assinatura de operação (mensagem) — assina o TBS. 3 impls: `Ed25519MessageSigning`
/// (Clássico/Compacto), `MLDSA65SoftwareMessageSigning` e `MLDSA65EnclaveMessageSigning`
/// (Quantum, conforme `hardwareMode`).
@_spi(TestSupport) public protocol Signing: PrivateKeyOperations {
    var algorithm: SignatureAlgorithm { get }
    func sign(_ tbs: Data) throws -> Data
}
