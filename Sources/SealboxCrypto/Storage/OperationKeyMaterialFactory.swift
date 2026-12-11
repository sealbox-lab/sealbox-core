import CryptoKit
import Foundation

/// Fábrica do material de operação que VARIA real↔teste (a decisão B da Fase 1, materializada na
/// F3.3): **P-256** (Clássico — SEP sempre, §2), **ML-DSA-65-op** (SEP no modo `.hardware`) e
/// **kemQuantumHW** (ML-KEM-768-SEP, só `.hardware`). As 3 sempre-software (X25519, X-Wing,
/// Ed25519-op) ficam FORA — não variam real↔teste.
///
/// `make*` cria a chave (no SEP, com `SealboxAccessControl.enclaveKey()` — regra (a) §7) e devolve
/// `{pública, blob persistível}` (= `dataRepresentation`); os handles de USO reconstroem do blob.
/// `context` = o passe do ato (§7: UM contexto autoriza a decifração 0x04 inteira —
/// item-read E chaves; atenção cravada 10/06 contra prompt duplo). TASK-134: quem lê a chave do Clássico abre com ela na mesma
/// chamada (`kemClassicOpen`): LANÇA o que acontece até a chave estar pronta, e devolve em `.failure` o que o `open` do HPKE lança.
/// A fábrica REAL (`EnclaveOperationKeyFactory`) mora em `AuthContextScope.swift`, onde lê o contexto do passe.
@_spi(TestSupport) public protocol OperationKeyMaterialFactory {
    func makeKemClassic() throws -> (publicKey: P256.KeyAgreement.PublicKey, blob: Data)
    func makeSignQuantumHardware() throws -> (publicKey: MLDSA65.PublicKey, blob: Data)
    func makeKemQuantumHW() throws -> (publicKey: MLKEM768.PublicKey, blob: Data)

    func kemClassicOpen(blob: Data, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error>
    func signQuantumHardware(blob: Data) throws -> any Signing
    func decapsulateQuantumHW(blob: Data, encapsulated: Data, context: borrowing AuthGrant) throws -> SymmetricKey
}
