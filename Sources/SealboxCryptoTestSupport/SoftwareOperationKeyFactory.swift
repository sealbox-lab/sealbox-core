@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import CryptoKit
import Foundation

/// Dublê SOFTWARE da fábrica (probe F3.0: chave SEP com AC biométrico NEM CRIA no sim — LA -1020):
/// substitui o SEP por chaves software equivalentes; blob = raw/seedRepresentation. **Captura o número de série
/// do passe recebido** (TASK-134; `nil` = passe ausente) — o teste da atenção-1 (10/06) afirma que o boundary passou o MESMO
/// ato ao item-read e às chaves (1 Face ID por decifração 0x04, nunca prompt duplo).
@_spi(TestSupport) public final class SoftwareOperationKeyFactory: OperationKeyMaterialFactory {
    public init() {}
    public private(set) var capturedContexts: [UInt64?] = []
    /// TASK-146 (emenda E-A): o erro CRU que a reconstrução da privada do Clássico lança, como a do Secure Enclave lançaria (o `LAError(.biometryLockout)`);
    /// `nil`, o padrão: reconstrói. O status do chaveiro (o `ReadHookKeychainItemStore.failWith`) não leva um `LAError`: este é o lugar em que ele chega cru.
    public var kemClassicFailure: (any Error)?
    /// Quantas reconstruções da privada do Clássico o `kemClassicFailure` recusou: o teste confere que o cenário chegou a ela.
    public private(set) var kemClassicRefusals = 0
    /// TASK-146 (a lacuna 3): o erro que o `open` do decifrador do Clássico lança (onde o Secure Enclave pede a biometria: a camada de fora da fase B,
    /// `SessionCipher.openOuter`); a reconstrução passa, e quem recusa é o `open`. `nil`, o padrão: abre.
    public var kemClassicOpenFailure: (any Error)?
    /// Quantos `open` o `kemClassicOpenFailure` recusou: o teste confere que o cenário chegou a ele, e uma vez só.
    public private(set) var kemClassicOpenRefusals = 0

    public func makeKemClassic() throws -> (publicKey: P256.KeyAgreement.PublicKey, blob: Data) {
        let k = P256.KeyAgreement.PrivateKey()
        return (k.publicKey, k.rawRepresentation)
    }
    public func makeSignQuantumHardware() throws -> (publicKey: MLDSA65.PublicKey, blob: Data) {
        let k = try MLDSA65.PrivateKey()
        return (k.publicKey, k.seedRepresentation)
    }
    public func makeKemQuantumHW() throws -> (publicKey: MLKEM768.PublicKey, blob: Data) {
        let k = try MLKEM768.PrivateKey.generate()
        return (k.publicKey, k.seedRepresentation)
    }

    /// As duas etapas do requisito: a reconstrução LANÇA (o `kemClassicFailure`); o `open` volta em `.failure` (o `kemClassicOpenFailure`).
    public func kemClassicOpen(blob: Data, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        capturedContexts.append(context.serial)
        if let kemClassicFailure { kemClassicRefusals += 1; throw kemClassicFailure }
        let decryption = HPKEDHDecryption(privateKey: try P256.KeyAgreement.PrivateKey(rawRepresentation: blob))
        guard let kemClassicOpenFailure else { return Result { try decryption.open(request) } }
        kemClassicOpenRefusals += 1
        return .failure(kemClassicOpenFailure)
    }
    public func signQuantumHardware(blob: Data) throws -> any Signing {
        capturedContexts.append(nil)   // a assinatura de hardware nunca recebeu contexto (o único chamador passava `nil`)
        var seed = blob   // cópia local (CoW) — o init inout scrubba a cópia; o blob persistido segue
        return try MLDSA65SoftwareMessageSigning(seedRepresentation: &seed)
    }
    public func decapsulateQuantumHW(blob: Data, encapsulated: Data, context: borrowing AuthGrant) throws -> SymmetricKey {
        capturedContexts.append(context.serial)
        return try MLKEM768.PrivateKey(seedRepresentation: blob, publicKey: nil).decapsulate(encapsulated)
    }
}

