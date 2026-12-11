import CryptoKit
import Foundation

/// Operação de descriptografia HPKE (recipient-side) sobre uma chave KEM privada.
/// A impl concreta vive no `KeyStore` (devolve o handle); o dublê de teste também.
@_spi(TestSupport) public protocol HPKEDecrypting: PrivateKeyOperations {
    func open(
        ciphersuite: HPKE.Ciphersuite,
        encapsulatedKey: Data,
        ciphertext: Data,
        info: Data,
        authenticating aad: Data
    ) throws -> Data
}

/// TASK-134: o pedido de abertura como valor — os cinco argumentos do `open`, na mesma ordem e com os mesmos tipos (o `aad` é o que o
/// `open` recebe no rótulo `authenticating`). Quem lê uma chave privada com o passe abre com ela na mesma chamada e recebe o pedido
/// pronto, em vez de devolver o decifrador.
@_spi(TestSupport) public struct HPKEOpenRequest {
    public let ciphersuite: HPKE.Ciphersuite
    public let encapsulatedKey: Data
    public let ciphertext: Data
    public let info: Data
    public let aad: Data

    public init(ciphersuite: HPKE.Ciphersuite, encapsulatedKey: Data, ciphertext: Data, info: Data, aad: Data) {
        self.ciphersuite = ciphersuite
        self.encapsulatedKey = encapsulatedKey
        self.ciphertext = ciphertext
        self.info = info
        self.aad = aad
    }
}

extension HPKEDecrypting {
    /// O requisito com os cinco campos do pedido.
    @_spi(TestSupport) public func open(_ request: HPKEOpenRequest) throws -> Data {
        try open(ciphersuite: request.ciphersuite, encapsulatedKey: request.encapsulatedKey, ciphertext: request.ciphertext,
                 info: request.info, authenticating: request.aad)
    }
}
