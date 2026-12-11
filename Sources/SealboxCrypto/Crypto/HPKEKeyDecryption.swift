import CryptoKit
import Foundation

/// Descriptografia HPKE (recipient-side) — a impl concreta de `HPKEDecrypting` que o `KeyStore`
/// devolve (§7). `info` entra no **setup** do HPKE; `aad` autentica no **open** (separados, §5.7).
/// `ciphertext` = `ct ‖ tag` combinado (o que o `HPKE.Sender.seal` produz).
///
/// Duas variantes porque o CryptoKit separa os KEMs em dois protocolos distintos (não há pai comum):
/// **DH** (`HPKEDiffieHellmanPrivateKey` — P-256 Clássico / X25519 Compacto) e **KEM**
/// (`HPKEKEMPrivateKey` — X-Wing Quantum, ciphersuite HPKE nativa do iOS 26). O corpo é o mesmo; o
/// `init` do `HPKE.Recipient` resolve por overload conforme o protocolo da chave.

// spi (F5.4): o `SoftwareOperationKeyFactory` (TestSupport) reusa esta operação REAL —
// dublê é só a FÁBRICA/storage; a cripto nunca é dublada (régua N1/N5).
@_spi(TestSupport) public struct HPKEDHDecryption<SK: HPKEDiffieHellmanPrivateKey>: HPKEDecrypting {
    let privateKey: SK
    @_spi(TestSupport) public init(privateKey: SK) { self.privateKey = privateKey }
    public func open(ciphersuite: HPKE.Ciphersuite, encapsulatedKey: Data, ciphertext: Data,
                     info: Data, authenticating aad: Data) throws -> Data {
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: ciphersuite,
                                           info: info, encapsulatedKey: encapsulatedKey)
        return try recipient.open(ciphertext, authenticating: aad)
    }
}

struct HPKEKEMDecryption<SK: HPKEKEMPrivateKey>: HPKEDecrypting {
    let privateKey: SK
    func open(ciphersuite: HPKE.Ciphersuite, encapsulatedKey: Data, ciphertext: Data,
              info: Data, authenticating aad: Data) throws -> Data {
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: ciphersuite,
                                           info: info, encapsulatedKey: encapsulatedKey)
        return try recipient.open(ciphertext, authenticating: aad)
    }
}
