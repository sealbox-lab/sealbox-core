import CryptoKit
import Foundation

/// Remetente HPKE para chave Diffie-Hellman (P-256 / X25519). Espelho do `HPKEDHDecryption` (8b).
struct HPKEDHEncryption<PK: HPKEDiffieHellmanPublicKey>: HPKEEncrypting {
    let publicKey: PK
    func begin(ciphersuite: HPKE.Ciphersuite, info: Data, encapsulatedKey: inout Data) throws -> HPKESealing {
        HPKESealing(sender: try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: info), encapsulatedKey: &encapsulatedKey)
    }
}

/// Remetente HPKE para chave KEM (X-Wing). Espelho do `HPKEKEMDecryption` (8b); corpo idêntico ao
/// DH, constraint distinto imposto pelo CryptoKit (`HPKEKEMPublicKey`).
struct HPKEKEMEncryption<PK: HPKEKEMPublicKey>: HPKEEncrypting {
    let publicKey: PK
    func begin(ciphersuite: HPKE.Ciphersuite, info: Data, encapsulatedKey: inout Data) throws -> HPKESealing {
        HPKESealing(sender: try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: info), encapsulatedKey: &encapsulatedKey)
    }
}
