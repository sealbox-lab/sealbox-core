import CryptoKit
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

/// TASK-134: o decifrador dos testes sobre a API nova (`hpkeOpen`), com o passe AUSENTE. É PREGUIÇOSO: a criação não resolve a conta nem
/// lê a chave; quem faz as duas coisas é o `open`, nessa ordem (a resolução, a leitura, a decifra). Um erro de qualquer das etapas sai
/// lançado pelo `open`.
@_spi(TestSupport) public struct AbsentGrantDecryptor: HPKEDecrypting {
    private let keyStore: any KeyStore
    private let mode: CryptoMode
    private let epoch: UInt32?

    fileprivate init(keyStore: any KeyStore, mode: CryptoMode, epoch: UInt32?) {
        self.keyStore = keyStore
        self.mode = mode
        self.epoch = epoch
    }

    public func open(ciphersuite: HPKE.Ciphersuite, encapsulatedKey: Data, ciphertext: Data, info: Data,
                     authenticating aad: Data) throws -> Data {
        let request = HPKEOpenRequest(ciphersuite: ciphersuite, encapsulatedKey: encapsulatedKey, ciphertext: ciphertext, info: info, aad: aad)
        guard let epoch, let rotatable = keyStore as? any RotatableKeyStore else {
            return try keyStore.hpkeOpen(forMode: mode, request, context: .absent).get()
        }
        return try rotatable.hpkeOpen(forMode: mode, atEpoch: epoch, request, context: .absent).get()
    }
}

/// As formas sem contexto dos testes (TASK-136; TASK-134, §3.6): saíram da produção e devolvem o adaptador preguiçoso.
extension KeyStore {
    @_spi(TestSupport) public func hpkeOperations(forMode mode: CryptoMode) throws -> HPKEDecrypting {
        AbsentGrantDecryptor(keyStore: self, mode: mode, epoch: nil)
    }
}

extension RotatableKeyStore {
    @_spi(TestSupport) public func hpkeOperations(forMode mode: CryptoMode, atEpoch: UInt32) throws -> HPKEDecrypting {
        AbsentGrantDecryptor(keyStore: self, mode: mode, epoch: atEpoch)
    }
}
