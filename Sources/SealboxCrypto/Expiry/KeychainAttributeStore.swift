import Foundation
import Security

/// A idade de uma conta exata, pela consulta de atributos: criada em tal data; ausente — o `errSecItemNotFound`, e só ele —; ou
/// desconhecida, em qualquer outra falha: a consulta que não se leu não conta como ausente, e o passo não apaga por ela.
public enum ItemAge: Equatable {
    case created(Date)
    case absent
    case unknown
}

/// §22.1 — o que o passo de destruição sem a SUK enxerga do Keychain: a idade de uma conta EXATA, sem nunca ler o segredo, e o
/// apagar dela. Sem `copyMatching` de dados — a DG2 por construção, como o `ShredderKeychain` do triturador.
public protocol ExpiryKeychain {
    func age(service: String, account: String) -> ItemAge
    func delete(service: String, account: String) throws
    /// As contas do serviço, SÓ por atributos (órfão rotativo, §6.2): a listagem inteira do serviço, nunca o segredo nem Face ID. O serviço sem item
    /// visível é `[]`; a listagem que falha, ou que devolve o que não é uma lista de atributos, lança — nunca vale lista vazia (a falha) nem parcial (o resultado que não é lista).
    /// O item sem `account` String não entra: a conta `.rot.` do recolhimento é sempre String (a montagem do dono, `rotatingAccount`), e o candidato sai pelo
    /// prefixo dela, então o que o `compactMap` descarta nunca é candidato.
    func accounts(service: String) throws -> [String]
}

/// O `ExpiryKeychain` real, sobre o boundary 1:1 `KeychainItemStore` — a mesma consulta que o G-D1/G-D3 medem no aparelho
/// (`SecretItemAttributes.attributesQuery`: `kSecReturnAttributes` sem `kSecReturnData`, com `kSecUseAuthenticationUI` = `kSecUseAuthenticationUISkip`).
/// O apagar só engole o ausente (quem já morreu não precisa morrer de novo — a mesma regra do `SessionKeyProvider.retireDataKey`); a
/// outra recusa do Keychain lança, e o passo decide (G4 r23, KR9: antes, o `_ =` engolia tudo, e o arquivo saía com a chave viva).
public struct KeychainAttributeStore: ExpiryKeychain {
    private let store: any KeychainItemStore

    @_spi(SealboxInternal) public init(store: any KeychainItemStore) { self.store = store }

    public func age(service: String, account: String) -> ItemAge {
        let (status, result) = store.copyMatching(SecretItemAttributes.attributesQuery(service: service, account: account), under: .absent)
        if status == errSecItemNotFound { return .absent }
        guard status == errSecSuccess, let attrs = result.attributes(),
              let created = attrs[kSecAttrCreationDate as String] as? Date else { return .unknown }
        return .created(created)
    }

    public func delete(service: String, account: String) throws {
        let status = store.delete(SecretItemAttributes.baseQuery(service: service, account: account))
        guard status == errSecSuccess || status == errSecItemNotFound else { throw SessionUnlock.Failure.keychainFailed(status) }
    }

    /// A `serviceListQuery` (`kSecMatchLimitAll` + `kSecReturnAttributes`, sem dado, com `UISkip`): o item com controle de acesso (a SUK) não vem e
    /// nada pede Face ID. O molde do `accountsInKeychain` (uma guarda só: o sucesso com resultado que o `attributeList()` recusa lança o `errSecSuccess`).
    public func accounts(service: String) throws -> [String] {
        let (status, result) = store.copyMatching(SecretItemAttributes.serviceListQuery(service: service), under: .absent)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let listed = result.attributeList() else { throw SessionUnlock.Failure.keychainFailed(status) }
        return listed.compactMap { $0[kSecAttrAccount as String] as? String }   // o item sem conta String não é candidato do recolhimento (o prefixo `.rot.`)
    }
}
