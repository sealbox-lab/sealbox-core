@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation
import Security

/// A porta mortal do Keychain (G4, etapa 4.1): encaminha ao de dentro enquanto o `DeathClock` vive, e a partir do tick da morte a
/// mutação NÃO se aplica (devolve `errSecIO`) e a leitura devolve `errSecIO` sem item — o processo que morreu não grava nem lê. Cada
/// chamada de mutação (`add`, `update`, `delete`) é um tick, olhe ou não o efeito.
@_spi(TestSupport) public final class MortalKeychainItemStore: KeychainItemStore {
    public static let port = "keychain"

    public let inner: any KeychainItemStore
    public let clock: DeathClock

    public init(inner: any KeychainItemStore, clock: DeathClock) {
        self.inner = inner
        self.clock = clock
    }

    /// `serviço/conta`, ou `serviço/*` no apagar do serviço inteiro (a consulta sem conta).
    private func label(_ dict: [String: Any]) -> String {
        "\(dict[kSecAttrService as String] as? String ?? "")/\(dict[kSecAttrAccount as String] as? String ?? "*")"
    }

    public func add(_ attributes: [String: Any]) -> OSStatus {
        clock.mutate(port: Self.port, call: "add", name: label(attributes), apply: { inner.add(attributes) }, dead: { errSecIO })
    }

    public func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
        clock.mutate(port: Self.port, call: "update", name: label(query),
                     apply: { inner.update(query, attributesToUpdate, under: context) }, dead: { errSecIO })
    }

    public func delete(_ query: [String: Any]) -> OSStatus {
        clock.mutate(port: Self.port, call: "delete", name: label(query), apply: { inner.delete(query) }, dead: { errSecIO })
    }

    public func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        guard !clock.isDead else { return (errSecIO, KeychainResult(nil)) }
        return inner.copyMatching(query, under: context)
    }

    /// §55.7.1 (Q5) — a existência quieta como o `copyMatching`: `errSecIO` depois da morte, e NÃO é um tick (só `add`, `update` e `delete` são).
    public func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
        guard !clock.isDead else { return errSecIO }
        return inner.copyMatchingQuiet(query)
    }
}
