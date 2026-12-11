import Foundation
import Security

/// Decorador de `KeychainItemStore` que submete `add`, `update` e `delete` à porta de escrita do grafo
/// (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §B.2–§B.4, §C.7, TASK-35).
///
/// - `add`: exige `kSecAttrService` e `kSecAttrAccount`; roda `creating` e, se a época mudar após sucesso,
///   desfaz a mesma conta no adaptador cru (`SecretItemAttributes.baseQuery`), tratando `errSecSuccess`
///   e `errSecItemNotFound` (-25300) como desfeito (Decisão 02(b)).
/// - `update`: roda `updating`, sem `undo`.
/// - `delete`: roda `deleting` (§B.4; não exige conta, pois `wipeIdentity` apaga por serviço).
/// - Leituras (`copyMatching` e `copyMatchingQuiet`): repassadas direto ao adaptador cru (§E).
@_spi(SealboxInternal) public struct FencedKeychainItemStore: KeychainItemStore {
    private let inner: any KeychainItemStore
    private let fence: WriteFence

    @_spi(SealboxInternal) public init(inner: any KeychainItemStore, fence: WriteFence) {
        self.inner = inner
        self.fence = fence
    }

    @_spi(SealboxInternal) public func add(_ attributes: [String: Any]) -> OSStatus {
        guard let service = attributes[kSecAttrService as String] as? String,
              let account = attributes[kSecAttrAccount as String] as? String else {
            return errSecInteractionNotAllowed
        }
        let undoQuery = SecretItemAttributes.baseQuery(service: service, account: account)
        let outcome = fence.creating(
            stamp: OperationStamp.current,
            body: { inner.add(attributes) },
            created: { $0 == errSecSuccess },
            undo: {
                let status = inner.delete(undoQuery)
                return status == errSecSuccess || status == errSecItemNotFound
            }
        )
        switch outcome {
        case .completed(let status): return status
        case .refused: return errSecInteractionNotAllowed
        }
    }

    @_spi(SealboxInternal) public func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        inner.copyMatching(query, under: context)
    }

    @_spi(SealboxInternal) public func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
        inner.copyMatchingQuiet(query)
    }

    @_spi(SealboxInternal) public func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
        switch fence.updating(stamp: OperationStamp.current, { inner.update(query, attributesToUpdate, under: context) }) {
        case .completed(let status): return status
        case .refused: return errSecInteractionNotAllowed
        }
    }

    @_spi(SealboxInternal) public func delete(_ query: [String: Any]) -> OSStatus {
        switch fence.deleting(stamp: OperationStamp.current, { inner.delete(query) }) {
        case .completed(let status): return status
        case .refused: return errSecInteractionNotAllowed
        }
    }
}
