import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// G4 r26, K2-2 — o `scoped` do `SystemKeychainItemStore` é o PONTO ÚNICO que injeta `kSecAttrAccessGroup` (o conserto do aparelho de
/// 06/07). O `SecItem*` real não roda no runner (-34018), mas o `scoped` é função
/// pura sobre o dicionário: aqui se prova o que ele devolve — sem grupo configurado a consulta sai igual; com grupo, entra quando a
/// consulta não tem e o explícito vence.
@Suite("SystemKeychainItemStore.scoped — o grupo de acesso injetado num ponto só (G4 r26, K2-2)")
struct SystemKeychainItemStoreScopedTests {
    private let groupKey = kSecAttrAccessGroup as String
    private let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                        kSecAttrService as String: "svc",
                                        kSecAttrAccount as String: "conta"]

    @Test("injeta o grupo configurado quando a consulta não tem, e preserva o resto da consulta")
    func injectsTheGroup() {
        let scoped = SystemKeychainItemStore(accessGroup: "TEAM.grupo").scoped(query)
        #expect(scoped[groupKey] as? String == "TEAM.grupo")
        #expect(scoped.count == query.count + 1)
        #expect(scoped[kSecAttrService as String] as? String == "svc")
        #expect(scoped[kSecAttrAccount as String] as? String == "conta")
    }

    @Test("respeita o grupo explícito da consulta (o configurado não o sobrescreve)")
    func respectsTheExplicitGroup() {
        var explicit = query
        explicit[groupKey] = "TEAM.outro"
        let scoped = SystemKeychainItemStore(accessGroup: "TEAM.grupo").scoped(explicit)
        #expect(scoped[groupKey] as? String == "TEAM.outro")
        #expect(scoped.count == explicit.count)
    }

    @Test("sem grupo configurado, devolve a consulta igual (nenhuma chave nova)")
    func withoutGroupIsIdentity() {
        let scoped = SystemKeychainItemStore(accessGroup: nil).scoped(query)
        #expect(scoped[groupKey] == nil)
        #expect(NSDictionary(dictionary: scoped).isEqual(to: query))
        #expect(NSDictionary(dictionary: SystemKeychainItemStore().scoped(query)).isEqual(to: query))
    }
}
