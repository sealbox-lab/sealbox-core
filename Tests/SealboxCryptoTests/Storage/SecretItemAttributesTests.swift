import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// C1 (auditoria 03/07 → tratado 04/07): a régua §8.2 exige o EXPLÍCITO, não o default — todo
/// item-segredo declara `kSecAttrSynchronizable = false` à letra (o risco material já era fechado
/// por construção: `ThisDeviceOnly` + sync é combinação inválida e o default da API não sincroniza;
/// o que faltava era a explicitude que os princípios pedem). Dono único: mudar a política muda AQUI.
@Suite("SecretItemAttributes — dono único dos atributos de item-segredo (C1)")
struct SecretItemAttributesTests {

    @Test("add/addWrapped declaram synchronizable=false EXPLÍCITO (nunca iCloud Keychain — à letra, não por default)")
    func addNeverSynchronizable() throws {
        let add = try SecretItemAttributes.add(service: "s", account: "a", data: Data([1]))
        let wrapped = SecretItemAttributes.addWrapped(service: "s", account: "a", data: Data([1]))
        #expect(add[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(wrapped[kSecAttrSynchronizable as String] as? Bool == false)
        // e a família continua íntegra: AC do dono no gateado; no embrulhado, a classe que não vai a backup (§28) — o literal
        // da Apple, não a constante do dono (o mutante que troca a constante passaria)
        #expect(add[kSecAttrAccessControl as String] != nil)
        #expect(wrapped[kSecAttrAccessible as String] as! CFString == kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)
    }

    @Test("queries (query/baseQuery/serviceQuery) casam SÓ itens não-sincronizáveis — explícito nos 3")
    func queriesPinNonSynchronizable() {
        let q = SecretItemAttributes.query(service: "s", account: "a")
        let base = SecretItemAttributes.baseQuery(service: "s", account: "a")
        let svc = SecretItemAttributes.serviceQuery(service: "s")
        #expect(q[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(base[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(svc[kSecAttrSynchronizable as String] as? Bool == false)
    }

    @Test("attributesQuery (§22.1, G-D1/G-D3): kSecReturnAttributes SEM kSecReturnData, com kSecUseAuthenticationUISkip — a consulta que não lê segredo e não pede Face ID")
    func attributesQueryReadsNoSecret() {
        let q = SecretItemAttributes.attributesQuery(service: "s", account: "a")
        #expect(q[kSecAttrService as String] as? String == "s")
        #expect(q[kSecAttrAccount as String] as? String == "a")
        #expect(q[kSecReturnAttributes as String] as? Bool == true)
        #expect(q[kSecReturnData as String] == nil)
        // O `Skip` é um VALOR da chave `kSecUseAuthenticationUI` (SecItem.h:1021-1022), não uma chave.
        #expect((q[kSecUseAuthenticationUI as String] as? String) == (kSecUseAuthenticationUISkip as String))
        #expect(q[kSecUseAuthenticationUISkip as String] == nil)
        #expect(q[kSecAttrSynchronizable as String] as? Bool == false)
    }

    @Test("serviceListQuery (§30, G-lista): lista TODAS as contas do serviço só por atributos, com kSecUseAuthenticationUISkip — não lê segredo e não pede Face ID")
    func serviceListQueryListsAttributesOnly() {
        let q = SecretItemAttributes.serviceListQuery(service: "s")
        #expect(q[kSecClass as String] as! CFString == kSecClassGenericPassword)
        #expect(q[kSecAttrService as String] as? String == "s")
        #expect(q[kSecAttrAccount as String] == nil)
        #expect(q[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(q[kSecMatchLimit as String] as! CFString == kSecMatchLimitAll)
        #expect(q[kSecReturnAttributes as String] as? Bool == true)
        #expect(q[kSecReturnData as String] == nil)
        #expect((q[kSecUseAuthenticationUI as String] as? String) == (kSecUseAuthenticationUISkip as String))
        #expect(q[kSecUseAuthenticationUISkip as String] == nil)
    }
}
