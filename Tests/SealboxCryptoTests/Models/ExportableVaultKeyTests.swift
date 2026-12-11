import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Fix #3 (auditoria 09/06) — a `ExportableVaultKey.key` é a vaultKey recuperável, um segredo VIVO:
/// `SymmetricKey`-backed (CryptoKit auto-zera no dealloc, Camada 1) como o resto do
/// `ExportableKeyMaterial`, nunca `Data` cru residente. Sem `Equatable`: comparar segredo com `==`
/// sintetizado seria não-constant-time (§8.5) — identidade de entrada decide-se pelo `keyId` público.
@Suite("ExportableVaultKey — higiene do segredo (§12.5)")
struct ExportableVaultKeyTests {

    @Test("round-trip do material via SymmetricKey; o keyId público roteia/identifica a entrada")
    func symmetricKeyBacked() {
        let raw = Data((0..<32).map(UInt8.init))
        let keyId = Data([0xA1, 0xB2, 0xC3, 0xD4])
        let vault = ExportableVaultKey(keyId: keyId, name: "Notas", key: SymmetricKey(data: raw))
        #expect(vault.key.withUnsafeBytes { Data($0) } == raw)   // egress só em escopo curto (teste)
        #expect(vault.keyId == keyId)
        #expect(vault.name == "Notas")
    }
}
