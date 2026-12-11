import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// M2 (revisão adversarial do contrato G1, `briefs/G1-keccak-no-lugar-do-sha2.md`, passo 5b):
/// `Contact.deterministicID(forEncodedRoot:)` não tinha NENHUM teste — a única comparação que
/// existia antes usava a MESMA função nos dois lados (`existingContact`/`AppGroupContactStore`
/// contra ela mesma), então trocar o hash ali não derrubava nada. Este teste é a fixture que falta:
/// uma raiz codificada FIXA (bytes opacos — a função só hasheia, nunca decodifica a estrutura) e o
/// UUID esperado CRAVADO, para provar a derivação de verdade (SHA3-256 do encoded root, prefixo de
/// 16 B mapeado nos 16 bytes do UUID). Sem este teste, o mutante M2 (§ do contrato) sobreviveria.
@Suite("Contact.deterministicID — fixture de raiz fixa (cobertura aberta pela revisão do G1)")
struct ContactTests {
    @Test("deterministicID — raiz codificada fixa → UUID cravado (SHA3-256(encoded root), prefixo 16B)")
    func deterministicIDFixture() {
        let encodedRoot = Data((0..<64).map { UInt8(($0 &* 7 &+ 1) & 0xFF) })
        let id = Contact.deterministicID(forEncodedRoot: encodedRoot)
        #expect(id == UUID(uuidString: "70016142-7C71-48C1-3C57-2A6C3D62776B"))

        // A função é determinística (mesma entrada → mesmo id) e muda com a entrada (a MESMA
        // garantia que o `Contact` documenta: "1 raiz = 1 contato").
        #expect(Contact.deterministicID(forEncodedRoot: encodedRoot) == id)
        let otherRoot = Data((0..<64).map { UInt8(($0 &* 11 &+ 3) & 0xFF) })
        #expect(Contact.deterministicID(forEncodedRoot: otherRoot) != id)
    }
}
