import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// §55.7.1 (Q3, decisão 4) — a K do backup automático passa a morar na conta `backup.cachedkey.v2`, num item COM controle de acesso (o claro de 80 B: sal 16 ‖ K 32 ‖ commitment 32). O oráculo de
/// memória a procura pelo mesmo rótulo de todo item com controle (`keychain <serviço>/<conta>`), mas SÓ a fatia da K (os bytes 16..<48): o sal e o commitment aparecem legitimamente no pacote
/// (G4, C2: o que o `case` da conta embrulhada antiga já fazia). Vale no `add` e no `update`. O teste lê o que o dublê REGISTROU (`names`, `data`), sem varrer a memória do processo.
@Suite("InMemoryKeychainItemStore — o oráculo e a K da conta v2 (§55.7.1 Q3)")
struct InMemoryKeychainBackupKeyOracleTests {

    private let service = "io.sealbox.backup.v1"
    private let account = "backup.cachedkey.v2"
    private var label: String { "keychain \(service)/\(account)" }

    /// O blob de 80 B com as três partes distintas e reconhecíveis: sal (16 × `salt`), K (32 × `key`) e commitment (32 × `commitment`).
    private func blob(salt: UInt8, key: UInt8, commitment: UInt8) -> Data {
        Data(repeating: salt, count: 16) + Data(repeating: key, count: 32) + Data(repeating: commitment, count: 32)
    }

    @Test("Q3 — o `add` da v2 registra no oráculo SÓ a K (os bytes 16..<48), uma vez, com o rótulo dos itens com controle de acesso; o sal e o commitment não")
    func addRegistersOnlyTheKey() throws {
        let oracle = ProcessMemoryOracle()
        let items = InMemoryKeychainItemStore()
        items.oracle = oracle
        #expect(items.add(try SecretItemAttributes.add(service: service, account: account, data: blob(salt: 0xA1, key: 0xB2, commitment: 0xC3))) == errSecSuccess)
        #expect(oracle.names == [label])
        #expect(oracle.data(label) == Data(repeating: 0xB2, count: 32))
    }

    @Test("Q3 — o `update` da v2 também registra só a K do blob novo (G4 r24, V1-3: o `update` do item da K não pode escapar da busca)")
    func updateRegistersOnlyTheNewKey() throws {
        let oracle = ProcessMemoryOracle()
        let items = InMemoryKeychainItemStore()
        #expect(items.add(try SecretItemAttributes.add(service: service, account: account, data: blob(salt: 0xA1, key: 0xB2, commitment: 0xC3))) == errSecSuccess)
        items.oracle = oracle   // só depois do `add`: o `update` é o único registro, e o `data` o devolve
        let updated = items.update(SecretItemAttributes.baseQuery(service: service, account: account),
                                   [kSecValueData as String: blob(salt: 0xD4, key: 0xE5, commitment: 0xF6)], under: .absent)
        #expect(updated == errSecSuccess)
        #expect(oracle.names == [label])
        #expect(oracle.data(label) == Data(repeating: 0xE5, count: 32))
    }

    @Test("Q3 — um item com controle de acesso de outra conta do mesmo serviço segue registrado inteiro (o `case` da v2 é só da v2)")
    func anotherAccountIsStillRegisteredWhole() throws {
        let oracle = ProcessMemoryOracle()
        let items = InMemoryKeychainItemStore()
        items.oracle = oracle
        let value = Data((1...40).map { UInt8($0) })
        #expect(items.add(try SecretItemAttributes.add(service: service, account: "outra.conta", data: value)) == errSecSuccess)
        #expect(oracle.names == ["keychain \(service)/outra.conta"])
        #expect(oracle.data("keychain \(service)/outra.conta") == value)
    }
}
