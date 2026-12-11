import Testing
import Foundation
@_spi(SealboxInternal) import SealboxCrypto

/// §8.3 — o CSPRNG do sistema tem um dono (`SecureRandom`), e a falha do gerador LANÇA: os bytes só saem com o sucesso dele
/// (G4 r23, KC1 — antes o status voltava ao lado do buffer, e cada consumidor repetia a guarda sem teste).
@Suite("SecureRandom — os bytes só saem com o sucesso do gerador (§8.3, G4 r23 KC1)")
struct SecureRandomTests {
    @Test("o gerador que falha lança o erro único, mesmo tendo escrito no buffer: nenhum byte sai")
    func failingGeneratorThrows() {
        let failing = SecureRandom { count, into in
            into.initializeMemory(as: UInt8.self, repeating: 0xAB, count: count)
            return errSecMemoryError
        }
        #expect(throws: SecureRandomError.entropyUnavailable) { _ = try failing.bytes(16) }
    }

    @Test("gerador com outro código de falha (errSecParam) também lança — não só errSecMemoryError (19-T0084)")
    func outroCodigosFalha() {
        // A guarda é `status == errSecSuccess`: qualquer falha (qualquer errSec*) lança.
        // O mutante que troca por `!= errSecMemoryError` deixa `errSecParam` voltar bytes sem lançar.
        let failing = SecureRandom { count, into in
            into.initializeMemory(as: UInt8.self, repeating: 0xCD, count: count)
            return errSecParam
        }
        #expect(throws: SecureRandomError.entropyUnavailable) { _ = try failing.bytes(16) }
    }

    @Test("zero bytes devolve o vazio sem consultar o gerador: o buffer vazio não tem endereço garantido (M1-03)")
    func zeroBytesIsEmptyWithoutTheGenerator() throws {
        // O gerador que falha: se fosse consultado, lançaria; sem a guarda, o `baseAddress!` do buffer vazio derruba antes.
        let failing = SecureRandom { _, _ in errSecParam }
        let empty: Data = try failing.bytes(0)
        #expect(empty.isEmpty)
    }

    @Test("o de sucesso devolve os bytes que o gerador escreveu, do tamanho pedido")
    func succeedingGeneratorReturnsItsBytes() throws {
        let counting = SecureRandom { count, into in
            let bytes = into.bindMemory(to: UInt8.self, capacity: count)
            for i in 0..<count { bytes[i] = UInt8(i + 1) }
            return errSecSuccess
        }
        #expect(try counting.bytes(5) == Data([1, 2, 3, 4, 5]))
    }

    @Test("o do sistema devolve o tamanho pedido, e duas chamadas não se repetem")
    func systemGenerator() throws {
        let a = try SecureRandom.system.bytes(32), b = try SecureRandom.system.bytes(32)
        #expect(a.count == 32 && b.count == 32 && a != b)
    }
}
