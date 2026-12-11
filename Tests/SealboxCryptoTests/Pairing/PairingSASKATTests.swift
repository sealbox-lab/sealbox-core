import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// KAT cruzado Swift × Go (TASK-76, spec v2.6, PR-1): o compromisso, a SAS, os 7 índices e as 7 palavras contra o vetor que o oráculo Go
/// independente gerou (`verify/internal/pairingsas`, escrito do texto da 76.3.2; o JSON é a saída do gerador, nunca editado à mão). O
/// round-trip Swift × Swift passaria com qualquer rótulo, ordem de campos ou deslocamento de bits; aqui o valor tem de ser o do Go.
@Suite("PairingSAS — KAT contra o oráculo Go independente (TASK-76, PR-1)")
struct PairingSASKATTests {
    struct Vector: Decodable {
        struct Commit: Decodable { let id, encodedRoot, inviteID, r, nonce, commitment: String }
        struct SAS: Decodable { let id, rA, rB, s: String; let indices: [Int]; let words: [String] }
        let label: String
        let commits: [Commit]
        let sas: [SAS]
    }

    static let vector: Vector = {
        let url = Bundle.module.url(forResource: "pairing_sas", withExtension: "json")!
        return try! JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
    }()

    private func hex(_ s: String) -> Data { VaultCommitVectorTests.hex(s) }

    @Test("PR-1: o compromisso do Swift é, byte a byte, o do Go — raízes de 1 a 1990 bytes, R no máximo e zero")
    func commitmentEqualsTheOracle() throws {
        #expect(Self.vector.commits.count >= 6)
        for c in Self.vector.commits {
            let secret = try #require(PairingSecret(bytes: hex(c.r) + hex(c.nonce)), "\(c.id): o R do vetor não cabe no tipo")
            #expect(PairingCommitment.make(encodedRoot: hex(c.encodedRoot), inviteID: hex(c.inviteID), secret: secret) == hex(c.commitment), "\(c.id)")
        }
    }

    @Test("PR-1: a SAS (XOR de 9 bytes) é a do Go, e é comutativa")
    func sasEqualsTheOracle() throws {
        #expect(Self.vector.sas.count >= 6)
        for c in Self.vector.sas {
            #expect(try PairingSAS.code(hex(c.rA), hex(c.rB)) == hex(c.s), "\(c.id)")
            #expect(try PairingSAS.code(hex(c.rB), hex(c.rA)) == hex(c.s), "\(c.id) invertida")
        }
    }

    @Test("PR-1: os 7 índices de 10 bits são os do Go")
    func indicesEqualTheOracle() throws {
        for c in Self.vector.sas {
            #expect(try PairingSAS.indices(hex(c.s)) == c.indices, "\(c.id)")
        }
    }

    @Test("PR-1: as 7 palavras são as do Go, com a lista vendida de 1024")
    func wordsEqualTheOracle() throws {
        for c in Self.vector.sas {
            #expect(try PairingSAS.words(hex(c.s)) == c.words, "\(c.id)")
        }
        // o vetor discrimina: há SAS cujos 7 índices não são todos iguais e uma com o índice máximo
        #expect(Self.vector.sas.contains { Set($0.indices).count > 3 })
        #expect(Self.vector.sas.contains { $0.indices.contains(1023) })
    }

    @Test("PR-1: a SAS de ponta a ponta — dois R viram as palavras do Go")
    func endToEndFromTheTwoRs() throws {
        for c in Self.vector.sas {
            let s = try PairingSAS.code(hex(c.rA), hex(c.rB))
            #expect(try PairingSAS.words(s) == c.words, "\(c.id)")
        }
    }
}
