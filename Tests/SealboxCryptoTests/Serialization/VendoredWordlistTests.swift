import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto

/// A guarda do loader de wordlist vendorizada (G4 r32, K-diff-1): o digest errado, a contagem errada e o recurso ausente falham
/// FECHADO (`nil`) — o `wordlistIntegrity` só prova o caminho feliz. O digest sai do mesmo cálculo dele (o canônico reconstruído da
/// lista que o próprio loader devolve), nada redigitado.
@Suite("VendoredWordlist — a guarda do loader (digest, contagem, recurso)")
struct VendoredWordlistTests {
    private func canonicalDigest() throws -> String {
        let words = try SecurityCode.wordlist()
        let canonical = Data((words.joined(separator: "\n") + "\n").utf8)
        return SHA3_256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    }

    @Test("o controle: com o digest e a contagem certos, o loader devolve as 1024 palavras")
    func controlLoads() throws {
        let words = VendoredWordlist.load(resource: "wordlist-en1024", digest: try canonicalDigest(), count: 1024)
        #expect(words?.count == 1024)
    }

    @Test("o digest trocado (o último caractere) falha fechado: nil")
    func wrongDigestFailsClosed() throws {
        var digest = try canonicalDigest()
        let last = digest.removeLast()
        digest.append(last == "0" ? "1" : "0")
        #expect(VendoredWordlist.load(resource: "wordlist-en1024", digest: digest, count: 1024) == nil)
    }

    @Test("a contagem errada, com o digest certo, falha fechado: nil")
    func wrongCountFailsClosed() throws {
        #expect(VendoredWordlist.load(resource: "wordlist-en1024", digest: try canonicalDigest(), count: 1023) == nil)
    }

    @Test("o recurso que não existe falha fechado: nil")
    func missingResourceFailsClosed() throws {
        #expect(VendoredWordlist.load(resource: "wordlist-inexistente", digest: try canonicalDigest(), count: 1024) == nil)
    }

    // ===== a lista ausente vira o erro tipado nos dois consumidores (G4 r33, K-diff-1) =====

    @Test("BIP39Codec: a lista ausente (nil) lança wordlistUnavailable; uma lista dada volta igual (o controle)")
    func bip39MissingListThrows() throws {
        #expect(throws: BIP39Error.wordlistUnavailable) { try BIP39Codec(loaded: nil) }
        let codec = try BIP39Codec(loaded: (words: ["a", "b"], lookup: ["a": 0, "b": 1]))
        #expect(codec.words == ["a", "b"])
    }

    @Test("SecurityCode: a lista ausente (nil) lança wordlistUnavailable; uma lista dada volta igual (o controle)")
    func securityCodeMissingListThrows() throws {
        #expect(throws: SecurityCode.Failure.wordlistUnavailable) { try SecurityCode.wordlist(from: nil) }
        #expect(try SecurityCode.wordlist(from: ["a", "b"]) == ["a", "b"])
    }
}
