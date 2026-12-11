import CryptoKit
import Foundation

/// Erros do BIP-39 — decode ESTRITO (§12): o checksum pega erro de transcrição; nunca corrige
/// em silêncio (a correção automática destravaria a identidade-raiz ERRADA — decisão §12 vs codex32).
// Público (F5.8): a UI distingue "frase não confere" (transcrição) de "frase não abre este backup".
public enum BIP39Error: Error, Equatable {
    case wordlistUnavailable        // recurso ausente OU hash divergente — falha fechada
    case invalidEntropyLength(Int)  // a NOSSA spec usa SÓ 256 bits (24 palavras) — outros ENT rejeitados
    case invalidWordCount(Int)
    case unknownWord(String)
    case checksumMismatch
}

/// BIP-39 (§12 "Frase de recuperação"): codificação TRANSCREVÍVEL de entropia — 32 bytes ↔ 24
/// palavras. **SEM o seed step** (o PBKDF2 do BIP foi descartado por spec; o stretching forte é o
/// Argon2id — a entropia decodificada entra DIRETO no KDF como material de senha). Checksum =
/// primeiros `ENT/32 = 8` bits de SHA3-256(entropia) → 264 bits → 24 grupos de 11.
///
/// **A frase DEIXA DE SER BIP-39** (decisão de projeto, `decisoes/agilidade-do-hash.md` §8.1,
/// 21/09): o dígito verificador acima é Keccak, não SHA-256 — o único ponto da troca que sai de um
/// padrão externo. Consequência: a frase não é mais legível por carteira de terceiros. O alfabeto e
/// a contagem de palavras (EN-2048, 24 palavras) seguem os mesmos, e o impacto de segurança da troca
/// é NULO — o dígito só pega erro de digitação, nunca decide a identidade-raiz.
///
/// **Wordlist EN-2048 oficial vendorizada** (`bip-0039/english.txt`, repo bitcoin/bips @
/// `4f17dbfa` — commit pinado próprio, sem relação com a EN-1024 do §80.7.6; baixada 11/06 e conferida idêntica a master,
/// como a BIP exige: wordlists publicadas não mudam). SHA3-256 verificado no load, falha fechada.
/// *(Distinta da wordlist do código de segurança §10 — EN-1024 da EFF, §80.7.6; dois sistemas diferentes.)*
@_spi(SealboxInternal) public struct BIP39Codec {
    private static let wordlistDigest = "72edddf549c15ed6957da7bc5881061db05b375c7c409c9d88bbf0034d6987fd"

    private static let cached: (words: [String], lookup: [String: Int])? = {
        guard let words = VendoredWordlist.load(resource: "wordlist-en",
                                                digest: wordlistDigest, count: 2048) else { return nil }
        var lookup: [String: Int] = [:]
        for (i, word) in words.enumerated() { lookup[word] = i }
        return (words, lookup)
    }()

    @_spi(SealboxInternal) public let words: [String]
    private let lookup: [String: Int]

    @_spi(SealboxInternal) public init() throws { try self.init(loaded: Self.cached) }

    /// O nil→erro mora aqui, testável com a lista dada (G4 r33, K-diff-1).
    init(loaded: (words: [String], lookup: [String: Int])?) throws {
        guard let loaded else { throw BIP39Error.wordlistUnavailable }
        self.words = loaded.words
        self.lookup = loaded.lookup
    }

    /// 256 bits → a FRASE de 24 palavras (espaço único) num `Data` SCRUBBÁVEL de buffer próprio.
    /// NUNCA `[String]` nem `[Int]` de índices no caminho (revisão adversarial 04/07 do B1-a,
    /// MEDIDO: o array devolvido materializava a SEQUÊNCIA — o segredo — em small-strings inline
    /// no buffer heap do array, morto por ARC sem zeragem; as palavras isoladas são públicas, a
    /// ordem não). O transiente entropia‖checksum vive em `Data` alocado inteiro (append
    /// realocaria deixando o buffer velho sem zeragem) e morre scrubbed; a frase é montada
    /// direto no buffer final (duas passadas de `index11` — nada intermediário retém a ordem).
    /// O scrub do RETORNO é responsabilidade do chamador (`generateRecoveryPhrase` o faz).
    @_spi(SealboxInternal) public func encode(entropy: Data) throws -> Data {
        guard entropy.count == 32 else { throw BIP39Error.invalidEntropyLength(entropy.count) }
        var bits = Data(count: 33)                              // 33 bytes = 264 bits exatos
        defer { bits.secureScrub() }
        bits.withUnsafeMutableBytes { dst in entropy.withUnsafeBytes { dst.copyMemory(from: $0) } }
        bits[32] = SHA3_256.hash(data: entropy).withUnsafeBytes { $0[0] }   // ENT/32 = 8 bits = o 1º byte

        var total = 23                                          // os 23 separadores " " (§12)
        for i in 0..<24 { total += words[Self.index11(bits, i)].utf8.count }
        var phrase = Data(count: total)
        phrase.withUnsafeMutableBytes { dst in
            var at = 0
            for i in 0..<24 {
                if i > 0 { dst[at] = 0x20; at += 1 }
                for byte in words[Self.index11(bits, i)].utf8 { dst[at] = byte; at += 1 }
            }
        }
        return phrase
    }

    /// 24 palavras → 256 bits, REJEITANDO checksum errado (transcrição) e palavra fora da lista.
    /// O segredo-mestre é montado em `Data` scrubbed (auditoria B2-b, como no encode); o retorno
    /// é materializado com buffer PRÓPRIO (`scrubbableCopyOf`) para o scrub do CHAMADOR ser real.
    @_spi(SealboxInternal) public func decode(words list: [String]) throws -> Data {
        guard list.count == 24 else { throw BIP39Error.invalidWordCount(list.count) }
        var bytes = Data(count: 33)
        defer { bytes.secureScrub() }   // cobre inclusive as saídas por throw
        for (i, word) in list.enumerated() {
            guard let idx = lookup[word] else { throw BIP39Error.unknownWord(word) }
            for b in 0..<11 where idx & (1 << (10 - b)) != 0 {
                let bit = i * 11 + b
                bytes[bit / 8] |= 1 << (7 - bit % 8)
            }
        }
        guard SHA3_256.hash(data: bytes.prefix(32)).withUnsafeBytes({ $0[0] }) == bytes[32] else {
            throw BIP39Error.checksumMismatch
        }
        return Data(scrubbableCopyOf: bytes.prefix(32))
    }

    /// O i-ésimo grupo de 11 bits (big-endian) — janela de 24 bits; o 3º byte do último grupo
    /// fica fora do buffer (os 264 bits acabam no byte 32) e entra como zero, sem contribuir.
    private static func index11(_ bytes: Data, _ i: Int) -> Int {
        let bitStart = i * 11
        let byte = bitStart / 8
        let shift = bitStart % 8
        let third = byte + 2 < bytes.count ? UInt32(bytes[byte + 2]) : 0
        let window = (UInt32(bytes[byte]) << 16) | (UInt32(bytes[byte + 1]) << 8) | third
        return Int((window >> (13 - shift)) & 0x7FF)
    }
}
