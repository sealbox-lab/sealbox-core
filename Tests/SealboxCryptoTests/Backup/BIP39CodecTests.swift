import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(TestSupport) @testable import SealboxArgon2id

/// F4.6 — BIP-39 (§12 "Frase de recuperação"): SÓ o mapeamento entropia↔24 palavras + checksum —
/// **SEM o seed step** (PBKDF2 descartado por spec; o stretching é o Argon2id). Wordlist EN-2048
/// oficial VENDORIZADA (bips@4f17dbfa — MESMO commit da PT §10; BIP-39 proíbe mudar wordlists,
/// idêntica a master) com SHA3-256 verificado no load, falha-fechada.
@Suite("BIP39Codec — entropia ↔ 24 palavras, sem seed step (§12)")
struct BIP39CodecTests {
    let codec = try! BIP39Codec()

    /// Vetores OFICIAIS do BIP-39 (trezor/python-mnemonic `vectors.json`, os canônicos
    /// referenciados pela própria BIP) — TODOS os casos de 256 bits (24 palavras).
    static let officialVectors: [(entropy: String, mnemonic: String)] = [
        ("0000000000000000000000000000000000000000000000000000000000000000",
         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"),
        ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
         "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"),
        ("8080808080808080808080808080808080808080808080808080808080808080",
         "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"),
        ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"),
        ("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
         "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"),
        ("9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
         "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside"),
        ("066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
         "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform"),
        ("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
         "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"),
    ]

    @Test("KAT — os 8 vetores oficiais de 256b: as 23 primeiras palavras batem o padrão (alfabeto/entropia); a 24ª não bate mais — dígito agora é Keccak, não SHA-256, então a frase deixa de ser BIP-39 (round-trip provado pelo próprio codec)")
    func officialVectorsKAT() throws {
        for v in Self.officialVectors {
            let entropy = Data(hexString: v.entropy)!
            let officialWords = v.mnemonic.split(separator: " ").map(String.init)
            // O encode devolve a FRASE JUNTADA num Data scrubbável (auditoria 04/07: o [String]
            // materializava a sequência no buffer do array, morto por ARC sem zeragem).
            let ourPhrase = try codec.encode(entropy: entropy)
            let ourWords = String(decoding: ourPhrase, as: UTF8.self).split(separator: " ").map(String.init)
            #expect(ourWords.count == 24)
            // As 23 primeiras palavras vêm SÓ do alfabeto + da codificação de entropia (ENT bits
            // diretos, sem checksum) — continuam PÚBLICAS e provando conformidade com o vetor
            // oficial do BIP-39 (decisão §8.1, `decisoes/agilidade-do-hash.md`).
            #expect(Array(ourWords.prefix(23)) == Array(officialWords.prefix(23)), "23 primeiras palavras")
            // A 24ª palavra (dígito verificador) NÃO bate mais com o vetor oficial, de propósito:
            // o dígito agora é Keccak (SHA3-256), não SHA-256 — a ÚNICA troca deste contrato que sai
            // de um padrão externo (G1, decisão de projeto). A frase deixa de ser BIP-39 e não é mais
            // legível por carteira de terceiros; o impacto de segurança é nulo (o dígito só pega erro
            // de digitação). Provado por ROUND-TRIP do próprio codec, não contra o padrão externo.
            #expect(try codec.decode(words: ourWords) == entropy, "round-trip do dígito novo")
        }
    }

    /// A 24ª palavra de cada vetor oficial com o dígito do Sealbox (SHA3-256). Os valores NÃO vêm deste
    /// codec: são os de `verify/internal/phrase`, uma implementação independente em Go (sem CryptoKit) que
    /// primeiro prova o próprio mapeamento reproduzindo as oito frases oficiais do BIP-39 inteiras, com o
    /// dígito do padrão. Sem esta tabela, o dígito só era provado por ida e volta no próprio codec, e um
    /// erro simétrico (o mesmo byte errado na geração e na conferência) passava verde no kit inteiro
    /// (medido em 23/09).
    static let sealboxLastWords = ["because", "tuition", "brick", "then", "machine", "kiss", "purity", "universe"]

    @Test("KAT independente — a 24ª palavra (dígito SHA3-256) bate com a implementação em Go da régua, nos 8 vetores")
    func sealboxChecksumKAT() throws {
        #expect(Self.sealboxLastWords.count == Self.officialVectors.count)
        for (i, v) in Self.officialVectors.enumerated() {
            let entropy = Data(hexString: v.entropy)!
            let ourPhrase = try codec.encode(entropy: entropy)
            let ourWords = String(decoding: ourPhrase, as: UTF8.self).split(separator: " ").map(String.init)
            #expect(ourWords.last == Self.sealboxLastWords[i], "24ª palavra do vetor \(i)")
            #expect(try codec.decode(words: Array(ourWords.prefix(23)) + [Self.sealboxLastWords[i]]) == entropy,
                    "a conferência aceita a 24ª palavra da referência, vetor \(i)")
        }
    }

    @Test("round-trip de entropia CSPRNG (24 palavras sempre, todas da lista)")
    func randomRoundTrip() throws {
        for _ in 0..<8 {
            let entropy = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            let phrase = try codec.encode(entropy: entropy)
            // Split efêmero SÓ no teste (entropia sintética deste run, não segredo real):
            let words = String(decoding: phrase, as: UTF8.self).split(separator: " ").map(String.init)
            #expect(words.count == 24)
            #expect(try codec.decode(words: words) == entropy)
        }
    }

    @Test("decode ESTRITO — checksum errado REJEITADO (pega erro de transcrição, §12)")
    func checksumRejected() throws {
        // 24× "abandon": as primeiras 23 são as do vetor 1, mas a 24ª ("abandon" ≠ "art") quebra o checksum.
        let words = Array(repeating: "abandon", count: 24)
        #expect(throws: BIP39Error.checksumMismatch) { _ = try codec.decode(words: words) }
        // Trocar UMA palavra do meio por outra válida também quebra:
        var v = Self.officialVectors[5].mnemonic.split(separator: " ").map(String.init)
        v[10] = "zoo"
        #expect(throws: BIP39Error.checksumMismatch) { _ = try codec.decode(words: v) }
    }

    @Test("decode ESTRITO — palavra fora da lista e contagem ≠ 24 rejeitadas tipadas")
    func malformedRejected() throws {
        var words = Self.officialVectors[0].mnemonic.split(separator: " ").map(String.init)
        words[3] = "ساندويتش"
        #expect(throws: BIP39Error.unknownWord("ساندويتش")) { _ = try codec.decode(words: words) }
        #expect(throws: BIP39Error.invalidWordCount(23)) {
            _ = try codec.decode(words: Array(repeating: "abandon", count: 23))
        }
        #expect(throws: BIP39Error.invalidEntropyLength(16)) {
            _ = try codec.encode(entropy: Data(repeating: 0, count: 16))   // nossa spec: SÓ 256b/24 palavras
        }
    }

    @Test("wordlist EN-2048 — única, ordenada (busca binária do BIP) e com o SHA3-256 da oficial")
    func wordlistIntegrity() throws {
        let words = codec.words
        #expect(words.count == 2048)
        #expect(Set(words).count == 2048)
        #expect(words == words.sorted())
        // Reprodução independente (o load de produção valida o SHA fail-closed; aqui re-hasheamos):
        let reconstructed = Data((words.joined(separator: "\n") + "\n").utf8)
        #expect(SHA3_256.hash(data: reconstructed).map { String(format: "%02x", $0) }.joined()
                == "72edddf549c15ed6957da7bc5881061db05b375c7c409c9d88bbf0034d6987fd")
    }
}

private extension Data {
    init?(hexString: String) {
        guard hexString.count % 2 == 0 else { return nil }
        var data = Data(capacity: hexString.count / 2)
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        self = data
    }
}
