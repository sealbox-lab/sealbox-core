import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// TASK-116 (26/11): o teto do nome que o app guarda e mostra, o mesmo da importação (`KeyBundle.init`, 64 BYTES UTF-8, §8). O `check` é o
/// fail-closed das entradas do kit; o `truncated` é o corte do campo de nome do app (`sealboxNameField`), sempre na fronteira de um caractere
/// inteiro (o agrupamento de grafemas), nunca no meio de um caractere UTF-8 nem de um emoji com modificador.
@Suite("TASK-116 — NameLimit: 64 bytes UTF-8, o corte na fronteira do caractere")
struct NameLimitTests {

    @Test("o check aceita 64 bytes e recusa 65 com o .nameTooLong; a conta é em bytes (33 × «é» = 66 bytes)")
    func checkCountsBytes() throws {
        try NameLimit.check(String(repeating: "x", count: 64))
        #expect(throws: KeyBundleError.nameTooLong) { try NameLimit.check(String(repeating: "x", count: 65)) }
        #expect(throws: KeyBundleError.nameTooLong) { try NameLimit.check(String(repeating: "é", count: 33)) }
    }

    @Test("o corte não mexe no que cabe e leva o que passa a 64 bytes")
    func truncatedKeepsWhatFits() {
        let fits = String(repeating: "x", count: 60) + "😀"   // 60 + 4 = 64 bytes
        #expect(NameLimit.truncated(fits) == fits)
        #expect(NameLimit.truncated(String(repeating: "x", count: 65)) == String(repeating: "x", count: 64))
    }

    @Test("o caractere de 4 bytes na fronteira sai inteiro, nunca pela metade")
    func truncatedNeverSplitsAScalar() throws {
        let name = String(repeating: "x", count: 62) + "😀"   // 66 bytes: o emoji cruza a fronteira
        let cut = NameLimit.truncated(name)
        #expect(cut == String(repeating: "x", count: 62))
        try NameLimit.check(cut)
    }

    @Test("o agrupamento de grafemas sai inteiro: o emoji com o tom de pele e o «e» com o acento combinante")
    func truncatedNeverSplitsAGrapheme() throws {
        // 👍🏽 = U+1F44D U+1F3FD (8 bytes): o 👍 sozinho caberia (60 + 4 = 64), mas é metade do caractere
        let thumbs = String(repeating: "x", count: 60) + "👍🏽"
        #expect(NameLimit.truncated(thumbs) == String(repeating: "x", count: 60))
        // e + U+0301 (3 bytes): o «e» sozinho caberia (63 + 1 = 64)
        let accent = String(repeating: "x", count: 63) + "e\u{301}"
        #expect(NameLimit.truncated(accent) == String(repeating: "x", count: 63))
        for name in [thumbs, accent] {
            let cut = NameLimit.truncated(name)
            try NameLimit.check(cut)
            #expect(Array(name).starts(with: Array(cut)), "o corte não é um prefixo de caracteres inteiros")
        }
    }

    @Test("AT6-02: a regra do nome que viaja (`SharedKeyLabel`) mora no SealboxCrypto, ao lado do teto, onde o import do convite a alcança: 64 B, sem \\n nem bidi")
    func shareableRuleLivesBesideTheCap() {
        #expect(SharedKeyLabel.maxBytes == NameLimit.maxBytes)
        #expect(SharedKeyLabel.isShareable(String(repeating: "x", count: 64)))
        #expect(!SharedKeyLabel.isShareable(String(repeating: "x", count: 65)))
        #expect(!SharedKeyLabel.isShareable("Ana\nBia"))
        #expect(!SharedKeyLabel.isShareable("Ana\u{202E}"))
        #expect(SharedKeyLabel.isShareable("👨‍👩‍👧"))
    }
}
