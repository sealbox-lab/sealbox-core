import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto

/// W9 (G4 r22/r23) — o key-commitment do SBXV e do SBXG contra um vetor INDEPENDENTE. O JSON sai do gerador em Go
/// (`verify/internal/sbxvvector`: `crypto/hkdf` + `crypto/sha3` + `crypto/aes`, nunca editado à mão): se o `derive` do `VaultCrypto`
/// trocar o hash, o rótulo, a ordem do `(K_enc, commit)`, o byte do aeadID, o keyId ou o sal, o commit e a chave de cifra saem
/// diferentes dos do Go e estes testes caem — o round-trip do `VaultCryptoTests` passaria, porque seal e open erram juntos.
@Suite("VaultCrypto — vetor independente do key-commitment (SBXV e SBXG, W9)")
struct VaultCommitVectorTests {
    struct Vectors: Decodable {
        struct Case: Decodable {
            let name, magic, vaultKey, keyId, plaintext, wire: String
            let aeadID: Int
            /// TASK-129 D1: a versão do cabeçalho; o texto e, só no 0x02, o áudio que o open devolve.
            let version: Int
            let text: String
            let audio: String?
        }
        let cases: [Case]
    }

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    static let vectors: Vectors = {
        let url = Bundle.module.url(forResource: "sbxv_commit_utc", withExtension: "json")!
        return try! JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }()

    private func crypto(for magic: String) -> VaultCrypto { VaultCrypto(domain: magic == "SBXG" ? .shared : .vault) }

    @Test("o contêiner que o Go montou abre no Swift: o commit (verificado antes do AEAD) e a K_enc são os da spec")
    func opensTheContainerBuiltByGo() throws {
        #expect(Self.vectors.cases.count == 6)
        #expect(Self.vectors.cases.filter { $0.version == 2 }.count == 2)
        for c in Self.vectors.cases {
            let opened = try crypto(for: c.magic).open(Self.hex(c.wire), vaultKey: SymmetricKey(data: Self.hex(c.vaultKey)))
            #expect(opened.text == Self.hex(c.text), "\(c.name)")
            #expect(opened.audio == c.audio.map(Self.hex), "\(c.name)")
        }
    }

    @Test("o header que o seal do Swift grava (magic ‖ version ‖ aeadID ‖ keyId ‖ commit) é o do Go, byte a byte")
    func sealWritesTheHeaderTheGoVectorHas() throws {
        for c in Self.vectors.cases {
            let key = SymmetricKey(data: Self.hex(c.vaultKey))
            let sealed = if let audio = c.audio {
                try crypto(for: c.magic).seal(text: Self.hex(c.text), audio: Self.hex(audio), vaultKey: key, keyId: Self.hex(c.keyId))
            } else {
                try crypto(for: c.magic).seal(Self.hex(c.plaintext), vaultKey: key, keyId: Self.hex(c.keyId))
            }
            #expect(sealed.prefix(46) == Self.hex(c.wire).prefix(46), "\(c.name)")
            #expect(sealed.count == Self.hex(c.wire).count, "\(c.name): o corpo do 0x02 tem o tamanho do Go")
        }
    }
}
