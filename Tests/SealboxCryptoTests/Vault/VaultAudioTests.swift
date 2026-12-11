import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-129 (D1): o SBXV e o SBXG com áudio. A versão 0x02 no cabeçalho diz que o plaintext é o corpo do SBX1 com áudio
/// (`kind ‖ LP(texto) ‖ LP(áudio)`, pelo `MessageBodyCodec`); o 0x01 segue o texto cru, lido para sempre e o único gravado sem áudio. O
/// cabeçalho inteiro (com a versão) é a AAD; o `commitInfo` não muda.
@Suite("VaultCrypto — o áudio no SBXV e no SBXG (versão 0x02, TASK-129 D1)")
struct VaultAudioTests {
    static let keyId = Data(repeating: 0x5A, count: 8)
    static let audio = SealedAudioFixture.clip(byteCount: 300, fill: 0x07)
    static let max = PastedWireLimit.maxPlaintextUTF8Bytes

    static func lp(_ d: Data) -> Data { BE.u32(UInt32(d.count)) + d }

    @Test("ida e volta com áudio nos dois eixos: o cabeçalho diz 0x02, o open devolve o texto e o áudio")
    func roundTripWithAudio() throws {
        for domain in [VaultCrypto.Domain.vault, .shared] {
            let key = SymmetricKey(size: .bits256), crypto = VaultCrypto(domain: domain)
            let wire = try crypto.seal(text: Data("legenda".utf8), audio: Self.audio, vaultKey: key, keyId: Self.keyId)
            #expect(wire[wire.startIndex + 4] == SBXVCodec.versionAudio)
            let frame: Int = 46 + 12 + 16, body: Int = 1 + 4 + 7 + 4   // cabeçalho, nonce, tag; kind, LP do texto, o texto, LP do áudio
            #expect(wire.count == frame + body + Self.audio.count)   // sem padding: o fio diz o tamanho do áudio (D1)
            let opened = try crypto.open(wire, vaultKey: key)
            #expect(opened.text == Data("legenda".utf8))
            #expect(opened.audio == Self.audio)
        }
    }

    @Test("sem áudio grava 0x01 (o formato de sempre) e abre com o áudio nil; só áudio (texto vazio) abre com o texto vazio")
    func textStaysVersion1AndAudioOnlyOpens() throws {
        let key = SymmetricKey(size: .bits256), crypto = VaultCrypto()
        let text = try crypto.seal(Data("só texto".utf8), vaultKey: key, keyId: Self.keyId)
        #expect(text[text.startIndex + 4] == 0x01)
        let a = try crypto.open(text, vaultKey: key)
        #expect(a.text == Data("só texto".utf8))
        #expect(a.audio == nil)
        let only = try crypto.open(try crypto.seal(text: Data(), audio: Self.audio, vaultKey: key, keyId: Self.keyId), vaultKey: key)
        #expect(only.text.isEmpty)
        #expect(only.audio == Self.audio)
    }

    @Test("o teto é o AudioClip.fits (D2): o texto = R com o áudio = T − R sela e abre; o texto 1 B maior, o áudio nos 64 000 B do texto, o áudio vazio e o que o parse recusa não selam")
    func sealRespectsFits() throws {
        let key = SymmetricKey(size: .bits256), crypto = VaultCrypto(), reserve = AudioClip.reservedTextBytes
        let atMaxAudio = SealedAudioFixture.clip(byteCount: Self.max - reserve)
        let atMax = try crypto.seal(text: Data(repeating: 0x61, count: reserve), audio: atMaxAudio, vaultKey: key, keyId: Self.keyId)
        #expect(try crypto.open(atMax, vaultKey: key).audio == atMaxAudio)
        #expect(throws: MessageBodyError.malformedAudio) {
            _ = try crypto.seal(text: Data(repeating: 0x61, count: reserve + 1), audio: atMaxAudio, vaultKey: key, keyId: Self.keyId)
        }
        #expect(throws: MessageBodyError.malformedAudio) {
            _ = try crypto.seal(text: Data(), audio: SealedAudioFixture.clip(byteCount: Self.max - reserve + 1), vaultKey: key, keyId: Self.keyId)
        }
        #expect(throws: MessageBodyError.malformedAudio) {
            _ = try crypto.seal(text: Data("a".utf8), audio: Data(), vaultKey: key, keyId: Self.keyId)
        }
        // o áudio que o `parse` recusa (bytes que não são áudio selado; o cookie trocado) também não sela (§16.3.2, K9b)
        var badCookie = Self.audio
        badCookie[badCookie.startIndex + 13] ^= 0xFF
        for bad in [Data(repeating: 0x07, count: 300), badCookie] {
            #expect(throws: MessageBodyError.malformedAudio) {
                _ = try crypto.seal(text: Data("a".utf8), audio: bad, vaultKey: key, keyId: Self.keyId)
            }
        }
    }

    /// Forma canônica única: o 0x02 é o que o `seal(text:audio:)` grava (o kind 0x0C, a cópia bloqueada do SBXV/SBXG, com áudio). Cada
    /// desvio, selado com a chave certa (o AEAD abre), é recusado tipado; nada é devolvido.
    @Test("o 0x02 fora da forma recusa: áudio vazio, texto sem áudio, a cópia permitida, o key-share, LP sobrando, kind desconhecido (e o 0x08 de antes), soma fora do fits, vazio")
    func version2RefusesEveryOtherShape() throws {
        let key = SymmetricKey(size: .bits256), crypto = VaultCrypto()
        let t = Data("x".utf8)
        let cases: [(String, Data, MessageBodyError)] = [
            ("áudio vazio", Data([0x0C]) + Self.lp(t) + Self.lp(Data()), .malformedAudio),
            ("texto sem áudio (0x01)", Data([0x01]) + t, .malformedAudio),
            ("texto sem áudio (0x05)", Data([0x05]) + t, .malformedAudio),
            ("cópia permitida (0x0D)", Data([0x0D]) + Self.lp(t) + Self.lp(Self.audio), .malformedAudio),
            ("key-share (0x02)", Data([0x02]) + t, .malformedAudio),
            ("LP sobrando", Data([0x0C]) + Self.lp(t) + Self.lp(Self.audio) + Data([0x00]), .malformedAudio),
            ("kind desconhecido", Data([0xFF]) + Self.lp(t) + Self.lp(Self.audio), .unknownKind(0xFF)),
            ("o kind 0x08 de antes", Data([0x08]) + Self.lp(t) + Self.lp(Self.audio), .unknownKind(0x08)),
            ("soma = teto + 1", Data([0x0C]) + Self.lp(Data(count: 2)) + Self.lp(SealedAudioFixture.clip(byteCount: Self.max - 1)), .malformedAudio),
            ("vazio", Data(), .empty),
        ]
        for (name, plain, err) in cases {
            let wire = try crypto.seal(plain, version: SBXVCodec.versionAudio, vaultKey: key, keyId: Self.keyId)
            #expect(throws: err, "\(name)") { _ = try crypto.open(wire, vaultKey: key) }
        }
    }

    @Test("PREMISSA D1 (b): o 0x02 com o byte da versão rebaixado para 0x01 no fio não abre (o cabeçalho é a AAD); o 0x01 promovido a 0x02 também não")
    func versionIsAuthenticated() throws {
        for domain in [VaultCrypto.Domain.vault, .shared] {
            let key = SymmetricKey(size: .bits256), crypto = VaultCrypto(domain: domain)
            var down = try crypto.seal(text: Data("legenda".utf8), audio: Self.audio, vaultKey: key, keyId: Self.keyId)
            down[down.startIndex + 4] = 0x01
            #expect(throws: VaultCryptoError.decryptionFailed) { _ = try crypto.open(down, vaultKey: key) }
            var up = try crypto.seal(Data("texto".utf8), vaultKey: key, keyId: Self.keyId)
            up[up.startIndex + 4] = 0x02
            #expect(throws: VaultCryptoError.decryptionFailed) { _ = try crypto.open(up, vaultKey: key) }
        }
    }

    @Test("PREMISSA D1 (a), o mecanismo: a versão que o decoder não conhece recusa no parse, antes de qualquer chave (unsupportedVersion)")
    func unknownVersionRefusedBeforeTheKey() throws {
        var wire = try VaultCrypto().seal(text: Data("legenda".utf8), audio: Self.audio, vaultKey: SymmetricKey(size: .bits256), keyId: Self.keyId)
        wire[wire.startIndex + 4] = 0x03
        #expect(throws: SBXVDecodeError.unsupportedVersion(0x03)) { _ = try VaultCrypto().open(wire, vaultKey: SymmetricKey(size: .bits256)) }
    }

    @Test("o codec lê 0x01 e 0x02 com o mesmo cabeçalho de 46 B e devolve a versão; 0x00 e 0x03 recusam; o header re-emitido com a versão lida é o fio")
    func codecReadsBothVersions() throws {
        for magic in [SBXVCodec.magicSBXV, SBXVCodec.magicSBXG] {
            let codec = SBXVCodec(magic: magic)
            for version in [SBXVCodec.version, SBXVCodec.versionAudio] {
                let header = codec.header(aeadID: 0x01, keyId: Self.keyId, commit: Data(repeating: 0xC0, count: 32), version: version)
                #expect(header.count == 46)
                let wire = header + Data(count: 28)
                let c = try codec.decode(wire)
                #expect(c.version == version)
                #expect(c.aad == header)
                #expect(codec.header(aeadID: c.aeadID, keyId: c.keyId, commit: c.commit, version: c.version) + c.box == wire)
            }
            for bad: UInt8 in [0x00, 0x03] {
                let wire = codec.header(aeadID: 0x01, keyId: Self.keyId, commit: Data(count: 32), version: bad) + Data(count: 28)
                #expect(throws: SBXVDecodeError.unsupportedVersion(bad)) { _ = try codec.decode(wire) }
            }
        }
    }

    @Test("o conteúdo aberto se zera inteiro: o scrub zera o texto e o áudio")
    func contentScrubZeroesTextAndAudio() throws {
        let key = SymmetricKey(size: .bits256), crypto = VaultCrypto()
        var opened = try crypto.open(try crypto.seal(text: Data("legenda".utf8), audio: Self.audio, vaultKey: key, keyId: Self.keyId), vaultKey: key)
        opened.scrub()
        #expect(opened.text.allSatisfy { $0 == 0 } && opened.text.count == 7)
        #expect(opened.audio.map { $0.allSatisfy { $0 == 0 } && $0.count == Self.audio.count } == true)
    }

    /// TASK-55 (mutante `VaultCrypto.swift:105` RSE `body.scrub()`): quando `audioContent(_:buffers:)` recusa um `0x02` fora da forma
    /// canônica (cópia permitida `0x0D` com texto e áudio, ou texto sem áudio `0x01`), os buffers copiados em `body` têm de ser zerados
    /// fisicamente in-place antes do `throw`. O `TestOwnedBuffers` fornece memória fora do heap (padrão `0xEE`) para observar os bytes
    /// depois da recusa sem interferência do `ZeroingAllocator`; o texto de 32 B (> 14 B) evita o armazenamento inline de `Data`.
    @Test("TASK-55 · recusa em audioContent (0x0D e 0x01) zera fisicamente os buffers de body in-place antes de lançar (mata RSE na L105)")
    func rejectedAudioContentScrubsDecodedBodyInPlace() throws {
        let text = Data((0..<32).map { UInt8(0x41 + ($0 % 26)) })

        // Caso 1: 0x0D (cópia permitida com áudio) — aloca [0] texto (32 B) e [1] áudio (300 B)
        var allowedWithAudio = Data([0x0D]) + Self.lp(text) + Self.lp(Self.audio)
        defer { allowedWithAudio.secureScrub() }
        let ownedAudio = TestOwnedBuffers()
        #expect(throws: MessageBodyError.malformedAudio, "0x0D deve ser recusado em audioContent") {
            _ = try VaultCrypto.audioContent(allowedWithAudio, buffers: ownedAudio.make)
        }
        try #require(ownedAudio.count == 2, "0x0D: esperados 2 buffers (texto e áudio), vieram \(ownedAudio.count)")
        try #require(ownedAudio.contents[0].count == text.count)
        try #require(ownedAudio.contents[1].count == Self.audio.count)
        #expect(ownedAudio.contents[0] == Data(repeating: 0, count: text.count),
                "0x0D: o buffer do texto não foi zerado in-place ao recusar audioContent")
        #expect(ownedAudio.contents[1] == Data(repeating: 0, count: Self.audio.count),
                "0x0D: o buffer do áudio não foi zerado in-place ao recusar audioContent")

        // Caso 2: 0x01 (texto sem áudio) — aloca [0] texto (32 B)
        var textOnly = Data([0x01]) + text
        defer { textOnly.secureScrub() }
        let ownedText = TestOwnedBuffers()
        #expect(throws: MessageBodyError.malformedAudio, "0x01 deve ser recusado em audioContent") {
            _ = try VaultCrypto.audioContent(textOnly, buffers: ownedText.make)
        }
        try #require(ownedText.count == 1, "0x01: esperado 1 buffer (texto), vieram \(ownedText.count)")
        try #require(ownedText.contents[0].count == text.count)
        #expect(ownedText.contents[0] == Data(repeating: 0, count: text.count),
                "0x01: o buffer do texto não foi zerado in-place ao recusar audioContent")
    }
}
