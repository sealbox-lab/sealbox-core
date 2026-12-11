import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 4c — decode estrito + round-trip. `canonicalData(decode(w)) == w` (+ N19) prova o
/// round-trip; o spot-check dos campos fecha a janela de bug simétrico encode/decode.
@Suite("CanonicalBundleSerializer 4c — decode estrito + round-trip")
struct CanonicalBundleSerializer4cTests {
    let s = CanonicalBundleSerializer()

    @Test("round-trip por re-encode: canonicalData(decode(w)) == w (SW e HW)")
    func roundTripReEncode() throws {
        for (mode, inc) in [(HardwareMode.software, false), (HardwareMode.hardware, true)] {
            let b = try TestFixtures.makeBundle(hardwareMode: mode, includeHW: inc)
            let w = s.canonicalData(b)
            #expect(s.canonicalData(try s.decode(w)) == w)
        }
    }

    @Test("spot-check dos campos decodados (epoch/notAfter/mode/name + pubkeys via rawRepresentation)")
    func spotCheckFields() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true, name: "Bia 🔒", certEpoch: 7)
        let d = try s.decode(s.canonicalData(b))
        #expect(d.certEpoch == 7)
        #expect(d.notAfter == b.notAfter)
        #expect(d.hardwareMode == .hardware)
        #expect(d.name == "Bia 🔒")
        #expect(d.kemClassic.compressedRepresentation == b.kemClassic.compressedRepresentation)
        #expect(d.kemCompact.rawRepresentation == b.kemCompact.rawRepresentation)
        #expect(d.kemQuantum.rawRepresentation == b.kemQuantum.rawRepresentation)
        #expect(d.signClassic.rawRepresentation == b.signClassic.rawRepresentation)
        #expect(d.signQuantum.rawRepresentation == b.signQuantum.rawRepresentation)
        #expect(d.kemQuantumHW?.rawRepresentation == b.kemQuantumHW?.rawRepresentation)
        #expect(d.identityRoot.mldsa.rawRepresentation == b.identityRoot.mldsa.rawRepresentation)
        #expect(d.identityRoot.ed25519.rawRepresentation == b.identityRoot.ed25519.rawRepresentation)
        #expect(d.certificate == b.certificate)
    }

    @Test("rejeita trailing (sobra) e truncamento")
    func rejectsTrailingAndTruncated() throws {
        let w = s.canonicalData(try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false))
        #expect(throws: BundleDecodeError.trailingData) { _ = try s.decode(w + Data([0x00])) }
        #expect(throws: BundleDecodeError.truncated) { _ = try s.decode(Data(w.prefix(100))) }
    }

    @Test("rejeita magic/version errados e kind 0x02 (cert-object não é bundle)")
    func rejectsHeader() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var badMagic = [UInt8](s.canonicalData(b)); badMagic[0] = 0x58
        #expect(throws: BundleDecodeError.badMagic) { _ = try s.decode(Data(badMagic)) }
        var badVer = [UInt8](s.canonicalData(b)); badVer[4] = 0x02
        #expect(throws: BundleDecodeError.unsupportedVersion) { _ = try s.decode(Data(badVer)) }
        #expect(throws: BundleDecodeError.unexpectedKind) { _ = try s.decode(s.certObject(b)) }
    }

    @Test("rejeita type_tag desconhecido (offset 19 = primeiro tag)")
    func rejectsUnknownTag() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var w = [UInt8](s.canonicalData(b)); w[19] = 0x7F
        #expect(throws: BundleDecodeError.unknownTypeTag) { _ = try s.decode(Data(w)) }
    }

    @Test("rejeita hardwareMode adulterado: mente 'hardware' sem kemQuantumHW (→ .inconsistentKeyCount) e byte inválido (→ .invalidHardwareMode)")
    func rejectsTamperedHardwareMode() throws {
        // último byte do wire SW = hardwareMode (0x02). Mentir 0x01 (hardware) sem a kemQuantumHW
        // no opKeys assinado é incoerente — o KeyBundle.init rejeita; o decode reporta inconsistência.
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var lyingHW = [UInt8](s.canonicalData(b)); lyingHW[lyingHW.count - 1] = 0x01
        #expect(throws: BundleDecodeError.inconsistentKeyCount) { _ = try s.decode(Data(lyingHW)) }
        var badByte = [UInt8](s.canonicalData(b)); badByte[badByte.count - 1] = 0x03
        #expect(throws: BundleDecodeError.invalidHardwareMode) { _ = try s.decode(Data(badByte)) }
    }

    @Test("rejeita pubkey malformada: o tipo CryptoKit recusa (§9 L525) — nunca aceita bytes crus")
    func rejectsInvalidPublicKey() throws {
        // campo 0x01 (P256 comprimida): tag@19, len@20-21, 33 bytes @22. 0xFF* não é ponto válido.
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var w = [UInt8](s.canonicalData(b))
        for i in 22..<55 { w[i] = 0xFF }
        #expect(throws: BundleDecodeError.invalidPublicKey) { _ = try s.decode(Data(w)) }
    }

    @Test("rejeita type_tags fora de ordem: campos 0x01/0x02 trocados → não estritamente crescente")
    func rejectsTagsOutOfOrder() throws {
        // troca os blocos íntegros 0x01 (P256, 36 B) e 0x02 (X25519, 35 B): o 2º tag (0x01) deixa de
        // ser > o 1º (0x02), barrado ANTES de parsear a chave — testa a ordem, não o tamanho.
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var w = [UInt8](s.canonicalData(b))
        let f1 = Array(w[19..<55]); let f2 = Array(w[55..<90])
        w.replaceSubrange(19..<90, with: f2 + f1)
        #expect(throws: BundleDecodeError.tagsOutOfOrder) { _ = try s.decode(Data(w)) }
    }

    // --- Ramos cobertos via construtor de wire (corrupção por campo, não por offset) ---

    @Test("construtor de wire é fiel ao canonicalData (corrupções partem do wire real)")
    func builderFidelity() throws {
        for (m, inc) in [(HardwareMode.software, false), (HardwareMode.hardware, true)] {
            let b = try TestFixtures.makeBundle(hardwareMode: m, includeHW: inc)
            #expect(TestWireBuilder.validKind01(from: b).build() == s.canonicalData(b))
        }
    }

    @Test("rejeita name não-UTF8 (.invalidName)")
    func rejectsInvalidName() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var w = TestWireBuilder.validKind01(from: b)
        w.nameBytes = Data([0xFF, 0xFE, 0xFD])   // 0xFF/0xFE são proibidos em UTF-8
        #expect(throws: BundleDecodeError.invalidName) { _ = try s.decode(w.build()) }
    }

    @Test("K1-2 (G4 r24) — o nome com BOM inicial é recusado (.invalidName): o Foundation descarta o BOM ao ler, e o re-encode deixaria de ser o wire lido")
    func rejectsLeadingBOMName() throws {
        // a premissa, medida aqui: `String(data:encoding:)` descarta o BOM inicial, então o re-encode NÃO é byte a byte o que foi lido
        let withBOM = Data([0xEF, 0xBB, 0xBF, 0x41])
        let read = try #require(String(data: withBOM, encoding: .utf8))
        #expect(Data(read.utf8) != withBOM)
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        for name in [withBOM, Data([0xEF, 0xBB, 0xBF]), Data([0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF, 0x41])] {
            var w = TestWireBuilder.validKind01(from: b)
            w.nameBytes = name
            #expect(throws: BundleDecodeError.invalidName, "\(Array(name))") { _ = try s.decode(w.build()) }
        }
        // o controle: o U+FEFF fora do começo é um nome como outro qualquer, e o re-encode o devolve idêntico
        for name in [Data([0x41, 0xEF, 0xBB, 0xBF]), Data([0x41, 0xEF, 0xBB, 0xBF, 0x42])] {
            var w = TestWireBuilder.validKind01(from: b)
            w.nameBytes = name
            let wire = w.build()
            #expect(s.canonicalData(try s.decode(wire)) == wire, "\(Array(name))")
        }
    }

    @Test("rejeita IdentityRoot != 1984B (.invalidRootLength)")
    func rejectsInvalidRootLength() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        var w = TestWireBuilder.validKind01(from: b)
        w.fields[w.fields.count - 1].bytes = Data(repeating: 0x00, count: 1983)   // raiz encurtada 1B
        #expect(throws: BundleDecodeError.invalidRootLength) { _ = try s.decode(w.build()) }
    }

    @Test("rejeita keyCount=6 COM kemQuantumHW (0x06) e uma obrigatória faltando → .inconsistentKeyCount (a guarda hasHW⇔keyCount, não o guard-let)")
    func rejectsHWWithMissingRequiredKey() throws {
        // A guarda `(hasHW && 7) || (!hasHW && 6)` só é alcançável por aqui: keyCount=6 declarado e as 6 tags
        // presentes incluem a 0x06 — logo omitem uma obrigatória. O `guard let` seguinte também rejeitaria
        // (.missingRequiredKey); o que este teste fixa é QUAL erro sai e que a guarda vem antes. Nasceu do
        // V3 (11/09): os 2 mutantes `&&→||` dessa guarda sobreviviam — só o erro mudava, e ninguém o afirmava.
        let b = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true)
        for tag: UInt8 in [0x01, 0x02, 0x03, 0x04, 0x05, 0x07] {
            var w = TestWireBuilder.validKind01(from: b)
            w.fields.removeAll { $0.tag == tag }
            w.keyCount = 0x06
            #expect(throws: BundleDecodeError.inconsistentKeyCount, "sem a tag \(tag)") { _ = try s.decode(w.build()) }
        }
    }
}
