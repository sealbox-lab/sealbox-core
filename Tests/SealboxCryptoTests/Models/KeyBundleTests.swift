import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O teste real da leva 2a: a segurança-por-construção do `KeyBundle.init` —
/// a `kemQuantumHW` existe **sse** `hardwareMode == .hardware` (criptografia.md §8/§9).
/// (Fixtures em `TestFixtures` — extraídas no bloco 4.)
@Suite("KeyBundle.init — segurança por construção (kemQuantumHW ⇔ hardwareMode)")
struct KeyBundleTests {

    @Test("Software sem kemQuantumHW: válido")
    func softwareWithoutHW_valid() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false)
        #expect(b.kemQuantumHW == nil)
        #expect(b.hardwareMode == .software)
    }

    @Test("Hardware com kemQuantumHW: válido")
    func hardwareWithHW_valid() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true)
        #expect(b.kemQuantumHW != nil)
        #expect(b.hardwareMode == .hardware)
    }

    @Test("Software COM kemQuantumHW: rejeitado")
    func softwareWithHW_throws() {
        #expect(throws: KeyBundleError.hardwareModeMismatch) {
            _ = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: true)
        }
    }

    @Test("Hardware SEM kemQuantumHW: rejeitado")
    func hardwareWithoutHW_throws() {
        #expect(throws: KeyBundleError.hardwareModeMismatch) {
            _ = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: false)
        }
    }

    @Test("name == 64 bytes UTF-8: aceito (limite §8)")
    func name64_valid() throws {
        let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false,
                                            name: String(repeating: "x", count: 64))
        #expect(Data(b.name.utf8).count == 64)
    }

    @Test("K1-2 (G4 r24) — name com BOM inicial: rejeitado (.invalidName) na criação — o bundle que o próprio decode recusaria não nasce; o U+FEFF fora do começo passa")
    func leadingBOMName_throws() throws {
        for name in ["\u{FEFF}Ana", "\u{FEFF}", "\u{FEFF}\u{FEFF}Ana"] {
            #expect(throws: KeyBundleError.invalidName, "\(name.unicodeScalars.map(\.value))") {
                _ = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, name: name)
            }
        }
        for name in ["Ana\u{FEFF}", "A\u{FEFF}na"] {
            let b = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, name: name)
            #expect(Data(b.name.utf8) == Data(name.utf8))
            let s = CanonicalBundleSerializer()
            #expect(try s.decode(s.canonicalData(b)).name == name)   // e o wire que ele gera, o decode abre
        }
    }

    @Test("name > 64 bytes UTF-8: rejeitado (.nameTooLong)")
    func nameTooLong_throws() {
        #expect(throws: KeyBundleError.nameTooLong) {
            _ = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false,
                                            name: String(repeating: "x", count: 65))
        }
    }

    @Test("nome multibyte: 33 chars 'é' (≤64 chars, 66 bytes UTF-8) dá .nameTooLong (22-T0088)")
    func nameMultibyteTooLong_throws() {
        // 33 × "é": 33 caracteres (≤ 64), mas 66 bytes UTF-8 (> 64). A regra é por
        // BYTES (§8): `Data(name.utf8).count <= 64`. O mutante que trocou por `name.count`
        // passa este nome e SOBREVIVE — o teste quebra.
        let name = String(repeating: "é", count: 33)
        #expect(name.count == 33)
        #expect(Data(name.utf8).count == 66)
        #expect(throws: KeyBundleError.nameTooLong) {
            _ = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, name: name)
        }
    }
}
