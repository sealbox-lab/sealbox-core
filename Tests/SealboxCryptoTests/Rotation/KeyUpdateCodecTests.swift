import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.4c — o key-update da sincronização (§11): cert-object SBXB kind 0x02 como TEXTO colável
/// (base64url, o alfabeto da casa — F4.1). O codec é WIRE PURO (stateless); o anti-rollback/raiz
/// fixada são da ADOÇÃO (`KeyRotation`, que tem o estado por contato).
@Suite("KeyUpdateCodec — cert-object como texto (§11/§8 kind 0x02)")
struct KeyUpdateCodecTests {
    let codec = KeyUpdateCodec()
    let serializer = CanonicalBundleSerializer()

    @Test("round-trip — exportKeyUpdate → decode: epoch/notAfter/cert/chaves preservados (SW e HW)")
    func roundTrip() throws {
        for mode in [HardwareMode.software, .hardware] {
            let kb = try InMemoryKeyStore().generateIdentity(name: "Ana", hardwareMode: mode)
            let update = codec.exportKeyUpdate(ChavesEmitiveis(bundle: kb))
            let co = try codec.decode(update)
            #expect(co.certEpoch == kb.certEpoch)
            #expect(co.notAfter == kb.notAfter)
            #expect(co.certificate == kb.certificate)
            #expect(co.kemQuantum.rawRepresentation == kb.kemQuantum.rawRepresentation)
            #expect((co.kemQuantumHW != nil) == (mode == .hardware))
        }
    }

    @Test("o texto é colável — base64url (sem +, / ou espaços; o alfabeto da casa)")
    func pastableAlphabet() throws {
        let kb = try InMemoryKeyStore().generateIdentity(name: "Ana", hardwareMode: .software)
        let text = codec.exportKeyUpdate(ChavesEmitiveis(bundle: kb)).text
        #expect(!text.contains("+") && !text.contains("/") && !text.contains(" "))
    }

    @Test("falha FECHADA — texto não-base64url → .malformedText; bundle kind 0x01 → .invalidObject")
    func failsClosed() throws {
        #expect(throws: KeyUpdateError.malformedText) {
            _ = try codec.decode(KeyUpdate(text: "isto não é base64url!!!"))
        }
        let kb = try InMemoryKeyStore().generateIdentity(name: "Ana", hardwareMode: .software)
        let bundleText = serializer.canonicalData(kb).base64URLEncodedString()   // kind 0x01, não update
        #expect(throws: KeyUpdateError.invalidObject) {
            _ = try codec.decode(KeyUpdate(text: bundleText))
        }
    }
}
