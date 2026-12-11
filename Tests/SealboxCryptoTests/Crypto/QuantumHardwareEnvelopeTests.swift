import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.2 — `QuantumHardwareEnvelope` (§7 "Camada de hardware", version 0x04): a camada externa
/// que ata o ct do HPKE-X-Wing ao SEP. **N36-a/b/c no nível do envelope**, com o dublê
/// autorizado (MLKEM768 SOFTWARE no lugar do SEP — exceção única cravada 10/06 na
/// api-superficie; o probe F3.0 validou o dublê no sim). O N36 integrado (ordem-inversa no
/// `openQuantumHardware`) é F3.4; o atômico 1-LAContext é device (N36-d, Fase 7).
@Suite("QuantumHardwareEnvelope — N36 a/b/c (nível envelope, dublê software)")
struct QuantumHardwareEnvelopeTests {
    let envelope = QuantumHardwareEnvelope()
    let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 9)

    /// Fluxo REAL completo remetente→destinatário com o dublê: encapsula na pública (ss do
    /// remetente), decapsula na privada (ss do destinatário) — o envelope abre com o ss
    /// DECAPSULADO, não com o do seal (prova o caminho inteiro, não um espelho).
    @Test("N36-a — round-trip: seal com ss encapsulado, open com ss decapsulado → byte-a-byte")
    func n36aRoundTrip() throws {
        let kem = try MLKEM768.PrivateKey.generate()
        let encap = try kem.publicKey.encapsulate()
        let ctHPKE = Data((0..<777).map { UInt8($0 % 251) })   // ct_hpke arbitrário (o X-Wing real entra no F3.4)

        let outer = try envelope.seal(ctHPKE, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        let ssRecipient = try kem.decapsulate(encap.encapsulated)
        let opened = try envelope.open(outer, ss: ssRecipient, enc: encap.encapsulated, aad: aad)

        #expect(opened == ctHPKE)
        #expect(outer.count == ctHPKE.count + 12 + 16)   // combined = nonce(12) ‖ ct ‖ tag(16), layout §12
    }

    @Test("N36-b — tamper em outer_ct, na AAD e em enc_sep (o HKDF GHP) → openFailed, 100%")
    func n36bTamper() throws {
        let kem = try MLKEM768.PrivateKey.generate()
        let encap = try kem.publicKey.encapsulate()
        let ctHPKE = Data("conteúdo interno".utf8)
        let outer = try envelope.seal(ctHPKE, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        let ss = try kem.decapsulate(encap.encapsulated)

        var tamperedCT = outer; tamperedCT[20] ^= 0xFF
        #expect(throws: QuantumHardwareEnvelopeError.openFailed) {
            _ = try envelope.open(tamperedCT, ss: ss, enc: encap.encapsulated, aad: aad)
        }
        let otherAAD = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 10)
        #expect(throws: QuantumHardwareEnvelopeError.openFailed) {
            _ = try envelope.open(outer, ss: ss, enc: encap.encapsulated, aad: otherAAD)
        }
        var tamperedEnc = encap.encapsulated; tamperedEnc[0] ^= 0x01   // muda o K_env via info GHP
        #expect(throws: QuantumHardwareEnvelopeError.openFailed) {
            _ = try envelope.open(outer, ss: ss, enc: tamperedEnc, aad: aad)
        }
    }

    @Test("N36-c (nível envelope) — ss de OUTRA kemQuantumHW → openFailed (sem tocar nada interno)")
    func n36cWrongKey() throws {
        let kem = try MLKEM768.PrivateKey.generate()
        let encap = try kem.publicKey.encapsulate()
        let outer = try envelope.seal(Data("x".utf8), ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)

        let wrongKem = try MLKEM768.PrivateKey.generate()
        let wrongEncap = try wrongKem.publicKey.encapsulate()
        let wrongSS = try wrongKem.decapsulate(wrongEncap.encapsulated)
        #expect(throws: QuantumHardwareEnvelopeError.openFailed) {
            _ = try envelope.open(outer, ss: wrongSS, enc: encap.encapsulated, aad: aad)
        }
    }

    @Test("nonce fresco por seal — 2 seals da MESMA entrada divergem (eco do N4 na camada externa)")
    func freshNonce() throws {
        let kem = try MLKEM768.PrivateKey.generate()
        let encap = try kem.publicKey.encapsulate()
        let ct = Data("mesmo".utf8)
        let a = try envelope.seal(ct, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        let b = try envelope.seal(ct, ss: encap.sharedSecret, enc: encap.encapsulated, aad: aad)
        #expect(a != b)
    }
}
