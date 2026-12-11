import CryptoKit
import Foundation
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco C7a — o KEM do modo na sessão 1:1 (criptografia.md §19.16.1, §19.16.11). Encapsular e decapsular dão o mesmo segredo
/// nos três modos; a pública viaja no envelope com 65/32/1.216 B (a P-256 na `x963Representation`); a chave recebida só vale
/// depois da operação de prova — o `init` do X25519 aceita os sete pontos de ordem baixa e o do X-Wing aceita 1.216 B quaisquer
/// (medido em 15/09) —; a encapsulação inválida faz a decapsulação lançar.
@Suite("SessionKEM (C7a, §19.16.1/§19.16.11)")
struct SessionKEMTests {
    static let lowOrderX25519: [String] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ]
    static let modes: [CryptoMode] = [.classic, .compact, .quantum]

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

    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    @Test("tamanhos por modo — pública no envelope 65/32/1.216 e enc 65/32/1.120, os do codec; segredo de 32 B")
    func sizes() throws {
        for mode in Self.modes {
            let dk = try SessionKEM.generateRatchetKey(mode: mode)
            let (enc, ss) = try SessionKEM.encapsulate(to: dk.publicKey)
            let s = SessionEnvelopeCodec.sizes(mode: mode)
            #expect(SessionKEM.envelopeBytes(of: dk).count == s.ek, "\(mode): pública")
            #expect(enc.count == s.enc, "\(mode): enc")
            #expect(ss.count == 32, "\(mode): segredo")
        }
        #expect(SessionEnvelopeCodec.sizes(mode: .classic).ek == 65)
    }

    @Test("ida e volta nos três modos — quem decapsula tira o segredo de quem encapsulou, contra a abertura e contra a pública do envelope")
    func roundTrip() throws {
        for mode in Self.modes {
            let dk = try SessionKEM.generateRatchetKey(mode: mode)
            let viaOpening = try SessionKEM.encapsulate(to: dk.publicKey)
            #expect(try SessionKEM.decapsulate(viaOpening.enc, with: dk) == viaOpening.ss, "\(mode): abertura")
            let key = try SessionKEM.ratchetPublicKey(SessionKEM.envelopeBytes(of: dk), mode: mode)
            #expect(key == dk.publicKey, "\(mode): a pública do envelope não volta a mesma chave")
            #expect(key.mode == mode, "\(mode): o modo da chave")
            let viaEnvelope = try SessionKEM.encapsulate(to: key)
            #expect(try SessionKEM.decapsulate(viaEnvelope.enc, with: dk) == viaEnvelope.ss, "\(mode): envelope")
            #expect(viaOpening.ss != viaEnvelope.ss, "\(mode): duas encapsulações com o mesmo segredo")
        }
    }

    @Test("a chave verdadeira passa na operação de prova nos três modos")
    func validKeysPass() throws {
        for mode in Self.modes {
            let ek = SessionKEM.envelopeBytes(of: try SessionKEM.generateRatchetKey(mode: mode))
            try SessionKEM.validate(try SessionKEM.ratchetPublicKey(ek, mode: mode))
        }
    }

    @Test("Compacto — os sete pontos de ordem baixa passam pelo parse e são recusados pela operação de prova e pela decapsulação")
    func compactLowOrder() throws {
        let dk = try SessionKEM.generateRatchetKey(mode: .compact)
        for h in Self.lowOrderX25519 {
            let raw = Self.hex(h)
            let key = try SessionKEM.ratchetPublicKey(raw, mode: .compact)
            #expect(throws: SessionKEMError.invalidKey, "validate aceitou \(h.prefix(8))") { try SessionKEM.validate(key) }
            #expect(throws: SessionKEMError.invalidKey, "decapsulate aceitou \(h.prefix(8))") {
                _ = try SessionKEM.decapsulate(raw, with: dk)
            }
        }
    }

    @Test("Clássico — 65 B fora da curva e 65 B zero são recusados no parse e na decapsulação")
    func classicOffCurve() throws {
        let dk = try SessionKEM.generateRatchetKey(mode: .classic)
        var offCurve = Data(Array(P256.KeyAgreement.PrivateKey().publicKey.x963Representation))
        offCurve[64] ^= 0x01
        for bad in [offCurve, Data(count: 65)] {
            #expect(throws: SessionKEMError.invalidKey) { _ = try SessionKEM.ratchetPublicKey(bad, mode: .classic) }
            #expect(throws: SessionKEMError.invalidKey) { _ = try SessionKEM.decapsulate(bad, with: dk) }
        }
    }

    @Test("Quantum — a operação de prova recusa a pública zero, a aleatória, a com a parte X25519 zerada ou de ordem baixa e a com coeficiente fora do módulo")
    func quantumInvalidPublicKeys() throws {
        var rng = SplitMix64(state: 0xC7A1)
        let real = Data(Array(try XWingMLKEM768X25519.PrivateKey().publicKey.rawRepresentation))
        var zeroX = real
        zeroX.replaceSubrange(1184..<1216, with: Data(count: 32))
        var badCoefficient = real
        badCoefficient[0] = 0xFF
        badCoefficient[1] = badCoefficient[1] | 0x0F
        var bad: [(String, Data)] = [("zero", Data(count: 1216)), ("aleatória", rand(1216, using: &rng)),
                                     ("parte X25519 zerada", zeroX), ("coeficiente 0xFFF", badCoefficient)]
        for h in Self.lowOrderX25519 {
            var withLowOrder = real
            withLowOrder.replaceSubrange(1184..<1216, with: Self.hex(h))
            bad.append(("parte X25519 \(h.prefix(8))", withLowOrder))
        }
        for (name, raw) in bad {
            let key = try SessionKEM.ratchetPublicKey(raw, mode: .quantum)
            #expect(throws: SessionKEMError.invalidKey, "validate aceitou: \(name)") { try SessionKEM.validate(key) }
        }
    }

    @Test("Quantum — a decapsulação lança com enc curto, zero ou com a parte X25519 de ordem baixa; com enc aleatório devolve outro segredo")
    func quantumInvalidEnc() throws {
        var rng = SplitMix64(state: 0xC7A2)
        let dk = try SessionKEM.generateRatchetKey(mode: .quantum)
        let real = try SessionKEM.encapsulate(to: dk.publicKey)
        let enc = Data(Array(real.enc))
        var bad: [(String, Data)] = [("1.119 B", Data(enc.prefix(1119))), ("zero", Data(count: 1120))]
        for h in Self.lowOrderX25519 {
            var withLowOrder = enc
            withLowOrder.replaceSubrange(1088..<1120, with: Self.hex(h))
            bad.append(("parte X25519 \(h.prefix(8))", withLowOrder))
        }
        for (name, e) in bad {
            #expect(throws: SessionKEMError.invalidKey, "decapsulou: \(name)") { _ = try SessionKEM.decapsulate(e, with: dk) }
        }
        #expect(try SessionKEM.decapsulate(rand(1120, using: &rng), with: dk) != real.ss)
    }

    /// O selo do regime de época (`HPKE.Sender`, o de `HPKEDHEncryption` e `HPKEKEMEncryption`, em `HPKEKeyEncryption.swift`) recusa a chave de ordem baixa; o `init` da chave não. Medido em 09/10
    /// (macOS 26.5, os dois modos): o `Sender` do Compacto lança para os sete pontos e o do Quantum lança para a pública X-Wing válida com a
    /// parte X25519 (os últimos 32 B) trocada por cada um dos sete. É o USO que recusa, não o parse. Regressão: se uma versão futura do
    /// CryptoKit deixar de lançar, este teste cai. A sessão tem a prova própria (`SessionKEM.validate`: `compactLowOrder` e `quantumInvalidPublicKeys`).
    @Test("o selo HPKE do regime de época recusa a chave de ordem baixa (Compacto e Quantum); o init da chave não")
    func sealRefusesLowOrderPoints() throws {
        let real = Data(Array(try XWingMLKEM768X25519.PrivateKey().publicKey.rawRepresentation))
        for h in Self.lowOrderX25519 {
            let point = Self.hex(h)
            let compact = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: point)
            #expect(throws: (any Error).self, "o selo Compacto aceitou \(h.prefix(8))") {
                _ = try HPKE.Sender(recipientKey: compact, ciphersuite: HPKEParameters.ciphersuite(for: .compact), info: HPKEParameters.info)
            }
            var withLowOrder = real
            withLowOrder.replaceSubrange(1184..<1216, with: point)
            let quantum = try XWingMLKEM768X25519.PublicKey(rawRepresentation: withLowOrder)
            #expect(throws: (any Error).self, "o selo Quantum aceitou a parte X25519 \(h.prefix(8))") {
                _ = try HPKE.Sender(recipientKey: quantum, ciphersuite: HPKEParameters.ciphersuite(for: .quantum), info: HPKEParameters.info)
            }
        }
    }
}
