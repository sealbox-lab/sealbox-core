import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.4a — decode do cert-object (SBXB **kind 0x02**, o key-update da sincronização §11): chaves
/// de operação correntes + certEpoch + notAfter + cert — SEM raiz/nome/modo (a raiz é a FIXADA do
/// contato; o `KeyUpdateCodec` junta as partes no F4.4c). Materializa o helper de parse prometido
/// no L87 da Fase 1 (extraído no 2º consumidor — o decode kind 0x01 reusa).
@Suite("CanonicalBundleSerializer — cert-object kind 0x02 (F4.4a, §8/§11)")
struct CertObjectTests {
    let serializer = CanonicalBundleSerializer()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func bundle(_ mode: HardwareMode) throws -> KeyBundle {
        try InMemoryKeyStore().generateIdentity(name: "Ana", hardwareMode: mode)
    }

    @Test("round-trip — certObject(kb) → decodeCertObject: ops/epoch/notAfter/cert preservados (SW e HW)")
    func roundTrip() throws {
        for mode in [HardwareMode.software, .hardware] {
            let kb = try bundle(mode)
            let co = try serializer.decodeCertObject(serializer.certObject(kb))
            #expect(co.certEpoch == kb.certEpoch)
            #expect(co.notAfter == kb.notAfter)
            #expect(co.certificate == kb.certificate)
            #expect(co.kemQuantum.rawRepresentation == kb.kemQuantum.rawRepresentation)
            #expect(co.signQuantum.rawRepresentation == kb.signQuantum.rawRepresentation)
            #expect((co.kemQuantumHW != nil) == (mode == .hardware))
        }
    }

    @Test("decode ESTRITO — kind trocado, truncado e sobra rejeitados (gêmeo do kind 0x01)")
    func strict() throws {
        let kb = try bundle(.software)
        #expect(throws: BundleDecodeError.unexpectedKind) {
            _ = try serializer.decodeCertObject(serializer.canonicalData(kb))   // kind 0x01 aqui é erro
        }
        let co = serializer.certObject(kb)
        // Todo kind que não é 0x02 é recusado, não só o 0x01 do bundle completo (G4 RR9; o 0x03 é o do bundle com a raiz, o mutante
        // "aceitar o 0x03" sobrevivia). O kind está no byte 5: magic(4) + versão(1).
        for kind: UInt8 in [0x00, 0x03, 0x04, 0xFF] {
            var wrong = co
            wrong[wrong.startIndex + 5] = kind
            #expect(throws: BundleDecodeError.unexpectedKind, "kind \(kind)") {
                _ = try serializer.decodeCertObject(wrong)
            }
        }
        #expect(throws: BundleDecodeError.truncated) {
            _ = try serializer.decodeCertObject(co.prefix(30))
        }
        #expect(throws: BundleDecodeError.trailingData) {
            _ = try serializer.decodeCertObject(co + Data([0x00]))
        }
        #expect(throws: BundleDecodeError.badMagic) {
            _ = try serializer.decodeCertObject(Data("XXXX".utf8) + co.dropFirst(4))
        }
    }

    @Test("rejeita keyCount=5 COM kemQuantumHW (0x06) e uma obrigatória faltando → .inconsistentKeyCount (gêmeo da guarda do kind 0x01)")
    func rejectsHWWithMissingRequiredKey() throws {
        // Mesma classe de entrada do kind 0x01 (V3, 11/09): keyCount=5 declarado com a 0x06 presente ⇒ falta
        // uma obrigatória; a guarda hasHW⇔keyCount vem antes do guard-let e é ELA que nomeia o erro.
        let co = serializer.certObject(try bundle(.hardware))
        for tag: UInt8 in [0x01, 0x02, 0x03, 0x04, 0x05] {
            #expect(throws: BundleDecodeError.inconsistentKeyCount, "sem a tag \(tag)") {
                _ = try serializer.decodeCertObject(Self.dropping(tag: tag, from: co))
            }
        }
    }

    /// Remove do wire o campo `{tag, len BE16, bytes}` de tag `tag` e decrementa o keyCount (byte 18, após
    /// magic(4)+version(1)+kind(1)+certEpoch(4)+notAfter(8)). Cirurgia por CAMPO (parse de tag/len), não por
    /// offset fixo — o kind 0x02 não tem builder (o `TestWireBuilder` monta o kind 0x01, com nome+modo).
    private static func dropping(tag: UInt8, from wire: Data) -> Data {
        var w = [UInt8](wire)
        var i = 19
        for _ in 0..<Int(w[18]) {
            let len = (Int(w[i + 1]) << 8) | Int(w[i + 2])
            if w[i] == tag {
                w.removeSubrange(i..<(i + 3 + len))
                w[18] -= 1
                break
            }
            i += 3 + len
        }
        return Data(w)
    }

    @Test("a cadeia FECHA com o decodado — KeyBundle reconstruído (raiz fixada + campos do update) valida")
    func chainClosesFromDecoded() throws {
        let kb = try bundle(.software)
        let co = try serializer.decodeCertObject(serializer.certObject(kb))
        // O que o KeyUpdateCodec fará (F4.4c): raiz/nome vêm do CONTATO; o resto do update.
        let rebuilt = try KeyBundle(
            kemClassic: co.kemClassic, kemCompact: co.kemCompact, kemQuantum: co.kemQuantum,
            signClassic: co.signClassic, signQuantum: co.signQuantum, kemQuantumHW: co.kemQuantumHW,
            identityRoot: kb.identityRoot, certificate: co.certificate, name: kb.name,
            hardwareMode: co.kemQuantumHW != nil ? .hardware : .software,
            certEpoch: co.certEpoch, notAfter: co.notAfter, invite: nil)
        #expect(CertificateChain().validate(rebuilt, fixedRoot: kb.identityRoot, now: now) == .valid)
    }
}
