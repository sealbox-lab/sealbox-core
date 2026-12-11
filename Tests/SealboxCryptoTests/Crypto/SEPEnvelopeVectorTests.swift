import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto

/// G4 r24 (K1-1/K2-2, fecha o X3) — o K_env do envelope SEP e o `info` do HPKE contra um vetor INDEPENDENTE. O JSON sai do gerador em
/// Go (`verify/internal/sepenvvector`: `crypto/hkdf` + `crypto/sha3` + `crypto/aes`; os dois rótulos extraídos da criptografia.md por
/// regex, nunca editado à mão). O round-trip do `QuantumHardwareEnvelopeTests` passaria com qualquer rótulo, hash ou ordem do `info`,
/// porque `seal` e `open` erram juntos; aqui a chave tem de ser a que o Go calculou — e o `info` do HPKE o literal da spec.
@Suite("QuantumHardwareEnvelope — vetor independente do K_env e do info do HPKE (G4 r24)")
struct SEPEnvelopeVectorTests {
    struct Vector: Decodable {
        let hpkeInfo, envLabel, ssSep, encSep, kEnv, aad, ctHPKE, outerCT: String
    }

    static let vector: Vector = {
        let url = Bundle.module.url(forResource: "sep_envelope_kenv", withExtension: "json")!
        return try! JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
    }()

    private let envelope = QuantumHardwareEnvelope()
    private var v: Vector { Self.vector }
    private var ss: SymmetricKey { SymmetricKey(data: VaultCommitVectorTests.hex(v.ssSep)) }

    @Test("o `info` do HPKE é o literal que a spec crava (§5: info = \"Sealbox-v1\")")
    func hpkeInfoIsTheSpecLiteral() {
        #expect(HPKEParameters.info == Data(v.hpkeInfo.utf8))
        #expect(HPKEParameters.info.count == 10)
    }

    @Test("o `seal` de produção cifra sob o K_env do vetor: a chave do Go abre o que o Swift selou")
    func sealUsesTheVectorKEnv() throws {
        let ct = VaultCommitVectorTests.hex(v.ctHPKE)
        let outer = try envelope.seal(ct, ss: ss, enc: VaultCommitVectorTests.hex(v.encSep), aad: VaultCommitVectorTests.hex(v.aad))
        let opened = try AES.GCM.open(try AES.GCM.SealedBox(combined: outer), using: SymmetricKey(data: VaultCommitVectorTests.hex(v.kEnv)),
                                      authenticating: VaultCommitVectorTests.hex(v.aad))
        #expect(opened == ct)
    }

    @Test("o `open` de produção abre o outer_ct que o Go selou sob o K_env do vetor")
    func openOpensTheOuterBuiltByGo() throws {
        let opened = try envelope.open(VaultCommitVectorTests.hex(v.outerCT), ss: ss, enc: VaultCommitVectorTests.hex(v.encSep),
                                       aad: VaultCommitVectorTests.hex(v.aad))
        #expect(opened == VaultCommitVectorTests.hex(v.ctHPKE))
    }
}
