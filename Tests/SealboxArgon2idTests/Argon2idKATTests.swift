import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(TestSupport) @testable import SealboxArgon2id
@_spi(TestSupport) @testable import SealboxArgon2id

/// N6 — KAT byte-equal do Argon2id (libsodium) contra vetor de referência **cross-impl**,
/// gerado OFFLINE com phc-winner-argon2 (impl `ref`; CLI validado reproduzindo os vetores t=3
/// auditados byte-a-byte antes de gerar os t=4 — calibração F2-A 12/06), NÃO os vetores do
/// próprio libsodium. Inputs fixos: password="sealbox-argon2id-kat" (20B), salt="0123456789abcdef"
/// (16B), t=4, m=64 MiB (65536 KiB, `-m 16` = 2^16 KiB), l=64. (RFC 9106 Appendix A literal usa
/// p=4+secret+ad, que a API pública do libsodium não expõe → não-executável; usamos vetor p=1 —
/// criptografia.md §12.)
///
/// Reprodução exata dos vetores (clonar P-H-C/phc-winner-argon2, `make`, então):
///   printf '%s' "sealbox-argon2id-kat" | ./argon2 "0123456789abcdef" -id -t 4 -m 16 -p 1 -l 64 -r   → vectorP1
///   printf '%s' "sealbox-argon2id-kat" | ./argon2 "0123456789abcdef" -id -t 4 -m 16 -p 4 -l 64 -r   → vectorP4
/// _source (R.16 P6 — proveniência machine-readable, par dos JSON de recurso):
///   { "impl_ref": "github.com/P-H-C/phc-winner-argon2 (implementação `ref`, autores do Argon2)",
///     "spec": "RFC 9106", "spec_url": "https://www.rfc-editor.org/rfc/rfc9106.txt",
///     "spec_sha256": "855c06f060379e34285e83a217e9069b5c72e161a1e54df9af5cd88dbb231f31",
///     "note": "vetor gerado OFFLINE pelo CLI acima (RFC 9106 App. A usa p=4+secret+ad, não expostos pela API libsodium)" }
@Suite("Argon2id — N6 KAT cross-impl (phc-winner-argon2)")
struct Argon2idKATTests {

    static let password = Data("sealbox-argon2id-kat".utf8)
    static let salt = Data("0123456789abcdef".utf8)
    static let vectorP1 = hexToData("324497df2f481cba5e845410346207a18d6babdd967273ec23f115662acb753ef4b6003257635d6873bea61dfeaa766d63f2f953cb4bda2382a251574fc89830")
    static let vectorP4 = hexToData("fda3eb97a13448f2118ad490fde2a3bfcf8b5842b377b7068fef4b4970d20aadbca00c4e6d57e8a18dd553a2f39358dbd8ad1be7f7c7e2fef6c2fd1534167b9a")

    @Test("KAT: libsodium (p=1 fixo) == vetor PHC p=1 byte-a-byte; e != vetor PHC p=4 (sanidade do p)")
    func n6KAT() throws {
        // Params vindos do CODEC (dono do wire §12): se a produção mudar t/m sem regenerar o
        // vetor, este KAT quebra — o vínculo caso-real⇔produção é executável, não prosa.
        let key = try Argon2id().deriveKey(
            password: Self.password, salt: Self.salt,
            iterations: SBXKCodec.kdfIterations, memoryKiB: SBXKCodec.kdfMemoryKiB, tagLength: 64
        )
        let derived = key.withUnsafeBytes { Data($0) }
        #expect(derived == Self.vectorP1)   // params Sealbox (p=1) batem byte-a-byte
        #expect(derived != Self.vectorP4)   // != p=4 → confirma p=1 fixo gravado no header
    }

    @Test("salt != 16 bytes é rejeitado (falha fechado, antes de derivar)")
    func invalidSalt() {
        #expect(throws: KeyDerivationError.invalidSalt) {
            _ = try Argon2id().deriveKey(
                password: Self.password, salt: Data(count: 8),
                iterations: 4, memoryKiB: 65536, tagLength: 64
            )
        }
    }

    @Test("G4 r23 (KR2) — a recusa do libsodium (memória abaixo do mínimo dele: 4 KiB < 8192 B) é .derivationFailed, nunca a chave de zeros que o C deixa no buffer ao recusar")
    func libsodiumRefusalClosesShut() {
        #expect(throws: KeyDerivationError.derivationFailed) {
            _ = try Argon2id().deriveKey(password: Self.password, salt: Self.salt, iterations: 4, memoryKiB: 4, tagLength: 64)
        }
    }

    @Test("G4 r23 (KR2) — tag abaixo do mínimo do libsodium (16 B) é recusada antes de derivar")
    func shortTagIsRefused() {
        #expect(throws: KeyDerivationError.invalidTagLength) {
            _ = try Argon2id().deriveKey(password: Self.password, salt: Self.salt, iterations: 4, memoryKiB: 65536, tagLength: 15)
        }
    }

    @Test("sodium_init() == -1 → .sodiumInitFailed ANTES de tocar crypto_pwhash (falha fechada)")
    func sodiumInitFailureClosesShut() {
        // O sodium_init real não falha sob demanda → injeta o flag (fix #2, auditoria 09/06; era
        // `_ = Argon2id.ready` fail-open). O erro DEDICADO ≠ .derivationFailed prova que lançou no
        // guard de init — antes de qualquer crypto_pwhash (que com rc != 0 daria .derivationFailed).
        #expect(throws: KeyDerivationError.sodiumInitFailed) {
            _ = try Argon2id(ready: false).deriveKey(
                password: Self.password, salt: Self.salt,
                iterations: 4, memoryKiB: 65536, tagLength: 64
            )
        }
    }
}

private func hexToData(_ hex: String) -> Data {
    var d = Data(capacity: hex.count / 2)
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        d.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return d
}
