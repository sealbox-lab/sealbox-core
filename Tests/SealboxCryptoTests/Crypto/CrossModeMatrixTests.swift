import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 10 — matriz 3×3 cross-mode (N1, **o último da Fase 1**). No NÍVEL HPKE: `seal(ciphersuite A)`
/// → `open(ciphersuite B)`. As 3 **diagonais** (A==B) fazem round-trip; as 6 **off-diagonal** (A≠B)
/// falham na **desencapsulação** — o `HPKE.Recipient` init rejeita um `enc` de outra ciphersuite/KEM
/// (tamanhos 65/32/1120 distintos, KEMs X-Wing↔Curve25519↔P-256). É o N1 do briefing ao pé da letra
/// ("abrir com Recipient(ciphersuite=B) → erro nos 6 cross").
///
/// Auto-contido: exercita o HPKE diretamente (não os internos do `MessageCipher`) — os mapeamentos
/// modo→ciphersuite/kem são locais DE PROPÓSITO (asserts do contrato; referenciar o dono
/// `HPKEParameters` testaria a==a). O downgrade end-to-end via wire é pego ANTES (codec/verify, N2
/// do 7.1/7.2b); a desencapsulação cross é a defesa-em-profundidade isolada aqui.
///
/// **0x04 (F3.5):** NÃO adiciona linha/coluna a esta matriz — a camada interna do 0x04 é a MESMA
/// ciphersuite X-Wing (a SEP envelopa por fora, §7). Os pares cross do 0x04 vivem no nível CIPHER
/// (`MessageCipherSecurityTests`): seletor §7, downgradeRejected (0x03→.hardware), hardwareUnavailable
/// (0x04→store sem hardware), espúrio 0x04→identidade .software, e o binding §5.4 (tamper nas 2 camadas).
@Suite("CrossMode — matriz 3×3 HPKE (N1)")
struct CrossModeMatrixTests {
    private let modes: [CryptoMode] = [.classic, .compact, .quantum]
    private let info = Data("Sealbox-v1".utf8)
    private let aad = Data("matriz-3x3".utf8)

    private func ciphersuite(_ mode: CryptoMode) -> HPKE.Ciphersuite {
        switch mode {
        case .classic: return .P256_SHA256_AES_GCM_256
        case .compact: return .Curve25519_SHA256_ChachaPoly
        case .quantum: return .XWingMLKEM768X25519_SHA256_AES_GCM_256
        }
    }
    private func encryptor(_ bundle: KeyBundle, _ mode: CryptoMode) -> any HPKEEncrypting {
        switch mode {
        case .classic: return HPKEDHEncryption(publicKey: bundle.kemClassic)
        case .compact: return HPKEDHEncryption(publicKey: bundle.kemCompact)
        case .quantum: return HPKEKEMEncryption(publicKey: bundle.kemQuantum)
        }
    }

    @Test("matriz 3×3: diagonal (A==B) round-trip; off-diagonal (A≠B) falha na desencapsulação")
    func crossModeMatrix() throws {
        let store = InMemoryKeyStore()
        let recipient = try store.generateIdentity(name: "Alice", hardwareMode: .software)
        let plaintext = Data("mensagem matriz".utf8)

        for a in modes {
            let (enc, ct) = try encryptor(recipient, a).seal(
                ciphersuite: ciphersuite(a), plaintext: plaintext, info: info, authenticating: aad)
            for b in modes {
                let opened = try? store.hpkeOperations(forMode: b).open(
                    ciphersuite: ciphersuite(b), encapsulatedKey: enc, ciphertext: ct, info: info, authenticating: aad)
                if a == b {
                    #expect(opened == plaintext, "diagonal \(a)→\(b): round-trip")
                } else {
                    #expect(opened == nil, "cross \(a)→\(b): desencapsulação incompatível deve falhar")
                }
            }
        }
    }
}
