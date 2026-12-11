import Clibsodium
import CryptoKit
import Foundation
import SealboxCrypto

/// Argon2id via libsodium (`crypto_pwhash_argon2id`, `.Argon2ID13`) atrás do boundary
/// `KeyDerivation`. Wrapper fino — não reimplementa a primitiva (régua "padrões antes de
/// invenção"); o que é nosso é este wrapper + o KAT N6. `p=1` é fixo pela API do libsodium.
// spi (F6.1): o TestSupport injeta o Argon2id REAL nos mundos efêmeros (makeEphemeral kdf:) —
// os testes de backup (N7) rodam contra o KDF de verdade; produção usa o make do umbrella.
@_spi(TestSupport) public struct Argon2id: KeyDerivation {

    /// `sodium_init()` uma única vez, thread-safe (lazy static do Swift). `0` = ok, `1` = já estava
    /// inicializada, `-1` = FALHA — e aí NENHUMA derivação pode prosseguir (guard no `deriveKey`).
    static let ready: Bool = { sodium_init() >= 0 }()

    /// Injetável SÓ pro teste do caminho de falha (o `sodium_init` real não falha sob demanda);
    /// produção usa o default (o static acima).
    private let isReady: Bool

    /// O init de PRODUÇÃO (o make do umbrella usa) — `ready` do sodium_init real.
    @_spi(TestSupport) public init() { self.isReady = Argon2id.ready }
    /// Injetável SÓ pro teste do caminho de falha (interno — o teste importa @testable).
    init(ready: Bool) { self.isReady = ready }

    public func deriveKey(
        password: Data,
        salt: Data,
        iterations: Int,
        memoryKiB: Int,
        tagLength: Int
    ) throws -> SymmetricKey {
        // Falha FECHADA (fix #2, auditoria 09/06): era `_ = Argon2id.ready` — forçava o init e
        // DESCARTAVA o resultado, derivando sobre libsodium não-inicializada se ele falhasse.
        guard isReady else { throw KeyDerivationError.sodiumInitFailed }

        // Senha vazia não deriva (G4 r27, K2-2): o `baseAddress!` de um buffer vazio não é garantido não-nil.
        guard !password.isEmpty else { throw KeyDerivationError.emptyPassword }

        guard salt.count == Int(crypto_pwhash_argon2id_SALTBYTES) else {
            throw KeyDerivationError.invalidSalt
        }
        guard tagLength >= Int(crypto_pwhash_argon2id_BYTES_MIN) else {
            throw KeyDerivationError.invalidTagLength
        }

        // libsodium: memlimit em BYTES (m_cost = memlimit / 1024 KiB).
        let memlimit = memoryKiB * 1024
        var out = Data(count: tagLength)
        // Camada 2 em DEFER (higiene R.5 da auditoria 03/07): cobre também o rc != 0. Ao recusar, o libsodium ZERA o buffer
        // (`memset` no começo de `crypto_pwhash_argon2id`) e devolve -1: sem o `guard rc == 0` abaixo, a "chave" seria de zeros.
        defer { out.secureScrub() }

        let rc: Int32 = out.withUnsafeMutableBytes { outBuf in
            password.withUnsafeBytes { pwBuf in
                salt.withUnsafeBytes { saltBuf in
                    crypto_pwhash_argon2id(
                        outBuf.bindMemory(to: UInt8.self).baseAddress!,
                        UInt64(tagLength),
                        pwBuf.bindMemory(to: CChar.self).baseAddress!,
                        UInt64(password.count),
                        saltBuf.bindMemory(to: UInt8.self).baseAddress!,
                        UInt64(iterations),
                        memlimit,
                        Int32(crypto_pwhash_argon2id_ALG_ARGON2ID13)
                    )
                }
            }
        }
        guard rc == 0 else { throw KeyDerivationError.derivationFailed }
        return SymmetricKey(data: out)   // copiou; o defer zera o tag transiente
    }
}
