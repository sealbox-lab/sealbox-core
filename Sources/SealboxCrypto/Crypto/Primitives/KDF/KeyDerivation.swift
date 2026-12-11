import CryptoKit
import Foundation

/// Boundary do KDF de backup — **Argon2id via libsodium** (`crypto_pwhash`, `.Argon2ID13`).
/// Isola o backend: trocar pro `swift-crypto` (quando o Argon2id aterrissar lá) é uma impl nova
/// atrás deste protocolo, sem tocar o resto. A API do libsodium fixa **p=1** e não expõe
/// `secret`/`associated data` (criptografia.md §12). O que é nosso é o wrapper fino + o KAT (N6).
/// PÚBLICO (F6.1): é a costura do split §9 — o produto `SealboxKit` (app) injeta o Argon2id
/// real; o produto `SealboxKitCore` (o core, sem o sodium) NÃO tem impl (o sodium não linka lá).
public protocol KeyDerivation {
    /// Argon2id (RFC 9106). `iterations` = t (opslimit); `memoryKiB` = m (convertido p/ `memlimit`
    /// em bytes); `tagLength` = bytes de saída (Sealbox: 64 = 32 chave + 32 key-commitment, §12).
    func deriveKey(
        password: Data,
        salt: Data,
        iterations: Int,
        memoryKiB: Int,
        tagLength: Int
    ) throws -> SymmetricKey
}

// Público (F6.1): os erros do contrato `KeyDerivation` — a impl vive no produto do app.
public enum KeyDerivationError: Error, Equatable {
    case emptyPassword      // senha vazia — não é frase de recuperação, e o C não recebe um ponteiro que o Swift não garante não-nil (G4 r27, K2-2)
    case invalidSalt        // salt != crypto_pwhash_argon2id_SALTBYTES (16)
    case invalidTagLength   // < crypto_pwhash_argon2id_BYTES_MIN (16)
    case sodiumInitFailed   // sodium_init() == -1 — NENHUMA derivação prossegue (falha fechada, fix #2 09/06)
    case derivationFailed   // libsodium retornou != 0 (ex.: memória insuficiente)
}
