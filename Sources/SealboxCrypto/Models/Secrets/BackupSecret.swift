import CryptoKit
import Foundation

/// Segredo que protege o backup — material **residente** num `SymmetricKey` (Camada 1; o que sobra depois de liberado:
/// ver `SecureText`, medido no simulador em 27/09, sem separar o CryptoKit do alocador). NUNCA `String` (princípio §8.1). A view decodifica a frase BIP-39 →
/// entropia 256b, entrega os bytes e descarta a própria `String`; o kit guarda só isto.
public struct BackupSecret: Sendable {
    // Decisão 1.11 (09/06): a chave de backup É a frase de recuperação de 24 palavras (256 bits,
    // BIP-39) — NUNCA uma senha humana, que reabriria o brute-force OFFLINE do blob iCloud intimado
    // (criptografia.md §12). Sem `Kind`/`case password`: o tipo torna a senha IRREPRESENTÁVEL
    // (não há variação a modelar) — pela CONVENÇÃO do único chamador de produção, que passa os 32 B da entropia da frase: o
    // `init(bytes:)` público NÃO confere o tamanho (G4 r24, K2-6).
    private let key: SymmetricKey

    /// Copia os bytes para o `SymmetricKey` (medido: `SecureScrubAliasingTests.symmetricKeyInitCopies`); quem os entrega zera a origem.
    public init(bytes: Data) {
        self.key = SymmetricKey(data: bytes)
    }

    /// Acesso de escopo curto aos bytes do segredo, para o KDF de backup (Argon2id,
    /// bloco 3). Os bytes não devem escapar da closure. `internal` — a view nunca os vê.
    func withBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try key.withUnsafeBytes(body)
    }
}
