import Foundation

/// keyId curto (8B na v1, o único tamanho que o SBXV lê e o cofre cunha: `SBXVCodec.keyIdLength`): roteia a decifração entre as N chaves (padrão
/// `kid` do JWE). Aleatório, guardado JUNTO da chave, **não derivado dela** — zero informação.
public typealias VaultKeyID = Data

/// O que a view vê de uma chave do chaveiro — NUNCA o material simétrico (vive só no Keychain).
public struct VaultKey: Sendable, Equatable, Hashable {
    public let id: VaultKeyID
    public let name: String
    public let mode: VaultKeyMode   // imutável após criação (§12.5)
    /// O apagar foi mandado e ainda não concluiu (a chave não cifra nem decifra). Entra no `==`/`hash` sintetizados: é o que faz a linha remontar.
    public let deleting: Bool

    // Espelho do memberwise sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init(id: VaultKeyID, name: String, mode: VaultKeyMode, deleting: Bool = false) {
        self.id = id; self.name = name; self.mode = mode; self.deleting = deleting
    }
}

/// Conteúdo cifrado do cofre — opaco pra view; wire SBXV completo, colável na entrada do app.
public struct VaultCiphertext: Sendable, Equatable {
    public let data: Data
    public init(data: Data) { self.data = data }
}

/// Erros do chaveiro — falha FECHADA, tipados (N26: "falha limpa").
public enum VaultError: Error, Equatable {
    case unknownKey(VaultKeyID)        // keyId sem chave (nunca existiu OU já shreddada — N26/N27)
    case corruptedKeyring              // índice presente mas ilegível
    case persistenceFailed(Int32)      // SecItem* status inesperado (verbatim p/ diagnóstico)
    /// Borda do colável (15.4/21.7, F5.6): o texto não é um SBXV/SBXG válido (base64/forma) —
    /// distinto de `unknownKey` (forma OK, chave ausente) e de falha de decifração (chave certa,
    /// conteúdo adulterado). A UI mostra "isto não parece...".
    case malformedCiphertext
    /// E4 simétrico (revisão 04/07): o encode recusa o que o decode de lá recusaria — no cofre,
    /// cifrar acima do teto seria PERDA DE ACESSO ao próprio conteúdo na volta.
    case plaintextTooLarge
    /// A chave com esse id já está neste aparelho (o mesmo compartilhamento aceito de novo, outro detentor que reenviou) — distinto da
    /// falha do Keychain (G4 r23, W2).
    case alreadyHeld(VaultKeyID)
}
