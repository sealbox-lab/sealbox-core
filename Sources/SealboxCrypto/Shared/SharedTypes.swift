import CryptoKit
import Foundation

/// Origem da chave compartilhada (§12.6, cravado e343327) — contexto de confiança LOCAL:
/// vive no índice cifrado pela metadataKey (§13), populado no create e no aceite, e NUNCA
/// viaja (nem SBXS nem SBXG — não é atributo da chave). `receivedFrom` guarda o contactID do
/// remetente AUTENTICADO; contato removido depois → a UI degrada ("de contato removido").
public enum SharedKeyOrigin: Sendable, Equatable, Codable, Hashable {
    case created
    case receivedFrom(UUID)
}

/// O que a view vê de uma chave compartilhada (§12.6) — NUNCA o material. `label` é o rótulo
/// nomeável; o `mode` espelha o cofre (IRREVERSÍVEL). NÃO é um grupo: sem membros/admin.
/// `origin` nil = desconhecida (índice legado ou pós-restore — a origem não viaja no SBXK).
public struct SharedKey: Sendable, Equatable, Hashable {
    public let id: VaultKeyID          // keyId curto (8B) — roteia, não derivado da chave (§12.5/§12.6)
    public let label: String
    public let mode: VaultKeyMode
    public let origin: SharedKeyOrigin?
    /// O apagar foi mandado e ainda não concluiu (a chave não cifra nem decifra). Entra no `==`/`hash` sintetizados: é o que faz a linha remontar.
    public let deleting: Bool

    // Espelho do memberwise sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init(id: VaultKeyID, label: String, mode: VaultKeyMode, origin: SharedKeyOrigin?, deleting: Bool = false) {
        self.id = id; self.label = label; self.mode = mode; self.origin = origin; self.deleting = deleting
    }
}

/// Conteúdo cifrado com chave compartilhada — wire SBXG completo (5º magic), colável na entrada
/// do app; o magic roteia para o tratamento de chave compartilhada (telas/avisos próprios).
public struct SharedCiphertext: Sendable, Equatable {
    public let data: Data
    public init(data: Data) { self.data = data }
}

/// Erros do SHARE-OBJECT (a distribuição §12.6) — falha fechada.
public enum SharedKeyShareError: Error, Equatable {
    case malformedShare   // o texto não é um key-share válido (magic/estrutura/truncado)
    case labelNotShareable   // o rótulo não pode viajar num key-share: mais de 64 bytes UTF-8, ou com caractere de controle, separador de linha/parágrafo, override/isolamento bidi ou tag invisível (G4 r24, C2-4)
}

/// sharedKey recuperável que viaja no backup (campo (d) da api, materializado no F4.7). Forma
/// análoga à do cofre; SEM Equatable (a `key` é segredo — regra do fix #3).
public struct ExportableSharedKey: Sendable {
    public let keyId: Data
    public let label: String
    public let key: SymmetricKey

    public init(keyId: Data, label: String, key: SymmetricKey) {
        self.keyId = keyId
        self.label = label
        self.key = key
    }
}
