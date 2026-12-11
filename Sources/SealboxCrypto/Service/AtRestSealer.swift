import CryptoKit
import Foundation
import Security

/// §37.2 — o selo do que não tem fonte (o compor, a leitura aberta, o pareamento) enquanto o app está trancado. UMA chave por rodada
/// (um trancar), AES-GCM por texto com a AAD `"sealbox.atrest.v1" ‖ 0x00 ‖ dono ‖ 0x00 ‖ campo`, de conjuntos fixos: o selo de um dono
/// não abre no lugar de outro. A chave da rodada, com a SUK no cache, vai embrulhada por ela SEM nunca buscá-la (o selo roda no
/// `lockForIdle`: buscar seria Face ID fora de gesto); sem a SUK no cache, vai a um item próprio `.biometryCurrentSet` (a conta
/// `atrest.<id>`, no serviço da sessão, onde o pânico e o "Apagar identidade" o levam junto), que o abrir apaga depois de ler.
/// Abrir pela SUK também nunca a busca: o cache frio é o erro `coldCache`.
///
/// Os colaboradores entram por `init` (a SUK e o Keychain do grafo; a fonte da chave, para o teste medir a zeragem — F-05). A chave
/// da rodada vive num `Data` de buffer próprio que este tipo zera (`secureScrub`) depois de usar, em todo caminho.
@_spi(SealboxInternal) public struct AtRestSealer {
    private static let context = "sealbox.atrest.v1"
    /// A AAD do embrulho da chave da rodada pela SUK (o item próprio não a usa: a proteção dele é o controle de acesso).
    private static let wrapAAD = "sealbox.atrest.v1.roundkey"
    private static let accountPrefix = "atrest."
    static let owners: Set<String> = ["compor.pager", "compor.lista", "compor.vaga", "leitura", "pareamento", "arquivo.aberto"]   // "arquivo.aberto": o fio do `_.sbx1` aberto (TASK-129, decisão do dono de 18/11)
    static let fields: Set<String> = ["texto", "chave", "wire", "convite", "audio"]   // "audio": o áudio do compor e do leitor (TASK-129, §7)

    private let unlock: SessionUnlock
    private let itemStore: any KeychainItemStore
    /// Os 32 bytes da chave da rodada num `Data` que quem recebe zera. O padrão é a CryptoKit (CSPRNG do sistema, §14).
    private let keySource: () -> Data

    @_spi(SealboxInternal) public init(unlock: SessionUnlock, itemStore: any KeychainItemStore, keySource: @escaping () -> Data = AtRestSealer.freshRoundKey) {
        self.unlock = unlock
        self.itemStore = itemStore
        self.keySource = keySource
    }

    @_spi(SealboxInternal) public static func freshRoundKey() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    /// A rodada inteira ou nada: os rótulos são conferidos antes de a chave nascer, e o item próprio (o último passo) só é criado com
    /// tudo já cifrado — nenhuma falha deixa item órfão atrás de si.
    @_spi(SealboxInternal) public func seal(_ texts: [(owner: String, field: String, text: SecureText)]) throws -> AtRestSeal {
        let aads = try texts.map { try Self.aad(owner: $0.owner, field: $0.field) }
        var roundKey = keySource()
        defer { roundKey.secureScrub() }
        guard roundKey.count == 32 else { throw AtRestError.keychainFailed(errSecParam) }   // nunca AES-128 em silêncio
        let key = SymmetricKey(data: roundKey)
        var entries: [AtRestSeal.Entry] = []
        for (text, aad) in zip(texts, aads) {
            var plaintext = text.text.copyBytes()
            defer { plaintext.secureScrub() }
            guard let combined = try AES.GCM.seal(plaintext, using: key, authenticating: aad).combined else {
                throw AtRestError.keychainFailed(errSecParam)   // nonce de 12 B: inatingível
            }
            entries.append(.init(owner: text.owner, field: text.field, sealed: combined))
        }
        if let wrapped = try unlock.wrapFromCache(roundKey, aad: Self.wrapAAD) {
            return AtRestSeal(key: .wrapped(wrapped), entries: entries)
        }
        let account = Self.accountPrefix + UUID().uuidString
        let added = itemStore.add(try SecretItemAttributes.add(service: SessionUnlock.service, account: account, data: roundKey))
        guard added == errSecSuccess else { throw AtRestError(keychainStatus: added) }
        return AtRestSeal(key: .item(account: account), entries: entries)
    }

    /// Os textos na ordem em que foram selados. Pela SUK: só o cache (o `coldCache` deixa o selo intacto). Pelo item: a leitura é a
    /// biometria, e o item é apagado logo depois de lido — abrir de novo não existe.
    @_spi(SealboxInternal) public func open(_ seal: AtRestSeal) throws -> [SecureText] {
        let aads = try seal.entries.map { try Self.aad(owner: $0.owner, field: $0.field) }
        var roundKey = try recoverRoundKey(seal.key)
        defer { roundKey.secureScrub() }
        guard roundKey.count == 32 else { throw AtRestError.notMatching }
        let key = SymmetricKey(data: roundKey)
        return try zip(seal.entries, aads).map { entry, aad in
            do {
                var plaintext = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.sealed), using: key, authenticating: aad)
                defer { plaintext.secureScrub() }
                return SecureText(plaintext)
            } catch { throw AtRestError.notMatching }   // o AEAD não abre: adulterado, ou a AAD de outro dono/campo
        }
    }

    private func recoverRoundKey(_ key: AtRestSeal.Key) throws -> Data {
        switch key {
        case .wrapped(let blob):
            do {
                guard let raw = try unlock.unwrapFromCache(blob, aad: Self.wrapAAD) else { throw AtRestError.coldCache }
                return raw
            } catch SessionUnlock.Failure.corruptedKey { throw AtRestError.notMatching }
        case .item(let account):
            let (status, result) = itemStore.copyMatching(SecretItemAttributes.query(service: SessionUnlock.service, account: account), under: .absent)
            switch status {
            case errSecSuccess: break
            case errSecItemNotFound: throw AtRestError.notMatching
            default: throw AtRestError(keychainStatus: status)
            }
            guard var raw = result.take() else { throw AtRestError.notMatching }
            let deleted = itemStore.delete(SecretItemAttributes.baseQuery(service: SessionUnlock.service, account: account))
            guard deleted == errSecSuccess || deleted == errSecItemNotFound else {
                raw.secureScrub()
                throw AtRestError(keychainStatus: deleted)
            }
            return raw
        }
    }

    /// `"sealbox.atrest.v1" ‖ 0x00 ‖ dono ‖ 0x00 ‖ campo`. Dono e campo fora dos conjuntos: `invalidLabel`. Nenhum dos dois conjuntos
    /// tem NUL, então a AAD é injetiva.
    private static func aad(owner: String, field: String) throws -> Data {
        guard owners.contains(owner), fields.contains(field) else { throw AtRestError.invalidLabel }
        return Data(context.utf8) + Data([0]) + Data(owner.utf8) + Data([0]) + Data(field.utf8)
    }
}
