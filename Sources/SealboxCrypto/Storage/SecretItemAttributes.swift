import Foundation
import Security

/// Dono ÚNICO da montagem de atributos/queries de ITEM-SEGREDO do Keychain (DRY F4.2 — extraído
/// no 2º consumidor: `SessionKeyProvider`; o 1º, `KeychainEnclaveKeyStore`, delega). Todo segredo
/// leva o AC do dono (`SealboxAccessControl.keychainItem()` — §7 regra a) — mudar a política de
/// atributos muda AQUI só. Itens PÚBLICOS (ex.: o bundle) não passam por aqui (caso único do
/// KeyStore, sem gate biométrico de propósito).
///
/// `kSecAttrSynchronizable = false` EXPLÍCITO em todo item-segredo (C1, auditoria 04/07): o risco material já
/// era fechado por construção (ThisDeviceOnly + sync é inválido; o default não sincroniza), mas a
/// régua §8.2 pede a letra — item-segredo declara que NUNCA vai ao iCloud Keychain, e as queries
/// casam só não-sincronizáveis (o default de busca, agora explícito).
@_spi(SealboxInternal) public enum SecretItemAttributes {
    /// A classe de TODO item do Sealbox no Keychain (§28.1a) — o único lugar do código de produto que nomeia uma constante
    /// `kSecAttrAccessible*` (a régua R1 do `verify callsites` o prende). `WhenPasscodeSetThisDeviceOnly` é a classe que a Apple
    /// documenta fora de todo backup ("Aren't backed up", Apple Platform Security, "Keychain data protection"): um backup do
    /// sistema tirado antes de um pânico, de uma janela vencida ou de uma gravação rotativa não traz a chave de volta. As outras
    /// `ThisDeviceOnly` vão ao backup presas ao UID e voltam no mesmo aparelho. O custo: exige código de acesso, e desligá-lo
    /// apaga o item (o app já exige o Face ID, que já exige o código).
    @_spi(SealboxInternal) public static var accessibility: CFString { kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly }

    @_spi(SealboxInternal) public static func add(service: String, account: String, data: Data) throws -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecValueData as String: data,
         kSecAttrSynchronizable as String: false,
         kSecAttrAccessControl as String: try SealboxAccessControl.keychainItem().ref]
    }

    /// Item de DADOS EMBRULHADO por uma chave de sessão (`SessionUnlock`): SEM AC biométrico próprio
    /// — a proteção é estar cifrado pela SUK (que é `.biometryCurrentSet`), então ler este item NÃO
    /// pede biometria (a SUK já desbloqueou; é o que dá "1 toque abre contatos+drafts"). A mesma
    /// classe de todo item (`accessibility`, §28: não sincroniza e não vai ao backup do sistema).
    /// Caso análogo ao bundle PÚBLICO: sem gate próprio de propósito. A resistência ao passcode vem
    /// da SUK; sem ela o conteúdo é AES-GCM indecifrável.
    @_spi(SealboxInternal) public static func addWrapped(service: String, account: String, data: Data) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecValueData as String: data,
         kSecAttrSynchronizable as String: false,
         kSecAttrAccessible as String: accessibility]
    }

    /// TASK-134: o contexto do ato não entra na consulta; vai no passe, por `KeychainItemStore.copyMatching(_:under:)` (atenção-1,
    /// 10/06: item-read e chaves sob o MESMO contexto, 1 biometria por decifração).
    @_spi(SealboxInternal) public static func query(service: String, account: String, returnData: Bool = true) -> [String: Any] {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = returnData
        // Existência (returnData=false): o SecItemCopyMatching REAL precisa de ALGUM return key —
        // attributes é o da existência (não lê o segredo; sobre item com AC ela pede Face ID, a menos que o contexto proíba a interação: P-b e M3, §55.1). Sem nenhum, o
        // comportamento é indefinido entre dublê (success) e device (11/07).
        if !returnData { query[kSecReturnAttributes as String] = true }
        return query
    }

    /// Query de SERVICE inteiro (sem account) — o SecItemDelete varre todos os itens do service
    /// (a varredura do wipe F5.9: retained.* e qualquer órfão caem por prefixo de graça).
    @_spi(SealboxInternal) public static func serviceQuery(service: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrSynchronizable as String: false]
    }

    /// Query mínima (class+service+account) — a forma que update/delete aceitam (return-keys não
    /// são atributos de busca). Promovida ao dono único no 3º consumidor (F4.5: identity, session,
    /// vault — mudam juntos sempre).
    @_spi(SealboxInternal) public static func baseQuery(service: String, account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }

    /// §22.1 (G-D1/G-D3) — os atributos de um item pela conta EXATA, sem ler o segredo: `kSecReturnAttributes` SEM
    /// `kSecReturnData`, e `kSecUseAuthenticationUI = kSecUseAuthenticationUISkip` (não pede Face ID mesmo num item com controle de acesso — a régua do
    /// passo de destruição sem SUK, que nunca lê conteúdo nem toca biometria). Devolve o `kSecAttrCreationDate` de quem chama.
    @_spi(SealboxInternal) public static func attributesQuery(service: String, account: String) -> [String: Any] {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnAttributes as String] = true
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        return query
    }

    /// §30 (G-lista) — a listagem das contas de um SERVIÇO só por atributos: `kSecMatchLimitAll` + `kSecReturnAttributes` (sem
    /// `kSecReturnData`) + `kSecUseAuthenticationUI = kSecUseAuthenticationUISkip`. Sem o `UISkip`, uma listagem assim pediu Face ID no aparelho (24/09);
    /// com ele, o que o aparelho faz com os itens de controle de acesso (pulados ou listados) é o que a sonda mede.
    @_spi(SealboxInternal) public static func serviceListQuery(service: String) -> [String: Any] {
        var query = serviceQuery(service: service)
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        return query
    }
}
