import Foundation

/// §28.1b — o arquivo que o Sealbox grava sai marcado para ficar fora do backup do sistema (`isExcludedFromBackup`). É
/// orientação ao sistema, não garantia (a Apple: "it's not a mechanism to guarantee those items never appear in a backup"):
/// o que ainda for vai cifrado por chaves que não vão (a classe do Keychain, `SecretItemAttributes.accessibility`), ou é
/// metadado. A marca vem DEPOIS da gravação atômica — o `.atomic` cria um inode novo e a marca some (medido, 28.13 M-B) —, e
/// a Apple manda remarcar a cada gravação. Público, e não SPI: o perfil do Modo cofre (`FileVaultModeStore`) mora no código
/// do app, que importa só o `SealboxKitCore`, e o SPI não atravessa o `@_exported`. Todo escritor de
/// arquivo do produto chama daqui (a régua R2 do `verify callsites` o prende).
public enum BackupExclusion {
    public static func mark(_ url: URL) throws {
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var marked = url
        try marked.setResourceValues(values)
    }
}
