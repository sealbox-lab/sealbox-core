import Foundation
import Security

enum SealboxAccessControlError: Error, Equatable {
    case creationFailed(String)   // SecAccessControlCreateWithFlags devolveu nil (CFError verbatim)
}

/// Dono ÚNICO do `SecAccessControl` do Sealbox — §7 0x04 regra (a): o default da API
/// (`AfterFirstUnlockThisDeviceOnly`, sem flags) é PROIBIDO; a régua (§3/§13) é a classe de todo
/// item (`SecretItemAttributes.accessibility`, `WhenPasscodeSetThisDeviceOnly` desde a §28: fora de
/// todo backup) + `.biometryCurrentSet` (sem fallback de passcode; mudança de enrollment invalida o item).
///
/// ESTRUTURAL (Regras Estruturais do skill; exigência cravada 10/06): o init é **privado** —
/// call-site é INCAPAZ de construir um AC ad-hoc deste tipo (violar = não compila). Fábricas e
/// stores só aceitam `SealboxAccessControl`, nunca `SecAccessControl` cru. As 2 políticas:
struct SealboxAccessControl {
    let ref: SecAccessControl
    private init(ref: SecAccessControl) { self.ref = ref }

    /// Chave do Secure Enclave (P-256/ML-DSA-65/ML-KEM-768-SEP): `.privateKeyUsage` (obrigatório
    /// para operar chave SEP) + `.biometryCurrentSet`.
    static func enclaveKey() throws -> SealboxAccessControl {
        try make(flags: [.privateKeyUsage, .biometryCurrentSet])
    }

    /// Item Keychain de material sensível (seeds da raiz, op keys software, caches §12/§13):
    /// `.biometryCurrentSet` (sem `.privateKeyUsage` — não é operação de chave SEP).
    static func keychainItem() throws -> SealboxAccessControl {
        try make(flags: [.biometryCurrentSet])
    }

    private static func make(flags: SecAccessControlCreateFlags) throws -> SealboxAccessControl {
        var err: Unmanaged<CFError>?
        guard let ref = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            SecretItemAttributes.accessibility,
            flags,
            &err
        ) else {
            throw SealboxAccessControlError.creationFailed(
                err.map { String(describing: $0.takeRetainedValue()) } ?? "CFError nil")
        }
        return SealboxAccessControl(ref: ref)
    }
}
