import Foundation
import LocalAuthentication

/// TASK-146 U2 (`spec-t146-face-id-bloqueado.md` §4.1, §11.3) — o Face ID BLOQUEADO pelo sistema (cinco rostos não reconhecidos; o iPhone pede o código
/// do aparelho para religar a biometria), reconhecido num lugar só (no `SealboxCrypto` desde a causa 2 do TASK-146, 24/11). `internal`: fora daqui, quem lê é o classificador único (`BiometryRefusal.classify`),
/// onde mora a ordem com o cancelamento. Hoje só o ramo DOCUMENTADO pela Apple, o `LAError.biometryLockout` (o do portão e das consultas sem prompt);
/// o cancelamento nunca casa. Os outros ramos dependem da medida no aparelho (§3) e entram aqui, cada um na sua linha:
enum BiometryLockout {
    static func matches(_ error: any Error) -> Bool {
        switch error {
        case let failure as LAError: failure.code == .biometryLockout
        // D1 (§11.4, linha D1): depois da medida (c) do aparelho, o ramo do Keychain (`SessionUnlock.Failure.keychainFailed(let s)`, `persistenceFailed(let s)`).
        // D3 (§11.4, linha D3): depois da medida (g) do aparelho, o ramo da chave do Secure Enclave, se o erro medido não for o `LAError` acima.
        // D4 (§11.4, linha D4): se a medida (b) der outro código no portão, ele entra nesta mesma linha do `LAError`.
        default: false
        }
    }
}
