import Foundation
import LocalAuthentication
import Security

/// TASK-116 U9 (spec §12.8; o dono, 21/11: «Fica mudo, como nos outros») — o cancelamento da Face ID pela pessoa (ou pelo sistema), reconhecido num
/// lugar só. Chega de quatro jeitos: o `LAError` (o do `BiometricResult.from`) e o `errSecUserCanceled` embrulhado pelo keystore (a privada lida com
/// `readSecret(..., context: nil)`, `persistenceFailed`), pela SUK (`SessionUnlock.Failure.keychainFailed`) e pelo cofre (TASK-35, emendas N: o material da
/// chave pessoal ou compartilhada, `VaultError.persistenceFailed`; gravar e apagar no cofre não pedem Face ID). Os conversores do núcleo o repassam como
/// veio, antes de trocar o resto por um erro próprio (a purga, os dois `catch` da época), e as telas o leem para ficar mudas. Nenhum outro erro conta:
/// a recusa da biometria, os outros status do chaveiro, a chave que não abre e o cifrado que não autentica seguem com o erro de hoje. TASK-146 (a causa 2,
/// 24/11): mora no `SealboxCrypto` desde que o `MessageCipher.open` o lê (o núcleo o lê daqui, pelo `@_exported`).
public enum PersonCancellation {
    public static func matches(_ error: any Error) -> Bool {
        switch error {
        case let failure as LAError: [.userCancel, .appCancel, .systemCancel].contains(failure.code)
        case KeychainEnclaveKeyStoreError.persistenceFailed(let status): status == errSecUserCanceled
        case SessionUnlock.Failure.keychainFailed(let status): status == errSecUserCanceled
        case VaultError.persistenceFailed(let status): status == errSecUserCanceled
        default: false
        }
    }
}
