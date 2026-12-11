import Foundation

/// Visão pública da identidade do usuário. Nunca carrega chave privada — o material
/// sensível vive só no kit (Keychain/Enclave). api-superficie-kit.md.
public struct Identity: Sendable, Equatable {
    public let createdAt: Date
    public let activeMode: CryptoMode
    /// Imutável após a criação (IRREVERSÍVEL — criptografia.md §6).
    public let hardwareMode: HardwareMode

    public init(createdAt: Date, activeMode: CryptoMode, hardwareMode: HardwareMode) {
        self.createdAt = createdAt
        self.activeMode = activeMode
        self.hardwareMode = hardwareMode
    }
}

/// TASK-129 K8b (spec-audio-compor §16.4.1, R-5a): o resultado do restore — a identidade e os ids dos rascunhos que voltaram com o texto e
/// sem o áudio (o áudio recusado com a estrutura válida; o pacote restaura inteiro). Vazio = nenhum. O aviso é da tela (a frase é do dono).
public struct RestoreOutcome: Sendable, Equatable {
    public let identity: Identity
    public let draftsWithoutAudio: [UUID]

    public init(identity: Identity, draftsWithoutAudio: [UUID] = []) {
        self.identity = identity
        self.draftsWithoutAudio = draftsWithoutAudio
    }
}
