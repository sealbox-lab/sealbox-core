/// Modo POR-CHAVE, escolha IRREVERSÍVEL do usuário na criação (espelha o `signQuantum`, §6/§12.5).
/// String raw = serialização do índice do chaveiro.
public enum VaultKeyMode: String, Sendable, Codable, Equatable, Hashable {
    case recoverable   // default: a vaultKey entra no ExportableKeyMaterial → backup → migra
    case deviceBound   // avançado: ThisDeviceOnly + biometria, FORA do backup, não migra — shredding TOTAL
}
