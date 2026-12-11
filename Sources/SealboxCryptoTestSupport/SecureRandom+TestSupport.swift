@_spi(SealboxInternal) import SealboxCrypto
import Security

extension SecureRandom {
    /// O gerador que falha sempre (§8.3): o `SecRandomCopyBytes` real não falha sob demanda, então o caminho da falha de cada
    /// consumidor se prova com este, injetado pelo `init` dele (G4 r23, KC1).
    @_spi(TestSupport) public static let failing = SecureRandom { _, _ in errSecMemoryError }
}
