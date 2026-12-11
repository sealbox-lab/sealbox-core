import Foundation
import Security

/// O CSPRNG do sistema (§8.3/§14) — dono único da chamada. A falha do gerador LANÇA: os bytes só saem com o sucesso dele, então
/// nenhum consumidor consegue usar o buffer de uma geração que falhou (fix #1 da auditoria 09/06 por construção; G4 r23, KC1 — antes
/// o status voltava ao lado do buffer, e cada um dos dez consumidores repetia a guarda, só um com teste). O gerador entra por `init`
/// só para o teste do caminho de falha (o `SecRandomCopyBytes` real não falha sob demanda); cada consumidor o recebe pelo `init`
/// dele, com o `.system` como padrão.
@_spi(SealboxInternal) public struct SecureRandom: Sendable {
    /// Enche `count` bytes a partir do ponteiro e devolve o status do gerador.
    @_spi(SealboxInternal) public typealias Generator = @Sendable (_ count: Int, _ into: UnsafeMutableRawPointer) -> OSStatus

    @_spi(SealboxInternal) public static let system = SecureRandom { count, into in SecRandomCopyBytes(kSecRandomDefault, count, into) }

    private let generate: Generator

    @_spi(SealboxInternal) public init(generate: @escaping Generator) {
        self.generate = generate
    }

    @_spi(SealboxInternal) public func bytes(_ count: Int) throws -> Data {
        // Zero bytes: nada a gerar, e o buffer vazio não tem `baseAddress` garantido (o molde do `Argon2id`, G4 r27, K2-2).
        guard count != 0 else { return Data() }   // o negativo segue derrubando no `Data(count:)`
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { generate(count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw SecureRandomError.entropyUnavailable }
        return bytes
    }
}

/// O gerador do sistema falhou: nada que dependia dos bytes nasce (§8.3). O erro único de todos os consumidores (G4 r23, KC1).
public enum SecureRandomError: Error, Equatable {
    case entropyUnavailable
}
