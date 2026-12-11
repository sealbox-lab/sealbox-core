import CryptoKit
import Foundation

/// A frase de recuperação (24 palavras BIP-39, §12) em container ZERÁVEL — a frase codifica o
/// SEGREDO-MESTRE do backup; nunca `[String]`/`String` residente. A view materializa as palavras
/// SÓ na borda, no instante de exibir (tela 11.2: não-copiável, efêmera, à prova de captura).
public struct RecoveryPhrase: Sendable {
    private let phrase: SecureText   // as 24 palavras separadas por espaço, SymmetricKey-backed

    @_spi(SealboxInternal) public init(_ phrase: SecureText) {
        self.phrase = phrase
    }

    /// As palavras existem SÓ dentro da closure (egress só na borda da view). O corpo roda sob o `StackScrub.run` (G0120, auditoria
    /// 19/10): palavra de até 8 B mora inline na `String`, e as cópias do `split`/`map` deixam bytes na pilha da chamada.
    public func withWords<R>(_ body: ([String]) throws -> R) rethrows -> R {
        try StackScrub.run { try phrase.withText { try body($0.split(separator: " ").map(String.init)) } }
    }
}
