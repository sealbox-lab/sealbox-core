import CryptoKit
import Foundation

/// Texto sensível **residente** (plaintext decifrado, frase de recuperação): os bytes
/// UTF-8 vivem num `SymmetricKey` (auditoria-memoria-segredos, Camada 1). Nunca `String`/`Data` cru residente.
/// Que o buffer não sobra depois de liberado vem da `ZeroingAllocator` (desde 28/09, todo bloco solto sai zerado, em toda zona;
/// medido também no aparelho — `auditoria/auditoria-g4-rodadas.md`, "A zeragem medida no aparelho"). A medição de 27/09 no simulador
/// (1.000 de 1.000 zerados, e um buffer comum de controle também) não separava o CryptoKit do alocador.
///
/// **Não-logável:** NÃO conforma `CustomStringConvertible`/`CustomDebugStringConvertible`
/// — não há `description` que vaze em log/`po` (padrão 1Password, CWE-532).
///
/// O `Data` UTF-8 fonte é transiente do **produtor**, que o scrubba (`Data.secureScrub()`,
/// Camada 2) **depois** de construir o `SecureText` — não aqui dentro, por COW. Que o `SymmetricKey(data:)` copia a origem (e zerá-la
/// depois não toca o texto) foi medido em 27/09: `SecureScrubAliasingTests.symmetricKeyInitCopies`.
public struct SecureText: Sendable {
    private let key: SymmetricKey

    /// Constrói a partir dos bytes UTF-8 do texto (copiados para o `SymmetricKey`).
    public init(_ utf8: Data) {
        self.key = SymmetricKey(data: utf8)
    }

    /// O texto que a interface entrega como `String` (o campo do compor): os bytes UTF-8 passam por um `Data` que se zera aqui mesmo
    /// e vão para o `SymmetricKey`. É a borda — a `String` de quem chama é dele; o kit recebe o texto por referência daqui em diante.
    public init(copying text: String) {
        var utf8 = Data(text.utf8)
        defer { utf8.secureScrub() }
        self.key = SymmetricKey(data: utf8)
    }

    /// Os bytes UTF-8 numa cópia com buffer próprio, no tamanho exato (um buffer só, sem crescer), para o kit cifrar sem passar por
    /// `String`; quem recebe a zera.
    @_spi(SealboxInternal) public func copyBytes() -> Data {
        var out = Data(count: utf8Count)
        out.withUnsafeMutableBytes { dst in key.withUnsafeBytes { dst.copyMemory(from: $0) } }
        return out
    }

    /// Quantos bytes UTF-8 o texto tem.
    @_spi(SealboxInternal) public var utf8Count: Int { key.bitCount / 8 }

    /// Materializa a `String` **só** dentro da closure (egress na borda do view) —
    /// visualização efêmera. A `String` não deve escapar do escopo.
    public func withText<R>(_ body: (String) throws -> R) rethrows -> R {
        try key.withUnsafeBytes { raw in
            try body(String(decoding: raw, as: UTF8.self))
        }
    }
}
