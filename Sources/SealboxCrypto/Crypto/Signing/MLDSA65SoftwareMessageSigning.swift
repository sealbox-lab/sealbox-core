import CryptoKit
import Foundation

/// Assinatura de operação **ML-DSA-65 Software** (Quantum quando `hardwareMode == .software`, §6).
/// A privada de operação fica no Keychain e chega à RAM ao assinar; assina o TBS com
/// `context: messageDomainSeparator` (FIPS 204 §5.2 — o domain separator da MENSAGEM, §5.4).
///
/// **Memória (N5/N12).** A `seedRepresentation` (32 B) é consumida NO `init` e zerada cedo (Camada 2);
/// só a `MLDSA65.PrivateKey` opaca reside; a zeragem dela na liberação é do CryptoKit, não medida (Camada 1 — não temos
/// handle do buffer expandido; é a limitação N5, igual em qualquer design).
///
/// **Premissa — handle por operação.** O `KeychainEnclaveKeyStore.messageSigningOperations` monta um handle novo a cada
/// chamada (lê a seed e reconstrói a privKey); a privKey expandida vive enquanto o handle viver. Se um dia o handle for reusado/mantido,
/// guardar a seed (`SymmetricKey`) e reconstruir a privKey a CADA sign seria mais seguro — revisar aqui.
// spi (F5.4): reusada pelo `SoftwareOperationKeyFactory` (TestSupport) — operação real, fábrica dublê.
@_spi(TestSupport) public struct MLDSA65SoftwareMessageSigning: Signing {
    public let algorithm = SignatureAlgorithm.mldsa65
    private let privateKey: MLDSA65.PrivateKey

    /// A `seed` entra por **`inout`**: o produtor transfere a posse ÚNICA; este `init` reconstrói a
    /// privKey e **zera a seed in-place** (acesso exclusivo via `inout` — sem COW, sem use-after-free;
    /// roda mesmo se o init lançar). É o que torna o N12 observável pelo teste que detém o `Data`.
    @_spi(TestSupport) public init(seedRepresentation seed: inout Data) throws {
        defer { seed.secureScrub() }
        self.privateKey = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
    }

    public func sign(_ tbs: Data) throws -> Data {
        try privateKey.signature(for: tbs, context: Data(TBSBuilder.messageDomainSeparator.utf8))
    }
}
