import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

/// A forma com `String` do cifrador — SÓ no apoio de teste: a produção recebe os bytes do texto num buffer que se zera (§8.1;
/// a `String` não se zera, e a curta mora no próprio valor — G4, área 1, 28/09). Os testes que escrevem o texto à mão seguem
/// chamando esta.
extension MessageCipher {
    @_spi(TestSupport) public func encrypt(_ text: String, kind: MessagePayloadKind = .text, to recipient: KeyBundle, mode: CryptoMode,
                                           attaching: Data? = nil) throws -> EncryptedPayload {
        var body = Data(text.utf8)
        defer { body.secureScrub() }
        return try encrypt(body, kind: kind, to: recipient, mode: mode, attaching: attaching)
    }
}
