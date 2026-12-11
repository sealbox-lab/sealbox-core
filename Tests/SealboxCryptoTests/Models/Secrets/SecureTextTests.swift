import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("SecureText — round-trip + não-logável")
struct SecureTextTests {

    @Test("withText devolve o texto original (round-trip UTF-8, com acento/emoji)")
    func roundTrip() {
        let original = "mensagem secreta — com acento e 🔒"
        let secure = SecureText(Data(original.utf8))
        let recovered = secure.withText { $0 }
        #expect(recovered == original)
    }

    @Test("não conforma CustomStringConvertible/CustomDebugStringConvertible")
    func notLoggable() {
        let secure = SecureText(Data("x".utf8))
        #expect(!(secure is CustomStringConvertible))
        #expect(!(secure is CustomDebugStringConvertible))
    }
}
