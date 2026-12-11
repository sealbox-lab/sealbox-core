import Testing
import Foundation
@_spi(SealboxInternal) @testable import SealboxCrypto

/// Re-revisão do D2.3 (16/09): o corpo de sessão decifrado é segredo — o texto e, no SBXS, a chave compartilhada. O `secureScrub` só
/// zera de verdade um `Data` com buffer próprio e sem outra referência viva (contrato do `Data+SecureScrub`): o padrão `var text =
/// body.text; text.secureScrub()` com o `body` vivo zerava uma cópia. O `scrub()` do próprio corpo zera o buffer em que o texto mora.
@Suite("SessionBody.scrub — zera o texto no buffer em que ele mora (Camada 2)")
struct SessionBodyScrubTests {
    @Test("scrub — o buffer do teste, entregue ao corpo sem cópia, sai zerado; o texto de um corpo decodificado sai zerado, com o tamanho")
    func scrubZeroesInPlace() throws {
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 40, alignment: 1)
        defer { buffer.deallocate() }
        buffer.copyBytes(from: Array("segredo-de-quarenta-bytes-para-o-teste-x".utf8))
        var body = SessionBody(kind: .keyShare, copy: .blocked, text: Data(bytesNoCopy: buffer.baseAddress!, count: 40, deallocator: .none),
                               repostedOpening: nil, certObject: nil)
        #expect(buffer.contains { $0 != 0 })
        body.scrub()
        #expect(buffer.allSatisfy { $0 == 0 })
        let wire = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data("oi".utf8), repostedOpening: Data([1, 2]),
                                                       certObject: nil))
        var decoded = try SessionBodyCodec.decode(wire)
        #expect(decoded.text == Data("oi".utf8) && decoded.repostedOpening == Data([1, 2]))
        decoded.scrub()
        #expect(decoded.text == Data(count: 2) && decoded.repostedOpening == Data([1, 2]))
    }
}
