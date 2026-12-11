import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

/// O atalho dos testes do cifrador da sessão: o INÍCIO numa operação só, o `prepareStart` seguido do `commitStart`. O caminho de
/// produção é a fachada, que prepara fora do lock (a assinatura pede biometria) e compromete dentro dele (§19.11).
extension SessionCipher {
    @_spi(TestSupport) public func start(_ body: SessionBody, to recipient: KeyBundle, contact: UUID, opening: InviteOpening,
                                         state: inout SessionState) throws -> EncryptedPayload {
        var prepared = try prepareStart(body, to: recipient, contact: contact, opening: opening)
        defer { prepared.scrub() }
        return try commitStart(&prepared, state: &state)
    }
}
