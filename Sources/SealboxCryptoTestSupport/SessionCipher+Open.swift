import CryptoKit
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

/// TASK-134 (§3.6): o decifrador que guarda a camada de fora JÁ aberta; o `open` dele só entrega o resultado. SÓ existe na forma pareada,
/// como temporário de argumento na mesma instrução (`openOuter(x, with: try ….staticDecryptor(x))`): ele guarda o corpo aberto, e vivo num
/// `let` ou numa propriedade deixaria o corpo fora do alcance da zeragem. Serve só ao pedido do `found` que o criou.
@_spi(TestSupport) public struct OpenedOuterDecryptor: HPKEDecrypting {
    private let outcome: Result<Data, any Error>
    fileprivate init(outcome: Result<Data, any Error>) { self.outcome = outcome }
    public func open(ciphersuite: HPKE.Ciphersuite, encapsulatedKey: Data, ciphertext: Data, info: Data,
                     authenticating aad: Data) throws -> Data {
        try outcome.get()
    }
}

/// O atalho dos testes do cifrador da sessão: as três fases da recepção (§19.18.6: `locate`, `openOuter`, `receive`) numa chamada só.
/// A chave do rótulo que já saiu do chaveiro (`epochUnavailable`) sobe crua aqui. O caminho de produção é a fachada
/// (`Sealbox.decryptSession`), que chama cada fase no seu lugar e a trata como a camada de fora que não abre (§19.18.5 ponto 3).
extension SessionCipher {
    /// A privada estática do rótulo, LIDA NA CRIAÇÃO (com o passe ausente) pelo `openStatic` de produção: o erro de leitura segue lançado
    /// aqui, e não vira o `nil` do `openOuter(_:with:)`.
    @_spi(TestSupport) public func staticDecryptor(_ found: SessionFound) throws -> HPKEDecrypting {
        OpenedOuterDecryptor(outcome: try openStatic(found, context: .absent))
    }

    /// A forma dos testes da fase B: uma linha sobre a produção (o `switch` que decide «`nil` ou sobe» é o do `inner(_:from:)`).
    @_spi(TestSupport) public static func openOuter(_ found: SessionFound, with decryptor: HPKEDecrypting) throws -> SessionInner? {
        try inner(found, from: Result { try decryptor.open(outerRequest(found)) })
    }

    @_spi(TestSupport) public func open(_ payload: EncryptedPayload, state: inout SessionState, sender: (UUID) -> SessionSender?,
                                        candidates: () -> [(contact: UUID, sender: SessionSender)] = { [] }) throws -> SessionOpenResult {
        switch Self.locate(payload, state: state) {
        case .notSession, .damaged: return .notSession
        case .alreadyRead: throw SessionCipherError.alreadyRead
        case .earlierSession: throw SessionCipherError.earlierSession
        case .closedSession: throw SessionCipherError.sessionClosed
        case .found(let found):
            guard var inner = try Self.openOuter(found, with: try staticDecryptor(found)) else { return .notSession }
            defer { inner.scrub() }
            return try receive(&inner, state: &state, sender: sender, candidates: candidates)
        }
    }
}
