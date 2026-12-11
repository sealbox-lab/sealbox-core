import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// TASK-134 (spec §3.4, T-B2a): a fase B da sessão em duas etapas. A LEITURA da chave do rótulo lança e sobe pelo `openOuter` (o Face ID
/// cancelado ao ler o item nunca vira «não abriu», que mandaria a fachada ao regime de época); só a ABERTURA decide entre `nil` e «sobe»
/// (o HPKE que não abre ⇒ `nil`; o `LAError` do Enclave ⇒ relançado). O `KeyStore` do teste tem o `hpkeOpen` programável: cada caso
/// escolhe a etapa em que o erro acontece. Mutante declarado (m14, a forma da v6): a leitura devolvida em `.failure` ⇒ os dois primeiros
/// casos recebem `nil` em vez do erro ⇒ ✘.
@Suite("SessionCipher — a fase B em duas etapas: a leitura da chave sobe, só a abertura decide o nil (TASK-134, T-B2a)")
struct SessionCipherOpenOuterStagesTests {
    /// O `KeyStore` de uma ponta com a abertura da KEM programada: `readFailure` é o que a etapa de leitura LANÇA; sem ele, o `outcome`
    /// é o que a etapa de abertura devolve. O resto é o da ponta.
    private final class ProgrammedOpenKeyStore: KeyStore {
        let inner: InMemoryKeyStore
        var readFailure: (any Error)?
        var outcome: Result<Data, any Error> = .failure(CryptoKitError.authenticationFailure)
        private(set) var opens = 0
        init(_ inner: InMemoryKeyStore) { self.inner = inner }

        func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle {
            try inner.generateIdentity(name: name, hardwareMode: hardwareMode)
        }
        func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
            opens += 1
            if let readFailure { throw readFailure }
            return outcome
        }
        func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing { try inner.messageSigningOperations(forMode: mode) }
        func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning { try inner.identityCertifier(context: context) }
        func operationCertificate() throws -> Data { try inner.operationCertificate() }
        func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial { try inner.exportableForBackup(context: context) }
    }

    /// Uma mensagem de sessão da Ana achada na tabela da Bia, e o cifrador da Bia sobre o chaveiro programado.
    private func scene() throws -> (found: SessionCipher.SessionFound, store: ProgrammedOpenKeyStore, cipher: SessionCipher) {
        var p = try SessionPair.make()
        let start = try p.ana.cipher.start(SessionPair.body("início"), to: p.bia.bundle, contact: p.biaOnAna,
                                           opening: p.opening(.compact, series: 1), state: &p.ana.state)
        guard case .found(let found) = SessionCipher.locate(start, state: p.bia.state) else {
            throw SceneFailure.notFound
        }
        let store = ProgrammedOpenKeyStore(p.bia.store)
        return (found, store, SessionCipher(keyStore: store, myBundle: p.bia.bundle, clock: SessionPair.clock))
    }

    private enum SceneFailure: Error { case notFound }

    @Test("o Face ID cancelado na LEITURA (persistenceFailed(errSecUserCanceled)) sobe pelo openOuter como veio, e é cancelamento da pessoa")
    func cancelledReadPropagates() throws {
        let s = try scene()
        s.store.readFailure = KeychainEnclaveKeyStoreError.persistenceFailed(errSecUserCanceled)
        var thrown: (any Error)?
        do { _ = try s.cipher.openOuter(s.found, context: .absent) } catch { thrown = error }
        #expect(thrown as? KeychainEnclaveKeyStoreError == .persistenceFailed(errSecUserCanceled), "a leitura cancelada não subiu como veio: \(String(describing: thrown))")
        #expect(thrown.map(PersonCancellation.matches) == true, "o erro que subiu não é reconhecido como cancelamento da pessoa")
        #expect(s.store.opens == 1, "o cenário não chegou à chave do rótulo exatamente uma vez")
    }

    @Test("a chave do rótulo que saiu do chaveiro (epochUnavailable) sobe pelo openOuter: quem a converte é a fachada, não o cifrador")
    func epochUnavailablePropagates() throws {
        let s = try scene()
        s.store.readFailure = KeychainEnclaveKeyStoreError.epochUnavailable(7)
        var thrown: (any Error)?
        do { _ = try s.cipher.openOuter(s.found, context: .absent) } catch { thrown = error }
        #expect(thrown as? KeychainEnclaveKeyStoreError == .epochUnavailable(7), "o epochUnavailable não subiu como veio: \(String(describing: thrown))")
        #expect(s.store.opens == 1)
    }

    @Test("o HPKE que não abre (a etapa de ABERTURA devolve .failure com um erro do CryptoKit) ⇒ nil, sem erro")
    func failedOpenIsNil() throws {
        let s = try scene()
        s.store.outcome = .failure(CryptoKitError.authenticationFailure)
        let opened = try s.cipher.openOuter(s.found, context: .absent)
        #expect(opened == nil, "a abertura que falha devia dar nil (o regime de época decide)")
        #expect(s.store.opens == 1)
    }

    @Test("o LAError na ABERTURA (o Enclave pede o rosto no Clássico) ⇒ relançado, nunca nil")
    func biometryErrorOnOpenPropagates() throws {
        let s = try scene()
        s.store.outcome = .failure(LAError(.userCancel))
        var thrown: (any Error)?
        do { _ = try s.cipher.openOuter(s.found, context: .absent) } catch { thrown = error }
        #expect((thrown as? LAError)?.code == .userCancel, "o LAError da abertura não subiu: \(String(describing: thrown))")
        #expect(s.store.opens == 1)
    }
}
