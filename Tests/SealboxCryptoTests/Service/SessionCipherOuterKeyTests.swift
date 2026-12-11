// §48.9 / U2: o outerKeyID de uma mensagem recebida é o idChave que a busca
// (fase A) achou — o rótulo leva o `idChave` do DESTINATÁRIO (§19.18.7),
// a chave estática que protege a camada de fora. Provado no nível do
// `SessionCipher` (o nível que a fachada esconde), no molde do `SessionCipherPair`.
import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

@Suite("T7a — o outerKeyID é o idChave do rótulo da camada de fora (§19/48.9)")
struct T7aOuterKeyIDTests {

    /// O `idChave` da VIVA corrente de uma ponta num modo (a `idChave` que a
    /// tabela de lookup usa). É o valor que o `outerKeyID` deve igualar.
    private static func currentVivaID(_ party: SessionPair.Party, _ mode: CryptoMode) -> Data {
        let pub = party.bundle.kemPublicKey(mode: mode).rawRepresentation
        return SessionDerivation.keyID(mode: mode, publicKey: pub)
    }

    /// Um resolvedor permissivo: devolve o `SessionSender` da ponta para qualquer
    /// UUID. A fase que define o `outerKeyID` é a busca na tabela (fase A),
    /// independente do sender; este resolver evita falhar a validação posterior.
    private static func permissive(_ party: SessionPair.Party) -> (UUID) -> SessionSender? {
        let b = party.bundle
        return { _ in SessionSender(bundle: b, fixedRoot: b.identityRoot) }
    }

    @Test("CADEIA — outerKeyID == idChave da VIVA que protege a camada de fora (destinatário)")
    func cadeiaCorrente() throws {
        var pair = try SessionPair.make()
        let sid = try pair.start(.compact)                 // ANA abre a sessão
        let payload = try pair.bia.send("cadeia", sid)     // BIA -> ANA
        let sender = Self.permissive(pair.bia)
        let msg = try pair.ana.open(payload, sender: sender)
        let esperado = Self.currentVivaID(pair.ana, .compact)
        #expect(
            msg.outerKeyID == esperado,
            "CADEIA: outerKeyID \(msg.outerKeyID) ≠ esperado \(esperado)")
    }

    // MARK: — INÍCIO
    //
    // O INÍCIO é o único caso em que a camada de fora é selada para a abertura: a ANA
    // inicia a sessão contra a abertura da BIA e a BIA, como receptora, abre. Pelo §19.18.7,
    // o rótulo — e logo o `outerKeyID` — leva o `idChave` do DESTINATÁRIO. Aqui o destinatário
    // é a BIA e a chave dela é a corrente; logo `outerKeyID` == `currentVivaID(bia, .compact)`.

    @Test("INÍCIO, corrente — outerKeyID == idChave da VIVA corrente do destinatário (Bia)")
    func inicioCorrente() throws {
        var pair = try SessionPair.make()
        // ANA abre (INÍCIO) contra a abertura série 1 da BIA. Repete o corpo do `pair.start`,
        // mas aqui capturamos a `SessionMessage` inteira (não só o `sessionID`) para inspecionar
        // o `outerKeyID` que a recepção da BIA registrou.
        let payload = try pair.ana.cipher.start(
            SessionPair.body("início"), to: pair.bia.bundle, contact: pair.anaOnBia,
            opening: pair.opening(.compact, series: 1), state: &pair.ana.state)
        let msg = try pair.bia.open(payload, sender: pair.resolver())
        let esperado = Self.currentVivaID(pair.bia, .compact)
        #expect(
            msg.outerKeyID == esperado,
            "INÍCIO (corrente): outerKeyID \(msg.outerKeyID) ≠ esperado \(esperado)")
    }

    // MARK: — a retida e o INÍCIO não pareado: fora deste harness
    //
    // Neste harness (o `SessionPair`, sobre o `InMemoryKeyStore`, que não gira chave) o `outerKeyID` é SEMPRE o `idChave` da chave
    // corrente do destinatário: o `SessionCipher.send` deriva o rótulo da corrente (`keyID(of: recipient, mode:)`), e sem rotação não
    // existe chave retida. Os casos que dependem de uma retida são cobertos no nível da fachada, sobre o `KeychainEnclaveKeyStore`,
    // em `SessionReceiptRearmTests`: T2 e T4 (a cadeia na retida), T7 (o INÍCIO pareado na retida) e T7b (o INÍCIO não pareado na
    // retida, que alcança o `receiveUnpairedStart`).
}
