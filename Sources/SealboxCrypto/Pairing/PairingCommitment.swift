import CryptoKit
import Foundation

/// O compromisso do pareamento remoto (TASK-76, spec v2.6, 76.3.2):
///
///   c = SHA3-256( LP("Sealbox v1 pareamento compromisso") ‖ LP(encodedRoot) ‖ LP(inviteID) ‖ LP(R) ‖ LP(nonce) )
///
/// com `encodedRoot` o `encodeIdentity` da raiz de quem se compromete e `inviteID` os 16 bytes do convite. Cobre a raiz e o id, e não só
/// `R`: sem a raiz dentro, o atacante troca a raiz e repassa o `R` verdadeiro (o `bug_compromisso_sem_raiz` da 76.10). A abertura
/// (`opens`) é `(R, nonce)` conferida em tempo constante.
@_spi(SealboxInternal) public enum PairingCommitment {
    /// Rótulo de domínio (76.3.2): entra no hash com LP, como o rótulo do código de segurança.
    private static let label = Data("Sealbox v1 pareamento compromisso".utf8)

    /// O compromisso `c` (32 bytes) do segredo, para a raiz e o convite dados.
    @_spi(SealboxInternal) public static func make(encodedRoot: Data, inviteID: Data, secret: PairingSecret) -> Data {
        var r = secret.r, nonce = secret.nonce
        defer { r.secureScrub(); nonce.secureScrub() }
        return digest(encodedRoot: encodedRoot, inviteID: inviteID, r: r, nonce: nonce)
    }

    /// Confere a abertura `(r, nonce)` contra `c`, em tempo constante. Falha fechada: `r` fora de 9 bytes ou `nonce` fora de 16 nunca
    /// abrem (a fórmula aceitaria qualquer comprimento, e um par comprometido com R de outro tamanho não é um R da SAS).
    @_spi(SealboxInternal) public static func opens(_ c: Data, encodedRoot: Data, inviteID: Data, r: Data, nonce: Data) -> Bool {
        guard r.count == PairingSecret.rLength, nonce.count == PairingSecret.nonceLength else { return false }
        return isConstantTimeEqual(c, digest(encodedRoot: encodedRoot, inviteID: inviteID, r: r, nonce: nonce))
    }

    /// A fórmula, dona única: `make` e `opens` a usam. O que carrega o segredo (os LP de `R` e do `nonce` e a entrada inteira) é
    /// zerado depois do hash.
    static func digest(encodedRoot: Data, inviteID: Data, r: Data, nonce: Data) -> Data {
        var lpR = LengthPrefix.lp(r), lpNonce = LengthPrefix.lp(nonce)
        var input = Data(concatenating: [LengthPrefix.lp(label), LengthPrefix.lp(encodedRoot), LengthPrefix.lp(inviteID), lpR, lpNonce])
        defer { lpR.secureScrub(); lpNonce.secureScrub(); input.secureScrub() }
        return Data(SHA3_256.hash(data: input))
    }
}
