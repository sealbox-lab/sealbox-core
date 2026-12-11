import Foundation

/// §39.0 — o dono da regra "o ponteiro ainda não foi publicado": a rotação grava o índice (e) antes do bundle (g), e uma queda entre
/// os dois deixa o ponteiro de uma chave na época que o bundle ainda não publica (`currentIntroducedAt[k] > bundle.certEpoch`). A
/// bandeira e o predicado da retida escondida moram aqui, num lugar só; o `KeychainEnclaveKeyStore` e o `KeyRotation` os chamam.
/// Puro e interno: sem Keychain, sem estado.
enum RotationPublication {
    /// As chaves cujo ponteiro o bundle de época `certEpoch` ainda não publica.
    static func unpublishedKeys(currentIntroducedAt: [String: UInt32], certEpoch: UInt32) -> Set<String> {
        Set(currentIntroducedAt.filter { $0.value > certEpoch }.keys)
    }

    /// A retida escondida: o material dela é a KEM que o bundle ainda publica, então não é "antiga". Os dois lados: só a aposentadoria
    /// acima da época esconderia também a retida de uma rotação que caiu antes do commit (o ponteiro não virou; a §20.14 a quer
    /// purgável); só a chave na bandeira esconderia a retida mais antiga da mesma chave, que é publicada e apagável.
    static func isHidden(key: RotatableKey, retiredAtEpoch: UInt32, unpublished: Set<String>, certEpoch: UInt32) -> Bool {
        unpublished.contains(key.rawValue) && retiredAtEpoch > certEpoch
    }
}
