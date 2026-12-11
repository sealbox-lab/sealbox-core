import CryptoKit
import Foundation

/// Verificação composite — válida **se e somente se** AMBOS os componentes baterem (AND estrito,
/// weak-non-separable §5.6). O `isValid` público verifica CERTIFICAÇÃO (`ctx=""`, o caminho do
/// Sealbox); o `verify(context:)` internal generaliza p/ `ctx` arbitrário (o N15 cobre o M' não-vazio
/// com o `sWithContext` do vetor). Falha-fechado: tamanho/parse inválido → `false`.
struct CompositeIdentityVerifying: CompositeVerifying {
    private let gen: UInt8
    init(gen: UInt8 = 0x01) { self.gen = gen }

    func isValid(_ sig: Data, for message: Data, publicKey: Data) -> Bool {
        verify(sig, for: message, publicKey: publicKey, context: Data())
    }

    func verify(_ sig: Data, for message: Data, publicKey: Data, context: Data) -> Bool {
        guard sig.count == 3373, publicKey.count == 1984,
              let recipe = CompositeRecipe.recipes[gen],
              let mPrime = CompositeRecipe.mPrime(message: message, context: context, gen: gen)
        else { return false }
        let pk = Data(publicKey), s = Data(sig)
        guard let mldsaKey = try? MLDSA65.PublicKey(rawRepresentation: Data(pk.prefix(1952))),
              let edKey = try? Curve25519.Signing.PublicKey(rawRepresentation: Data(pk.suffix(32)))
        else { return false }
        // Ambos avaliados SEMPRE (sem short-circuit que aceite um só, §5.6 L308); o AND vem depois.
        let okMLDSA = mldsaKey.isValidSignature(Data(s.prefix(3309)), for: mPrime, context: recipe.label)
        let okEd = edKey.isValidSignature(Data(s.suffix(64)), for: mPrime)
        return okMLDSA && okEd
    }
}
