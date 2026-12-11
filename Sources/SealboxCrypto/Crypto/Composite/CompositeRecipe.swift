import CryptoKit
import Foundation

/// Recipe da combinação composite, despachado por codepoint **`compositeGen`** (cripto-agility,
/// RFC 7696 §2.1). É TABELA, não constante global, porque o codepoint entra no FINGERPRINT da
/// identidade (§10): uma combinação futura produz um código de segurança distinto sem mudar este
/// código. Hoje só `0x01` = `MLDSA65-Ed25519-SHA512`; um novo valor seria uma combinação realmente
/// distinta (outra curva/hash/nível), não uma revisão da mesma (§5.6).
///
/// O **OID** `1.3.6.1.5.5.7.6.48` (early-allocated 2025-10-20) NÃO viaja no nosso fio (DER fora de
/// banda): a construção é identificada por (a) o `Label` ASCII dentro do `M'` assinado (travado pelo
/// N15) e (b) o `compositeGen` no `Encode(IK)`/cert (§5.6 §§ 286/308). Ponto de auditoria estreito:
/// o `Label` é **ASCII** "COMPSIG-…", jamais o OID DER.
enum CompositeRecipe {
    struct Recipe {
        let prefix: Data   // ASCII "CompositeAlgorithmSignatures2025" (32 B) — draft §2.2
        let label: Data    // ASCII "COMPSIG-MLDSA65-Ed25519-SHA512" — id PRIMÁRIA, dentro do M' assinado
        // PH=SHA512 e a ordem ML-DSA‖Ed25519 são fixos desta combinação (refletidos no sign/verify).
    }

    static let recipes: [UInt8: Recipe] = [
        0x01: Recipe(prefix: Data("CompositeAlgorithmSignatures2025".utf8),
                     label: Data("COMPSIG-MLDSA65-Ed25519-SHA512".utf8)),
    ]

    /// `M' = Prefix || Label || len(ctx, 1 octeto) || ctx || SHA512(M)` (§5.6; gerador do WG L519).
    /// `nil` se o `gen` é desconhecido ou `ctx` excede 255 (o octeto de tamanho não comportaria).
    static func mPrime(message: Data, context: Data, gen: UInt8) -> Data? {
        guard let r = recipes[gen], context.count <= 255 else { return nil }
        var mp = Data()
        mp.append(r.prefix)
        mp.append(r.label)
        mp.append(UInt8(context.count))
        mp.append(context)
        mp.append(Data(SHA512.hash(data: message)))
        return mp
    }
}

enum CompositeError: Error { case unknownGeneration }
