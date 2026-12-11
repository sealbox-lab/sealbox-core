import Foundation

/// A lista de palavras do código de segurança (§10; TASK-76 «uma contagem», U2b): a EN-1024 que as 7 palavras do pareamento (`PairingSAS`) usam. O algoritmo das 26 palavras (13 por parte, as duas
/// partes intercaladas, §49) SAIU: nenhuma tela mostra mais o código de 26 palavras, e a conferência é sempre pelas 7.
///
/// **Wordlist** (decisão §10, trocada na TASK-80 em 02/11/2026): a lista grande da EFF (7.776 palavras) com os filtros de ofensivas/corpo
/// e de marcas/nomes, a exclusão manual e a do revisor, uma flexão por raiz, só palavras lidas, nenhum par a distância 1 de fonemas (CMUdict,
/// 1ª pronúncia), no máximo 6 letras, 1024 em ordem alfabética, 0 em comum com a BIP-39 EN e prefixo-4 único (a receita, as fontes e os SHA-256:
/// `verify/internal/securitycode/testdata/receita-en1024/`). Artefato vendorizado IMUTÁVEL
/// pós-lançamento (evolução só por versionamento da combinação); SHA3-256 do canônico verificado
/// no TESTE (gate de build) e NESTE load (falha fechada contra tampering do bundle).
@_spi(SealboxInternal) public struct SecurityCode {
    // Espelho do init() sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init() {}

    @_spi(SealboxInternal) public enum Failure: Error, Equatable {
        case wordlistUnavailable   // recurso ausente OU hash divergente do canônico — falha fechada
    }

    private static let wordlistDigest = "95d982d0068a9fcd97b51ed5229070239c63b0c840f37d7124c6a802eeba7360"

    private static let cachedWordlist: [String]? =
        VendoredWordlist.load(resource: "wordlist-en1024", digest: wordlistDigest, count: 1024)
        // dono único do load+verify (DRY F4.6 — 2º consumidor: BIP39Codec/EN-2048)

    @_spi(SealboxInternal) public static func wordlist() throws -> [String] {
        // o nil→erro mora no wordlist(from:), testável com a lista dada (G4 r33, K-diff-1)
        try wordlist(from: cachedWordlist)
    }
}

extension SecurityCode {
    static func wordlist(from loaded: [String]?) throws -> [String] {
        guard let list = loaded else { throw Failure.wordlistUnavailable }
        return list
    }
}
