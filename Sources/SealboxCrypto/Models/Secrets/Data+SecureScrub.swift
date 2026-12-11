import Foundation
import Darwin

extension Data {
    /// Zera os bytes deste `Data` **in-place**, de forma **não-elidível** pelo otimizador
    /// (Camada 2 — auditoria-memoria-segredos). Usa `memset_s` (C11 Annex K / Darwin):
    /// ao contrário de `memset`, o dead-store elimination **não** pode removê-lo
    /// (CERT MSC06-C; mitiga CWE-316/CWE-244).
    ///
    /// CONTRATO (auditoria-memoria-segredos, Camada 2): zera de forma confiável SÓ um `Data` com
    /// **buffer próprio**. Para um `Data` Swift normal, uma referência viva dispara copy-on-write em
    /// `withUnsafeMutableBytes` (zera-se uma cópia, o original sobrevive — testado).
    ///
    /// ⚠️ **ARMADILHA (MEDIDA — regressão em `SecureScrubAliasingTests`):** `rawRepresentation` /
    /// `seedRepresentation` de chaves CryptoKit (ex.: `Curve25519.Signing`/`.KeyAgreement`) devolvem um
    /// `Data` que **aliasa o buffer C interno da chave**, SEM COW Swift — scrubbá-lo **zera o buffer da
    /// chave e a CORROMPE**. NUNCA derive o transiente de `rawRepresentation` de uma chave viva: gere a
    /// **seed primeiro** (buffer próprio) e construa a chave dela, ou use `Data(scrubbableCopyOf:)`.
    /// (Só LER o `rawRepresentation` — ex.: copiar p/ um `SymmetricKey` no backup — é seguro; o perigo
    /// é o `secureScrub` SOBRE ele.)
    ///
    /// ✅ **Bridging CFData→Data (MEDIDO 04/07 — regressão em `SecureScrubBridgingTests`):** o `result as? Data` de um `CFData`
    /// **materializa storage PRÓPRIO** — o scrub de quem casta é REAL, e não toca o buffer do CFData. Se o bridging mudar para
    /// buffer compartilhado (viraria a armadilha acima), o teste avisa. A leitura do Keychain não casta: o `KeychainSecret.take`
    /// copia o valor e ZERA o buffer do `CFData` da plataforma antes de ele ser solto (G4, 28/09).
    ///
    /// **O `Data` curto (até 14 bytes) mora INLINE, no próprio valor** (MEDIDO 27/09 — `SecureScrubTests.scrubsInlineDataInPlace`):
    /// o scrub o zera no lugar, mas cada CÓPIA do valor (passar, devolver, guardar noutra variável) duplica os bytes nos quadros de
    /// pilha, e o Swift não deixa controlar essas cópias (o `Data` do heap não tem isso: as cópias dividem o buffer). Medido 28/09: um
    /// texto de 13 B deixava de 3 a 7 cópias na pilha morta depois do encrypt e do decrypt. Não se controla a cópia; apaga-se o
    /// lugar: toda entrada da fachada roda sob o `StackScrub.run`, que zera, na volta, a pilha que a operação usou
    /// (`StackScrubFacadeTests`: nenhum pedaço do texto sobra, em nenhuma operação), e o texto entra na fachada por referência
    /// (`SecureText`), nunca `String`.
    // Público (F6.1): o idioma de memória da casa — o umbrella (Argon2id) e o app usam o MESMO scrub.
    public mutating func secureScrub() {
        guard !isEmpty else { return }
        withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            // memset_s: não-elidível (C11 Annex K). `smax == n == count`.
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
    }

    /// Cópia com **buffer próprio** (materializado via `copyMemory` — sem `Array` intermediário, que
    /// também carregaria o segredo sem scrub), segura para `secureScrub` mesmo que `source` aliase um
    /// buffer C (`rawRepresentation`). Use ao derivar um transiente scrubbável de uma chave viva.
    @_spi(SealboxInternal) public init(scrubbableCopyOf source: Data) {
        var copy = Data(count: source.count)
        copy.withUnsafeMutableBytes { dst in source.withUnsafeBytes { dst.copyMemory(from: $0) } }
        self = copy
    }

    /// O texto em claro com segredo montado de partes (o corpo interno da sessão, o plaintext do início, o corpo de mensagem, o IKM
    /// de um passo): o buffer nasce UMA vez, no tamanho exato, e cada parte é copiada para dentro dele — nenhum `append` que
    /// realoque e solte um prefixo com segredo sem zeragem (a classe ZER-SBXT, 17/09), nenhum `Data` intermediário por parte (o
    /// `LengthPrefix.lp`). O molde do `SessionStateCodec.encode`. Quem recebe o buffer o zera; as partes, cada dono as suas.
    init(concatenating parts: [Data]) {
        let total = parts.reduce(0) { $0 + $1.count }
        var out = Data(count: total)
        out.withUnsafeMutableBytes { dst in
            var at = 0
            for part in parts where !part.isEmpty {
                part.withUnsafeBytes { dst.baseAddress!.advanced(by: at).copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
                at += part.count
            }
            precondition(at == total)   // a trava da invariante tamanho medido == escrito
        }
        self = out
    }
}
