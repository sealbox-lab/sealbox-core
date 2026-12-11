import Darwin

/// A pilha que o kit deixa para trás, zerada na volta de cada operação (G4, área 1, 28/09). O texto curto (até 14 bytes no `Data`,
/// até 15 na `String`) mora no próprio valor, e cada cópia do valor — passar, devolver, guardar — duplica os bytes nos quadros de
/// pilha, inclusive nos do CryptoKit; o `secureScrub` zera o valor do dono, não as cópias. Medido: um texto de 13 B deixava de 3 a 7
/// cópias na pilha morta depois do encrypt e do decrypt, nos três modos. O Swift não deixa controlar as cópias; deixa apagar o
/// LUGAR: na volta, um bloco contíguo de pilha logo abaixo de quem chama — onde os quadros da operação estavam — é zerado por
/// `memset_s` (não elidível). A profundidade que cada operação da fachada usa cabe no `bytes` — a régua em `StackScrubFacadeTests`. Um `run`
/// aninhado (uma entrada que chama outra entrada pública) não deixa segredo a mais: o de dentro só zera mais fundo; mas a régua lê esses
/// zeros como profundidade, então as entradas que ela mede não aninham (G4 A5, 01/10: o `generateIdentity` e o `rotateOperationKeys`).
@_spi(SealboxInternal) public enum StackScrub {
    /// Roda `body` e zera a pilha que ele usou, em todo caminho (volta ou erro).
    @inline(never)
    @_spi(SealboxInternal) public static func run<T, E: Error>(_ body: () throws(E) -> T) throws(E) -> T {
        defer { scrubBelow() }
        let stampToken = OperationStamp.enter()
        defer { OperationStamp.leave(stampToken) }
        return try body()
    }

    /// O bloco: um valor de tamanho fixo no quadro — o DONO ÚNICO do tamanho (o `bytes` e o `memset_s` saem dele).
    private typealias Region = InlineArray<131072, UInt8>

    /// Quanto da pilha abaixo de quem chama se zera.
    @_spi(SealboxInternal) public static let bytes = MemoryLayout<Region>.size

    /// Um bloco CONTÍGUO de `bytes` no próprio quadro (um valor de tamanho fixo: sempre pilha — o `withUnsafeTemporaryAllocation` acima
    /// de 1 KiB cai no heap em silêncio, medido 28/09 de 4 a 192 KiB), zerado por `memset_s`. No Release o quadro é o bloco e nada mais
    /// (o assembly, 28/09: um `bzero` e o `memset_s` sobre ele); no build de depuração, o `init(repeating:)` genérico não especializado
    /// monta o valor num temporário do mesmo tamanho abaixo do quadro — o dobro da pilha, todo escrito com zeros.
    @inline(never)
    static func scrubBelow() {
        var region = Region(repeating: 0)
        // o endereço do próprio valor (`inout`): o acessor genérico do `mutableSpan` recebia o valor e o copiava inteiro para o quadro
        // dele — 128 KiB a mais de pilha, medido 28/09
        withUnsafeMutablePointer(to: &region) { _ = memset_s($0, bytes, 0, bytes) }
    }
}
