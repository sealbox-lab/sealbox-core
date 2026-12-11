import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// H10 (§7) — padding de comprimento por bit-padding ISO/IEC 7816-4, aplicado só no Quantum. A
/// injetividade é a garantia central (o `unpad` recupera o corpo EXATO, mesmo terminando em 0x80/0x00);
/// a ocultação é o objetivo (tamanhos diferentes → mesmo `|padded|` dentro do bucket). Fail-closed.
@Suite("LengthPadding — padding de comprimento H10 (injetivo, oculta, fail-closed)")
struct LengthPaddingTests {

    /// N-próprio de injetividade: pad→unpad devolve o original, numa varredura que cruza o piso,
    /// as fronteiras de bucket e o regime linear.
    @Test("roundtrip pad→unpad = original — varre piso, fronteiras de bucket e regime linear")
    func roundtrip() throws {
        for n in [0, 1, 2, 3, 100, 254, 255, 256, 257, 511, 512, 1000, 65_535, 65_536, 65_537, 70_000] {
            var data = Data((0..<n).map { UInt8($0 & 0xFF) })
            let original = data
            LengthPadding.pad(&data)
            try LengthPadding.unpad(&data)
            #expect(data == original, "n=\(n)")
        }
    }

    /// O ponto sutil do bit-padding: corpos que TERMINAM em 0x80 ou 0x00 (ou são só isso) precisam
    /// voltar intactos — é para isso que o delimitador 0x80 é sempre adicionado.
    @Test("injetividade nos edge — corpo terminando em 0x80, em 0x00, vazio, e sequências ambíguas")
    func injectivityEdges() throws {
        let cases: [Data] = [
            Data(),
            Data([0x80]),
            Data([0x00]),
            Data([0x41, 0x80]),
            Data([0x41, 0x00, 0x00]),
            Data([0x80, 0x00, 0x80]),
            Data(repeating: 0x00, count: 300),   // cruza o piso, todo zero
            Data(repeating: 0x80, count: 300),
        ]
        for original in cases {
            var d = original
            LengthPadding.pad(&d)
            try LengthPadding.unpad(&d)
            #expect(d == original)
        }
    }

    /// O oráculo do H10: textos de tamanhos DIFERENTES (ambos sob o piso) viram o MESMO tamanho.
    @Test("oculta o comprimento — tamanhos diferentes no mesmo bucket → |padded| idêntico")
    func hidesLength() {
        var a = Data("ok".utf8)                                   // 2 bytes
        var b = Data("uma mensagem claramente bem maior que a primeira".utf8)  // ~48 bytes, ainda < piso
        #expect(a.count != b.count)
        LengthPadding.pad(&a)
        LengthPadding.pad(&b)
        #expect(a.count == LengthPadding.floor)
        #expect(b.count == LengthPadding.floor)
        #expect(a.count == b.count)          // indistinguíveis pelo comprimento
    }

    @Test("targetSize — piso, dobra exponencial, e regime linear acima do cap")
    func targetSizes() {
        #expect(LengthPadding.targetSize(forCount: 0) == 256)
        #expect(LengthPadding.targetSize(forCount: 3) == 256)
        #expect(LengthPadding.targetSize(forCount: 255) == 256)     // 255+1=256 ≤ piso
        #expect(LengthPadding.targetSize(forCount: 256) == 512)     // 256+1=257 → dobra
        #expect(LengthPadding.targetSize(forCount: 511) == 512)     // 511+1=512
        #expect(LengthPadding.targetSize(forCount: 512) == 1024)
        #expect(LengthPadding.targetSize(forCount: 65_535) == 65_536)
        #expect(LengthPadding.targetSize(forCount: 65_536) == 131_072)  // 65537 → 1º bloco linear (2×64K)
        // pior caso do encode (E4: 1,4 MB de texto + 1 byte de kind) fica sob 1,5 MB → wire < 2 MB base64.
        #expect(LengthPadding.targetSize(forCount: 1_400_001) <= 1_500_000)
        #expect(LengthPadding.targetSize(forCount: 1_400_001) > 1_400_001)   // sempre cresce (delimitador)
    }

    /// F-05 (auditoria independente 06/08): o `pad` NÃO pode deixar o plaintext numa cópia órfã não-zerada.
    /// O buffer original vem de `Data(bytesNoCopy:)` — memória que ESTE teste aloca, controla e mantém
    /// viva através do rebind — então dá para MEDIR fisicamente se foi zerada (estilo SecureScrubAliasing).
    /// Com `reserveCapacity`+`append` sobre o buffer cheio, o `Data` realoca e o original sobrevive intacto.
    @Test("F-05 — pad ZERA fisicamente o buffer original do plaintext (não depende de realocação do Data)")
    func padScrubsOriginalBufferPhysically() {
        let n = 300   // > piso: força bucket 512 — o caso de crescimento que o auditor apontou
        let raw = UnsafeMutableRawPointer.allocate(byteCount: n, alignment: 1)
        defer { raw.deallocate() }
        raw.initializeMemory(as: UInt8.self, repeating: 0x41, count: n)
        var data = Data(bytesNoCopy: raw, count: n, deallocator: .none)   // buffer MEU, referência única
        LengthPadding.pad(&data)
        let survivors = (0..<n).filter { raw.load(fromByteOffset: $0, as: UInt8.self) != 0 }.count
        #expect(survivors == 0, "plaintext sobreviveu no buffer original: \(survivors)/\(n) bytes")
        #expect(data.count == 512)
        #expect(data.prefix(n).allSatisfy { $0 == 0x41 })      // o padded carrega o conteúdo
        #expect(data[data.startIndex + n] == 0x80)             // delimitador na posição n
    }

    /// Fail-closed: um plaintext (já autenticado) sem o delimitador é sinal de corrupção/erro — rejeita.
    @Test("fail-closed — sequência sem delimitador 0x80 → .malformed")
    func failClosed() {
        for bad in [Data(), Data(repeating: 0x00, count: 10), Data([0x41, 0x42]), Data([0x00, 0x41])] {
            var d = bad
            #expect(throws: LengthPaddingError.malformed) { try LengthPadding.unpad(&d) }
        }
    }

    @Test("unpad zera o buffer com enchimento, fisicamente (o espelho do pad): o texto decifrado não sobra nele em nenhum tamanho — nem acima nem abaixo dos 14 bytes em que o Data passa a guardar inline e soltava o buffer do heap sem zerar (medido 27/09: no de 1 byte o endereço ia para a pilha) — e o corpo sai inteiro (G4, área 1, rodada 9)")
    func unpadScrubsPaddedBufferPhysically() throws {
        for n in [1, 14, 15, 200, 5000] {
            var padded = Data((0..<n).map { _ in UInt8(0x41) })
            LengthPadding.pad(&padded)
            let raw = UnsafeMutableRawPointer.allocate(byteCount: padded.count, alignment: 1)
            defer { raw.deallocate() }
            padded.withUnsafeBytes { raw.copyMemory(from: $0.baseAddress!, byteCount: padded.count) }
            var data = Data(bytesNoCopy: raw, count: padded.count, deallocator: .none)   // buffer MEU, referência única
            try LengthPadding.unpad(&data)
            let survivors = (0..<padded.count).filter { raw.load(fromByteOffset: $0, as: UInt8.self) == 0x41 }.count
            #expect(survivors == 0, "tamanho \(n): \(survivors) bytes do texto sobreviveram no buffer com enchimento")
            #expect(data == Data(repeating: 0x41, count: n), "tamanho \(n): o corpo não saiu inteiro")
        }
    }
}
