import Darwin
import Foundation

/// A sonda da pilha morta: o que as operações deixaram nos quadros já soltos abaixo de quem mede. Lê a memória direto (um
/// `withUnsafeTemporaryAllocation` grande cai no heap em silêncio, e a sonda ficaria cega — medido 28/09) e confere que a região
/// cai na pilha do fio. A região tem UMA âncora, fixada quando a sonda nasce no quadro de quem mede (`skip` abaixo dele, o que as
/// chamadas da própria sonda ocupam): zerar, varrer e medir olham os mesmos bytes. Quem mede roda a operação sob `belowPad` (16 KiB
/// de calço, maior que o `skip`), para os quadros dela caírem inteiros na região.
@_spi(TestSupport) public struct DeadStackProbe {
    static let skip = 8 * 1024
    private let top: UInt

    /// Nasce no quadro de quem mede; todas as chamadas seguintes saem desse mesmo quadro.
    @inline(never)
    @_spi(TestSupport) public init() { top = Self.frameAddress() - UInt(Self.skip) }

    /// A faixa da pilha do fio de agora, [base, topo).
    static func threadStack() -> Range<UInt> {
        let t = pthread_self()
        let top = UInt(bitPattern: pthread_get_stackaddr_np(t))
        return (top - UInt(pthread_get_stacksize_np(t)))..<top
    }

    @inline(never)
    static func frameAddress() -> UInt {
        var x: UInt8 = 0
        return withUnsafeMutablePointer(to: &x) { UInt(bitPattern: $0) }
    }

    private func base(_ bytes: Int) -> UInt {
        precondition(Self.threadStack().contains(top - UInt(bytes)), "a região passa do fim da pilha")
        precondition(Self.frameAddress() > top, "a sonda chamada de um quadro mais fundo que o da âncora")
        return top - UInt(bytes)
    }

    /// Zera `bytes` da região (antes de medir, para o que se achar ser da operação medida).
    @inline(never)
    @_spi(TestSupport) public func zero(_ bytes: Int) {
        _ = memset_s(UnsafeMutableRawPointer(bitPattern: base(bytes))!, bytes, 0, bytes)
    }

    /// Deixa `pattern` na pilha, num quadro que volta — o resíduo de controle: o que se escreve na pilha fica lá até alguém escrever
    /// por cima. As escritas vão para um buffer local e são lidas de volta (a soma devolvida), então o otimizador não as remove —
    /// um controle ingênuo (gravar e ler um byte só) sumia no build de Release, medido 28/09.
    @inline(never)
    @_spi(TestSupport) public static func plant(_ pattern: [UInt8]) -> Int {
        var local = InlineArray<256, UInt8>(repeating: 0)
        return withUnsafeMutableBytes(of: &local) { buf in
            pattern.withUnsafeBytes { buf.baseAddress!.copyMemory(from: $0.baseAddress!, byteCount: min($0.count, buf.count)) }
            return buf.reduce(0) { $0 &+ Int($1) }
        }
    }

    /// Roda `f` abaixo de 16 KiB de calço: os quadros de `f` caem dentro da região.
    @inline(never)
    @_spi(TestSupport) public static func belowPad<T>(_ f: () throws -> T) rethrows -> T {
        // o calço inteiro passa por `memset_s` (o endereço escapa): no Release, um calço só tocado num byte encolhia a um byte, e os
        // quadros da operação caíam acima da região varrida (medido 28/09)
        var pad = InlineArray<16384, UInt8>(repeating: 0)
        withUnsafeMutablePointer(to: &pad) { _ = memset_s($0, MemoryLayout<InlineArray<16384, UInt8>>.size, 0, MemoryLayout<InlineArray<16384, UInt8>>.size) }
        let r = try f()
        withUnsafeMutablePointer(to: &pad) { _ = memset_s($0, 1, 0, 1) }
        return r
    }

    /// Quantas vezes algum pedaço de 8 bytes do `secret` (ou ele inteiro, se menor) aparece nos `bytes` da região.
    @inline(never)
    @_spi(TestSupport) public func scan(_ bytes: Int, for secret: [UInt8]) -> Int {
        let snap = snapshot(bytes)
        let w = min(8, secret.count)
        let windows = Set((0...(secret.count - w)).map { Array(secret[$0..<($0 + w)]) })
        var hits = 0
        for i in 0...(bytes - w) where windows.contains(Array(snap[i..<(i + w)])) { hits += 1 }
        return hits
    }

    /// A profundidade que a operação usou: do topo da região até o byte não zero mais fundo (a região zerada antes).
    @inline(never)
    @_spi(TestSupport) public func highWater(_ bytes: Int) -> Int {
        let snap = snapshot(bytes)
        guard let first = snap.firstIndex(where: { $0 != 0 }) else { return 0 }
        return bytes - first
    }

    /// O padrão que marca a região antes de uma operação: byte que o mantém não foi tocado.
    @_spi(TestSupport) public static let sentinel: UInt8 = 0xA5

    /// Preenche `bytes` da região com o sentinela (para `coverage`).
    @inline(never)
    @_spi(TestSupport) public func fillSentinel(_ bytes: Int) {
        _ = UnsafeMutableRawPointer(bitPattern: base(bytes))!.initializeMemory(as: UInt8.self, repeating: Self.sentinel, count: bytes)
    }

    /// Depois de uma operação sobre a região com sentinela: o bloco do apagamento — a corrida de zeros MAIS ALTA com pelo menos
    /// `minimumBlock` bytes (o que roda depois da operação, acima dela, pode escrever por cima do topo do bloco, nunca do fundo) — e
    /// o byte tocado mais fundo, como distâncias a partir do topo da região. O fundo do bloco é onde o `memset_s` terminou.
    @inline(never)
    @_spi(TestSupport) public func coverage(_ bytes: Int, minimumBlock: Int) -> (blockBottom: Int, blockLength: Int, deepestTouched: Int) {
        let deepest = snapshot(bytes).firstIndex(where: { $0 != Self.sentinel }).map { bytes - $0 } ?? 0
        guard let block = zeroRuns(bytes, minimum: minimumBlock).first else { return (0, 0, deepest) }
        return (block.from + block.length, block.length, deepest)
    }

    /// As corridas de zeros de pelo menos `minimum` bytes, do topo para o fundo, como (início, tamanho) em distâncias do topo — para
    /// explicar uma cobertura que falhou.
    @inline(never)
    @_spi(TestSupport) public func zeroRuns(_ bytes: Int, minimum: Int) -> [(from: Int, length: Int)] {
        let snap = snapshot(bytes)
        var runs: [(from: Int, length: Int)] = [], run = 0
        for i in stride(from: bytes - 1, through: -1, by: -1) {
            if i >= 0 && snap[i] == 0 { run += 1; continue }
            if run >= minimum { runs.append((bytes - (i + 1) - run, run)) }
            run = 0
        }
        return runs
    }

    // MARK: - A pegada de um instrumento (TASK-116, 24/11)

    /// A faixa que a pegada enche, abaixo do quadro de quem chama, e o topo dela que fica de fora: ali caem os quadros da própria sonda
    /// (a âncora), e o que `f` escrever só nesse topo não se mede (a pegada sai 0, e o teste confere que não saiu).
    @_spi(TestSupport) public static let footprintSpan = 16 * 1024
    @_spi(TestSupport) public static let footprintMargin = 256

    /// A pegada de `f` na pilha de quem a chama: quantos bytes abaixo do quadro de quem chama vai o byte mais fundo que ela escreve.
    /// Enche a faixa com o sentinela, roda `f` e conta, do fundo, o que ficou intacto. Entre encher e contar só roda `f`: o `memset` não
    /// usa pilha e a contagem é um laço sem chamada (o subscrito do ponteiro é transparente), e por isso a sonda mede a faixa logo
    /// abaixo do chamador, sem o calço da `belowPad` (o caso do resíduo raso, que a varredura cobre com os próprios quadros).
    @inline(never)
    @_spi(TestSupport) public static func footprint(_ f: () -> Void) -> Int {
        let anchor = frameAddress()
        // as constantes estáticas em locais ANTES de encher: no Debug, a leitura de uma `static let` é uma chamada (o endereçador), e depois
        // de `f` ela escreveria na faixa
        let low = anchor - UInt(footprintSpan), count = footprintSpan - footprintMargin, span = footprintSpan, mark = sentinel
        precondition(threadStack().contains(low), "a faixa da pegada passa do fim da pilha")
        _ = memset(UnsafeMutableRawPointer(bitPattern: low)!, Int32(mark), count)
        f()
        let bytes = UnsafePointer<UInt8>(bitPattern: low)!
        var i = 0
        while i < count && bytes[i] == mark { i += 1 }
        return i == count ? 0 : span - i
    }

    /// Deixa `source` na pilha logo abaixo de `depth` bytes do quadro de quem chama (o topo alinhado a 16) e roda `f`: o resíduo raso,
    /// sem quadro nem calço, na faixa que a `footprint` devolveu como intocada (`depth`, no `shallowResidueBelowTheFootprint`). A âncora é a mesma da
    /// `footprint` (o quadro de quem chama esta função), e entre a cópia e `f` nada roda. Devolve onde a cópia começa.
    @inline(never)
    @discardableResult
    @_spi(TestSupport) public static func plantBelow(_ depth: Int, _ source: UnsafeRawBufferPointer, then f: () -> Void) -> UInt {
        let anchor = frameAddress()
        let at = ((anchor - UInt(depth)) & ~15) - UInt(source.count)
        precondition(threadStack().contains(at), "o plantio passa do fim da pilha")
        _ = memcpy(UnsafeMutableRawPointer(bitPattern: at)!, source.baseAddress!, source.count)
        f()
        return at
    }

    private func snapshot(_ bytes: Int) -> [UInt8] {
        Array(UnsafeBufferPointer(start: UnsafePointer<UInt8>(bitPattern: base(bytes))!, count: bytes))
    }
}
