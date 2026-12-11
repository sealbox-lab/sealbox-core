import Foundation

/// Remonta o bundle a partir dos frames capturados pela câmera — **captura máxima** (§9):
/// oportunista, fora de ordem, tolerante a frame corrompido (entrada inválida = descarte, nunca
/// trava). **Demux de fonte:** fixa `(crc, N)` no PRIMEIRO frame válido; frame com `crc` ou `N`
/// divergente é descartado SEM entrar na remontagem (frame de outra sessão de pareamento no campo
/// de visão). Ao completar `1..N`, **recomputa o CRC-32 do bundle remontado e exige igualdade**
/// antes de entregar — mismatch significa flood com header copiado (o DoS residual aceito da §9:
/// o atacante NEGA, nunca forja — o `CompositeVerify` vem depois, no import) → **RESET total**
/// (o próprio `(crc, N)` fixado pode ser o lixo; o ciclo contínuo do emissor recupera).
///
/// O `state` alimenta a **barra de progresso obrigatória** (§9): `captured/total` a cada frame
/// novo; estagnação/timeout-com-orientação são da UI (Fase 5), que observa este estado.
public final class QRAnimatedDecoder {
    public init() {}
    public enum State: Equatable {
        case awaitingFirstFrame
        case collecting(captured: Int, total: Int)
        case complete
    }

    public private(set) var state: State = .awaitingFirstFrame
    /// O bundle remontado — não-nil **sse** `.complete` (CRC-32 já conferido; o `CompositeVerify`
    /// é do consumidor, §5.7/§8).
    public private(set) var bundle: Data?

    private var expectedCRC: UInt32 = 0
    private var expectedTotal: Int = 0
    /// Chunks resolvidos, PADDED a `chunkSize` (o XOR fountain trabalha em tamanho fixo, §9).
    private var resolved: [Int: [UInt8]] = [:]
    /// O tamanho REAL do último chunk — conhecido sse ele chegou pela SISTEMÁTICA (cru).
    private var lastChunkRealSize: Int?
    /// Misturas ainda não-peláveis: (subconjunto restante, payload XOR-reduzido).
    private var pending: [(subset: Set<Int>, payload: [UInt8])] = []
    /// `seq` já processados (o ciclo do emissor REPETE frames — reprocessar é ruído).
    private var seenSeq: Set<Int> = []
    /// Fixado pelo primeiro frame de tamanho CHEIO (mistura ou sistemática ≠ último).
    private var chunkSize: Int?
    /// O último chunk sistemático CRU, aguardando `chunkSize` pra ser padded (borda: a câmera
    /// pegou o frame N antes de qualquer outro).
    private var lastChunkAwaitingPad: [UInt8]?

    /// Processa uma leitura da câmera. `true` = frame NOVO aceito na remontagem (avança o
    /// progresso); `false` = descartado (não-frame, fonte divergente, seq repetido) ou já completo.
    @discardableResult
    public func accept(_ frameData: Data) -> Bool {
        guard state != .complete, let frame = QRFrameFormat.decode(frameData) else { return false }

        if case .awaitingFirstFrame = state {
            expectedCRC = frame.crc
            expectedTotal = frame.total
            state = .collecting(captured: 0, total: expectedTotal)
        } else {
            guard frame.crc == expectedCRC, frame.total == expectedTotal else { return false }
        }
        guard !seenSeq.contains(frame.index) else { return false }
        seenSeq.insert(frame.index)

        let bytes = [UInt8](frame.chunk)
        if frame.index <= expectedTotal {
            // SISTEMÁTICA: o chunk cru. O último pode ser CURTO (o tamanho real viaja nele).
            if frame.index == expectedTotal {
                lastChunkRealSize = bytes.count
                if let size = chunkSize {
                    resolve(frame.index, pad(bytes, to: size))
                } else if expectedTotal == 1 {
                    resolve(1, bytes)   // bundle de 1 chunk: o próprio tamanho é o real
                } else {
                    lastChunkAwaitingPad = bytes   // pad quando o chunkSize fixar
                }
            } else {
                fixChunkSize(bytes.count)
                resolve(frame.index, bytes)
            }
        } else {
            // MISTURA (§9): o subconjunto vem do header; XOR-out do já-resolvido; grau-1 pela.
            fixChunkSize(bytes.count)
            var subset = FountainChooser.fragments(seq: frame.index, total: expectedTotal, crc: expectedCRC)
            var payload = bytes
            for i in subset.intersection(resolved.keys) {
                xorInto(&payload, resolved[i]!)
                subset.remove(i)
            }
            if let only = subset.first, subset.count == 1 {
                resolve(only, payload)
            } else if !subset.isEmpty {
                pending.append((subset, payload))
            }
        }
        // A ORDEM importa: o progresso ANTES do fecho — o finishIfComplete pode virar `.complete`
        // OU resetar (recheck falhou → `.awaitingFirstFrame`); nos dois casos o estado dele fica.
        // A BARRA conta resolvidos + misturas COLETADAS-pendentes (peeling resolve em cascata:
        // só `resolved` fazia a barra travar e pular — a percepção de cadência, medida 10/07),
        // com teto `total - 1`: nunca "completo" antes do recheck real.
        state = .collecting(captured: min(resolved.count + pending.count, expectedTotal - 1),
                            total: expectedTotal)
        finishIfComplete()
        return true
    }

    /// Fixa o `chunkSize` no primeiro frame de tamanho CHEIO e destrava o último-cru pendente.
    private func fixChunkSize(_ size: Int) {
        guard chunkSize == nil else { return }
        chunkSize = size
        if let raw = lastChunkAwaitingPad {
            lastChunkAwaitingPad = nil
            resolve(expectedTotal, pad(raw, to: size))
        }
    }

    /// O PEELING (§9): resolve o chunk `i` e propaga — toda mistura pendente que o contém é
    /// XOR-reduzida; as que caem a grau 1 resolvem em cascata (fila, sem recursão profunda).
    private func resolve(_ i: Int, _ bytes: [UInt8]) {
        var queue: [(Int, [UInt8])] = [(i, bytes)]
        while let (index, payload) = queue.popLast() {
            guard resolved[index] == nil else { continue }
            resolved[index] = payload
            var stillPending: [(subset: Set<Int>, payload: [UInt8])] = []
            for var mix in pending {
                if mix.subset.contains(index) {
                    xorInto(&mix.payload, payload)
                    mix.subset.remove(index)
                }
                if mix.subset.count == 1, let only = mix.subset.first {
                    queue.append((only, mix.payload))
                } else if !mix.subset.isEmpty {
                    stillPending.append(mix)
                }
            }
            pending = stillPending
        }
    }

    private func xorInto(_ target: inout [UInt8], _ other: [UInt8]) {
        for k in 0..<min(target.count, other.count) { target[k] ^= other[k] }
    }

    private func pad(_ bytes: [UInt8], to size: Int) -> [UInt8] {
        bytes.count >= size ? bytes : bytes + Array(repeating: 0, count: size - bytes.count)
    }

    /// Remontagem + recheck (§9). O corte do último chunk: direto se o tamanho real veio pela
    /// sistemática; senão DESCOBERTO pelo próprio CRC, de forma INCREMENTAL (O(n)): o estado do CRC sobre a cabeça sai uma vez e
    /// se estende byte a byte pela cauda — cada corte `k` custa um passo, não um CRC do bundle inteiro. Fica o MAIOR corte que bate.
    private func finishIfComplete() {
        guard resolved.count == expectedTotal, lastChunkAwaitingPad == nil else { return }
        let head = (1..<expectedTotal).flatMap { resolved[$0]! }
        let tail = resolved[expectedTotal]!
        let known = lastChunkRealSize.map { min($0, tail.count) }   // o único candidato, se o tamanho real veio
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in head { crc = CRC32.update(crc, byte) }
        var cut: Int?
        for (index, byte) in tail.enumerated() {
            crc = CRC32.update(crc, byte)
            let candidate = index + 1
            if let known, candidate != known { continue }
            if crc ^ 0xFFFF_FFFF == expectedCRC { cut = candidate }
        }
        if let cut {
            bundle = Data(head + tail.prefix(cut))
            state = .complete
            return
        }
        reset()   // nenhum corte bate: algum frame aceito era lixo-com-header-válido (§9)
    }

    private func reset() {
        state = .awaitingFirstFrame
        bundle = nil
        expectedCRC = 0
        expectedTotal = 0
        resolved = [:]
        pending = []
        seenSeq = []
        chunkSize = nil
        lastChunkRealSize = nil
        lastChunkAwaitingPad = nil
    }
}
