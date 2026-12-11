import Foundation

/// Fragmenta o bundle serializado (wire SBXB, §8) em frames `SBXQ` para o QR animado (§9).
/// O ciclo contínuo (frame `i` repete a cada `N`) é da CAMADA DE EXIBIÇÃO (Fase 5) — aqui só o
/// codec: bundle → frames, determinístico.
///
/// O tamanho do pedaço é de quem chama, sem valor padrão: o de produção é o `QRContentFrames.chunkSize` (medido no leitor, com a
/// conta da capacidade do QR no comentário dele); os testes e a sonda do leitor passam o seu. O chunk viaja em BASE64URL (o
/// canal de leitura da plataforma é string), então é múltiplo de 3 (sem padding). Um default aqui já ficou para trás uma vez
/// (144 B, o ponto de partida de 10/07, quinze vezes menor que o de produção) sem ninguém o usar em produção.
@_spi(SealboxInternal) public struct QRAnimatedEncoder {
    enum EncodeError: Error, Equatable {
        case emptyBundle
        case tooManyFrames(Int)   // N > 999 (o header tem 1-3 dígitos, §9) — chunk maior resolve
    }

    @_spi(SealboxInternal) public let chunkSize: Int

    @_spi(SealboxInternal) public init(chunkSize: Int) {
        // Invariante do knob (nota da conferência F4.1): chunk não-positivo dividiria por zero no
        // frames(for:). É parâmetro INTERNO de calibração (não entrada externa) — precondition.
        precondition(chunkSize > 0, "chunkSize deve ser > 0 (knob de calibração do QR, §9)")
        self.chunkSize = chunkSize
    }

    /// O CICLO fountain (§9, 10/07): frames `1..K` com `K = min(2N, 999)` — a volta SISTEMÁTICA
    /// (seq ≤ N: os chunks crus, o caso-perfeito fecha sem overhead) + ~N MISTURAS (seq > N:
    /// XOR do subconjunto derivado do header — FountainChooser). O emissor exibe em ciclo;
    /// perdas além de K são cobertas reciclando (frame repetido ainda-não-capturado segue útil).
    @_spi(SealboxInternal) public func frames(for bundle: Data) throws -> [Data] {
        guard !bundle.isEmpty else { throw EncodeError.emptyBundle }
        let bytes = [UInt8](bundle)
        let total = (bytes.count + chunkSize - 1) / chunkSize
        guard total <= 999 else { throw EncodeError.tooManyFrames(total) }
        let crc = CRC32.checksum(bundle)   // do bundle COMPLETO, antes de fragmentar (§9)
        // Chunks zero-padded a chunkSize pro XOR (§9); o decoder corta o resto pelo N e o
        // recheck do CRC do bundle inteiro fecha a porta a qualquer engano de corte.
        let chunks: [[UInt8]] = (0..<total).map { i in
            var c = Array(bytes[(i * chunkSize)..<min((i + 1) * chunkSize, bytes.count)])
            c.append(contentsOf: repeatElement(0, count: chunkSize - c.count))
            return c
        }
        let cycle = min(2 * total, 999)
        return (1...cycle).map { seq in
            let payload: Data
            if seq <= total {
                // Parte sistemática: o chunk CRU (o último SEM padding — o wire fica idêntico
                // ao round-robin e o tamanho real viaja nele).
                payload = Data(bytes[((seq - 1) * chunkSize)..<min(seq * chunkSize, bytes.count)])
            } else {
                var mix = [UInt8](repeating: 0, count: chunkSize)
                for index in FountainChooser.fragments(seq: seq, total: total, crc: crc) {
                    for (k, byte) in chunks[index - 1].enumerated() { mix[k] ^= byte }
                }
                payload = Data(mix)
            }
            return QRFrameFormat.encode(.init(crc: crc, index: seq, total: total, chunk: payload))
        }
    }
}
