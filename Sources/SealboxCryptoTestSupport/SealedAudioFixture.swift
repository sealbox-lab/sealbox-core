import Foundation
@_spi(SealboxInternal) import SealboxCrypto

/// O áudio selado VÁLIDO de um tamanho exato, para os testes que montam áudio (spec-audio-compor §16.3.2, K9b): sai do escritor real
/// (`SealedAudioWriter`), na configuração vigente, com pacotes sintéticos (o enquadramento não lê dentro do pacote). Nenhum veredito à
/// mão: quem quer o aceite confere pelo `parse`.
public enum SealedAudioFixture {
    /// O menor áudio selado: o cabeçalho, o cookie e os 3 pacotes de 1 B que a menor contagem válida exige (`⌈(1 + A) ÷ 1024⌉` = 3).
    public static var minimumByteCount: Int { 13 + SealedAudioCodec.current.cookie.count + 3 * 3 }

    /// O prefixo PÚBLICO de todo áudio selado: o cabeçalho (13 B, com o comprimento do cookie) e o cookie (`SealedAudioCodec.current.cookie`, que
    /// mora no binário). O segredo são os pacotes que vêm depois: é o que o `ProcessMemoryOracle` procura (`add(…, publicPrefix:)`).
    public static var publicPrefixByteCount: Int { 13 + SealedAudioCodec.current.cookie.count }

    /// `byteCount` ≥ `minimumByteCount`: o menor número de pacotes (ao menos 3) que comporta o tamanho, os bytes repartidos entre eles
    /// (cada um de 1 a 768), e as amostras válidas no máximo da contagem (`n × quadros − A`, ≤ M para `n` ≤ 7 830).
    public static func clip(byteCount: Int, fill: UInt8 = 0x5A) -> Data {
        let c = SealedAudioCodec.current, head = 13 + c.cookie.count, slot = 2 + c.maxPacketBytes
        precondition(byteCount >= minimumByteCount, "menor que o menor áudio selado")
        let n = max(3, (byteCount - head + slot - 1) / slot)
        var payload = byteCount - head - 2 * n
        let writer = SealedAudioWriter(capacity: byteCount)
        for i in 0..<n {
            let size = min(c.maxPacketBytes, payload - (n - 1 - i))
            try! Data(repeating: fill, count: size).withUnsafeBytes { try writer.append($0) }
            payload -= size
        }
        try! writer.finish(validSampleCount: n * c.framesPerPacket - c.primingFrames)
        return writer.withBytes { Data($0) }
    }
}
