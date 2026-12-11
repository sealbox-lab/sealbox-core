import Foundation

/// Memória do TESTE para as cópias que um decode faz (o `PlaintextReader.Buffers` do kit): cada buffer pedido nasce aqui, com um
/// padrão conhecido, e sobrevive à liberação do `Data` (o deallocator só segura o provedor) — é o que deixa ver o que um decode que falhou
/// deixou para trás. A memória liberada do heap não diria nada: no simulador, o alocador zera o que solta (a medição do
/// `SymmetricKey`, 27/09). Buffers de até 14 bytes o `Data` guarda inline (cópia), e não chegam aqui escritos.
@_spi(TestSupport) public final class TestOwnedBuffers {
    private var handed: [(buffer: UnsafeMutableRawBufferPointer, count: Int)] = []

    @_spi(TestSupport) public init() {}

    /// O provedor: `n` bytes sobre memória deste objeto, preenchida com 0xEE.
    @_spi(TestSupport) public func make(_ n: Int) -> Data {
        let b = UnsafeMutableRawBufferPointer.allocate(byteCount: max(n, 1), alignment: 1)
        b.initializeMemory(as: UInt8.self, repeating: 0xEE)
        handed.append((b, n))
        // o `Data` guarda o provedor vivo (G0167): liberar o provedor com um `Data` seu ainda vivo deixava o `Data` apontando para memória liberada
        return Data(bytesNoCopy: b.baseAddress!, count: n, deallocator: .custom { [self] _, _ in withExtendedLifetime(self) {} })
    }

    /// Quantos buffers foram pedidos.
    @_spi(TestSupport) public var count: Int { handed.count }

    /// O conteúdo atual de cada buffer pedido, na ordem, lido direto da memória.
    @_spi(TestSupport) public var contents: [Data] { handed.map { Data(bytes: $0.buffer.baseAddress!, count: $0.count) } }

    /// Se o `Data` dado mora na memória deste objeto (a cópia saiu do provedor, e não do heap).
    @_spi(TestSupport) public func owns(_ d: Data) -> Bool {
        d.withUnsafeBytes { p in
            guard let a = p.baseAddress else { return false }
            return handed.contains { a >= UnsafeRawPointer($0.buffer.baseAddress!) && a < UnsafeRawPointer($0.buffer.baseAddress! + max($0.count, 1)) }
        }
    }

    deinit { handed.forEach { $0.buffer.deallocate() } }
}
