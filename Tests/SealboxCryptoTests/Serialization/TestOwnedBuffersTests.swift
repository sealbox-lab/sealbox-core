import Testing
import Foundation
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O provedor de buffers do teste (`TestOwnedBuffers`) dono da memória que entrega (G0167, auditoria 19/10): o `Data` devolvido aponta
/// para memória do provedor (deallocator `.none`), e liberar o provedor com o `Data` ainda vivo deixava o `Data` apontando para memória
/// liberada — escrever nela (`secureScrub()` depois do último uso do provedor) é uso depois de liberar.
@Suite("TestOwnedBuffers — o provedor vive enquanto um Data seu vive")
struct TestOwnedBuffersTests {
    @Test("o provedor não é liberado enquanto um Data que ele entregou está vivo; liberado o Data, ele sai")
    func providerOutlivesItsData() {
        weak var weakProvider: TestOwnedBuffers?
        var data: Data?
        do {
            var provider: TestOwnedBuffers? = TestOwnedBuffers()
            weakProvider = provider
            data = provider?.make(64)
            provider = nil
        }
        #expect(weakProvider != nil, "o provedor foi liberado com um Data seu ainda vivo: o Data aponta para memória liberada")
        #expect(data?.count == 64)
        data = nil
        #expect(weakProvider == nil, "o provedor não saiu depois de liberado o último Data seu")
    }
}
