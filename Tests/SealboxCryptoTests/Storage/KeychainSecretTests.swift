import Foundation
import Testing
@_spi(SealboxInternal) @testable import SealboxCrypto

/// O `KeychainSecret` (G4, 28/09): o valor sai numa cópia com buffer próprio e os mesmos bytes, e o buffer do `CFData` da plataforma
/// se zera quando mora num bloco do alocador; um buffer fora dele (mapeado, só de leitura) não se toca. O `CFData` do Keychain real
/// se mede no alvo do app (`KeychainSecretRealTests`).
@Suite("KeychainSecret — a cópia do valor do Keychain, e o CFData da plataforma zerado")
struct KeychainSecretTests {
    /// `n` bytes sem nenhum zero.
    private func pattern(_ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 1) | 1 } }

    @Test("o CFData com os bytes dentro do objeto (48 B) e o de buffer próprio (64 KiB): a cópia é igual e o buffer da plataforma fica zerado")
    func zeroesAllocatorBuffer() throws {
        for n in [48, 65_536] {
            let bytes = pattern(n)
            let cf = try #require(CFDataCreate(nil, bytes, n))
            let out = try #require(KeychainSecret.take(cf))
            #expect(out == Data(bytes), "a cópia de \(n) B")
            let src = try #require(CFDataGetBytePtr(cf))
            #expect(UnsafeBufferPointer(start: src, count: n).allSatisfy { $0 == 0 }, "o buffer da plataforma de \(n) B ficou com conteúdo")
        }
    }

    @Test("o CFData de outro alocador (o bloco 16 bytes antes do objeto, como o do Keychain): a cópia é igual e o buffer fica zerado")
    func zeroesOtherAllocatorBuffer() throws {
        var context = CFAllocatorContext(version: 0, info: nil, retain: nil, release: nil, copyDescription: nil,
                                         allocate: { size, _, _ in malloc(size) }, reallocate: nil,
                                         deallocate: { p, _ in free(p) }, preferredSize: nil)
        let allocator = try #require(CFAllocatorCreate(nil, &context)?.takeRetainedValue())
        for n in [48, 4096] {
            let bytes = pattern(n)
            let cf = try #require(CFDataCreate(allocator, bytes, n))
            let object = UnsafeRawPointer(Unmanaged.passUnretained(cf).toOpaque())
            #expect(malloc_size(object) == 0 && malloc_size(object - 16) > 0, "o objeto não está 16 bytes depois do início do bloco")
            let out = try #require(KeychainSecret.take(cf))
            #expect(out == Data(bytes), "a cópia de \(n) B")
            let src = try #require(CFDataGetBytePtr(cf))
            #expect(UnsafeBufferPointer(start: src, count: n).allSatisfy { $0 == 0 }, "o buffer de \(n) B ficou com conteúdo")
        }
    }

    @Test("o CFData sobre memória fora do alocador (mapeada, só de leitura): a cópia é igual e o buffer não se toca")
    func leavesForeignBuffer() throws {
        let page = Int(getpagesize())
        let map: UnsafeMutableRawPointer = try #require(mmap(nil, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0))
        #expect(map != MAP_FAILED)
        defer { munmap(map, page) }
        let bytes = pattern(64)
        map.copyMemory(from: bytes, byteCount: 64)
        #expect(mprotect(map, page, PROT_READ) == 0)
        let cf = try #require(CFDataCreateWithBytesNoCopy(nil, map.assumingMemoryBound(to: UInt8.self), 64, kCFAllocatorNull))
        let out = try #require(KeychainSecret.take(cf))
        #expect(out == Data(bytes))
        #expect(UnsafeRawBufferPointer(start: map, count: 64).elementsEqual(bytes), "o buffer mapeado mudou")
    }

    @Test("o que não é dado dá nil")
    func nonDataIsNil() {
        #expect(KeychainSecret.take(nil) == nil)
        #expect(KeychainSecret.take("texto" as CFString) == nil)
    }
}
