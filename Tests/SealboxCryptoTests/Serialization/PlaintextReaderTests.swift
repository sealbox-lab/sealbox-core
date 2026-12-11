import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// O leitor de PLAINTEXT COM SEGREDO (o estado de sessão em claro, §19.14): não copia o buffer de quem chama — anda por índices sobre
/// o `Data` original —, uma seção é outro cursor sobre a MESMA memória, e cada campo lido sai em cópia com buffer PRÓPRIO. É o que
/// torna real a zeragem do dono (o store zera o `plain`; o estado zera os campos): com o `ByteReader`, que copia o buffer inteiro para
/// um `[UInt8]` que morre sem zeragem, a raiz, as cadeias e as privadas ficavam órfãs no heap (achado ZER-SBXT, 17/09/2026).
@Suite("PlaintextReader — o leitor que não copia o segredo")
struct PlaintextReaderTests {
    struct Overread: Error {}

    /// Um buffer MEU, referência única: dá para medir endereço e zeragem fisicamente (o molde do F-05).
    private func owned(_ bytes: [UInt8]) -> (raw: UnsafeMutableRawPointer, data: Data) {
        let raw = UnsafeMutableRawPointer.allocate(byteCount: bytes.count, alignment: 1)
        raw.copyMemory(from: bytes, byteCount: bytes.count)
        return (raw, Data(bytesNoCopy: raw, count: bytes.count, deallocator: .none))
    }

    @Test("não copia: o resto do buffer visto pelo leitor É o buffer de quem chama (mesmo endereço), antes e depois de ler; a seção também, no endereço dela")
    func readsInPlace() throws {
        let (raw, data) = owned((0..<64).map { UInt8($0) })
        defer { raw.deallocate() }
        var r = PlaintextReader(data, overread: Overread())
        #expect(r.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(raw))
        _ = try r.readUInt32()
        #expect(r.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(raw + 4) && r.withUnsafeBytes { $0.count } == 60)
        var section = try r.section(10)
        #expect(section.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(raw + 4) && section.withUnsafeBytes { $0.count } == 10)
        #expect(r.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(raw + 14), "a seção não avançou o pai")
        _ = try section.readBytes(3)
        #expect(section.withUnsafeBytes { $0.baseAddress } == UnsafeRawPointer(raw + 7))
    }

    @Test("cada campo lido sai em cópia com buffer PRÓPRIO: zerar a cópia não toca o original, e zerar o original não toca a cópia")
    func fieldsAreOwnedCopies() throws {
        let (raw, data) = owned([UInt8](repeating: 0x5A, count: 40))
        defer { raw.deallocate() }
        var r = PlaintextReader(data, overread: Overread())
        _ = try r.readUInt8()
        var field = try r.readBytes(32)
        #expect(field.count == 32 && field.allSatisfy { $0 == 0x5A })
        #expect(field.withUnsafeBytes { $0.baseAddress } != UnsafeRawPointer(raw + 1), "o campo aliasa o buffer de quem chama")
        field.secureScrub()
        #expect((0..<40).allSatisfy { raw.load(fromByteOffset: $0, as: UInt8.self) == 0x5A }, "zerar o campo zerou o original")
        var again = try r.readBytes(7)
        raw.initializeMemory(as: UInt8.self, repeating: 0, count: 40)
        #expect(again.allSatisfy { $0 == 0x5A }, "zerar o original zerou o campo já lido")
        again.secureScrub()
    }

    @Test("big-endian: u8, u16, u32 e u64 leem exatamente o que o ByteReader lê do mesmo buffer; readBytes(0) é vazio; isAtEnd no fim")
    func bigEndianMatchesByteReader() throws {
        let bytes: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]
        var a = PlaintextReader(Data(bytes), overread: Overread())
        var b = ByteReader(Data(bytes), overread: Overread())
        #expect(try a.readUInt8() == b.readUInt8())
        #expect(try a.readUInt16() == b.readUInt16())
        #expect(try a.readUInt32() == b.readUInt32())
        #expect(try a.readUInt64() == b.readUInt64())
        #expect(try a.readBytes(0) == Data())
        #expect(try a.readBytes(2) == b.readBytes(2))
        #expect(a.isAtEnd && b.isAtEnd)
        #expect(!PlaintextReader(Data([1]), overread: Overread()).isAtEnd)
    }

    @Test("estrito: ler além do fim, seção além do fim e contagem negativa lançam o erro injetado, sem avançar; a seção termina onde o seu comprimento diz")
    func overreadIsTyped() throws {
        var r = PlaintextReader(Data([1, 2, 3, 4, 5]), overread: Overread())
        _ = try r.readUInt16()
        #expect(throws: Overread.self) { _ = try r.readUInt32() }
        #expect(throws: Overread.self) { _ = try r.readBytes(4) }
        #expect(throws: Overread.self) { _ = try r.readBytes(-1) }
        #expect(throws: Overread.self) { _ = try r.section(4) }
        #expect(r.withUnsafeBytes { $0.count } == 3, "uma leitura recusada avançou o cursor")
        var s = try r.section(2)
        #expect(try s.readUInt16() == 0x0304 && s.isAtEnd)
        #expect(throws: Overread.self) { _ = try s.readUInt8() }
        #expect(try r.readUInt8() == 5 && r.isAtEnd)
    }

    @Test("sobre uma FATIA de Data (startIndex ≠ 0) o leitor respeita os índices da fatia")
    func worksOnSlices() throws {
        let whole = Data([9, 9, 9, 0xAB, 0xCD, 0x01, 0x02, 0x03])
        var r = PlaintextReader(whole[3...], overread: Overread())
        #expect(try r.readUInt16() == 0xABCD)
        #expect(try r.readBytes(3) == Data([1, 2, 3]) && r.isAtEnd)
    }

    @Test("readToEnd — o resto numa cópia com buffer PRÓPRIO (o corpo do plaintext do início), e o leitor fica no fim; no fim, é vazio")
    func readToEndIsOwnedCopy() throws {
        let (raw, data) = owned([UInt8](repeating: 0x3C, count: 20))
        defer { raw.deallocate() }
        var r = PlaintextReader(data, overread: Overread())
        _ = try r.readUInt32()
        let rest = try r.readToEnd()
        #expect(rest == Data(repeating: 0x3C, count: 16) && r.isAtEnd)
        #expect(rest.withUnsafeBytes { $0.baseAddress } != UnsafeRawPointer(raw + 4), "o resto aliasa o buffer de quem chama")
        #expect(try r.readToEnd().isEmpty)
    }

    @Test("as cópias saem do provedor de buffers (a costura dos testes de zeragem): o readBytes pede exatamente n e copia para lá, a seção herda o provedor, e o skip avança sem pedir nada")
    func copiesComeFromTheProvider() throws {
        let buffers = TestOwnedBuffers()
        var r = PlaintextReader(Data((0..<64).map { UInt8($0) }), overread: Overread(), buffers: buffers.make)
        try r.skip(4)
        #expect(buffers.count == 0, "o skip pediu buffer")
        let field = try r.readBytes(20)
        #expect(buffers.count == 1 && buffers.owns(field) && field == Data((4..<24).map { UInt8($0) }))
        var section = try r.section(30)
        let inner = try section.readBytes(16)
        #expect(buffers.count == 2 && buffers.owns(inner) && inner == Data((24..<40).map { UInt8($0) }), "a seção não herdou o provedor")
        #expect(throws: Overread.self) { try r.skip(11) }
    }
}
