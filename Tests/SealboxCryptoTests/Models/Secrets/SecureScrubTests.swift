import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Parte testável do N12 (zeragem do transiente, Camada 2): o `Data` único fica
/// efetivamente zerado após o scrub. A não-elisão pelo otimizador é garantida por
/// `memset_s` por construção; a prova FÍSICA (memória subjacente, não `allSatisfy` do
/// `Data`) foi versionada em `scrubsPhysicalMemory` (R.16 P9a — o "check à parte" que
/// este comentário deferia, agora regressão permanente).
@Suite("Data.secureScrub — zeragem do transiente (Camada 2 / N12)")
struct SecureScrubTests {

    @Test("scrub zera um Data único (bytes → 0), preservando o tamanho")
    func scrubsUniqueData() {
        var d = Data([0x01, 0x02, 0x03, 0xFF, 0xAB, 0x7C])
        d.secureScrub()
        #expect(d.allSatisfy { $0 == 0 })
        #expect(d.count == 6)
    }

    @Test("scrub em Data vazio é no-op seguro")
    func scrubEmpty() {
        var d = Data()
        d.secureScrub()
        #expect(d.isEmpty)
    }

    /// R.16 P9a — a prova que o `allSatisfy` NÃO dá: a MEMÓRIA FÍSICA subjacente foi a zero.
    /// Captura o endereço do buffer ANTES (Data com buffer próprio e único ⇒ o scrub escreve
    /// in-place, não realoca ⇒ endereço estável), scrubba, e relê o MESMO endereço por ponteiro
    /// cru — furando a abstração do `Data` (uma releitura via `d[...]` poderia, em tese, ler uma
    /// realocação). `withExtendedLifetime` mantém o buffer vivo até depois da releitura.
    @Test("scrub zera a MEMÓRIA FÍSICA subjacente (ponteiro cru capturado antes, relido depois)")
    func scrubsPhysicalMemory() {
        let n = 64
        var d = Data(repeating: 0xAB, count: n)
        let address = d.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(address != 0)
        // padrão presente na memória física ANTES (lido cru, não pelo Data):
        let before = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<n).allSatisfy { before.load(fromByteOffset: $0, as: UInt8.self) == 0xAB })

        d.secureScrub()

        // MESMO endereço físico, relido cru DEPOIS — tem de estar todo zero:
        let after = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<n).allSatisfy { after.load(fromByteOffset: $0, as: UInt8.self) == 0x00 })
        withExtendedLifetime(d) {}
    }

    // ===== o texto em claro montado de partes: um buffer só, no tamanho exato (G4, área 1, rodada 3) =====

    @Test("Data(concatenating:) — o resultado é a concatenação, num buffer PRÓPRIO: não aponta para dentro de nenhuma parte, e zerar as partes não o toca (nem zerá-lo toca as partes)")
    func concatenatingIsOneOwnedBuffer() {
        let sizes = [5, 32, 4, 300]
        let buffers = sizes.enumerated().map { i, n in
            let b = UnsafeMutableRawBufferPointer.allocate(byteCount: n, alignment: 1)
            b.initializeMemory(as: UInt8.self, repeating: UInt8(0x11 * (i + 1)))
            return b
        }
        defer { buffers.forEach { $0.deallocate() } }
        let expected = buffers.reduce(Data()) { $0 + Data($1) }
        var out = Data(concatenating: buffers.map { Data(bytesNoCopy: $0.baseAddress!, count: $0.count, deallocator: .none) })
        #expect(out == expected)
        let inside = out.withUnsafeBytes { p in
            buffers.contains { b in p.baseAddress.map { $0 >= UnsafeRawPointer(b.baseAddress!) && $0 < UnsafeRawPointer(b.baseAddress! + b.count) } ?? false }
        }
        #expect(!inside, "o resultado aponta para dentro de uma parte")
        for b in buffers { b.initializeMemory(as: UInt8.self, repeating: 0) }
        #expect(out == expected, "zerar as partes mudou o resultado: ele as compartilhava")
        out.secureScrub()
        #expect(buffers.allSatisfy { $0.allSatisfy { $0 == 0 } } && out.allSatisfy { $0 == 0 })
    }

    @Test("Data(fatia) — a forma das derivações (BackupCrypto, VaultCrypto, BackupService): o sal e o compromisso são cópias, fora do buffer com a chave; zerar o original apaga a chave e não toca as cópias")
    func sliceCopiesDoNotAlias() throws {
        var blob = Data((0..<80).map { UInt8($0 + 1) })
        let raw = blob.withUnsafeBytes { UInt(bitPattern: $0.baseAddress!) }
        let salt = Data(blob.prefix(16)), commitment = Data(blob.suffix(32))
        let inside = { (d: Data) in d.withUnsafeBytes { UInt(bitPattern: $0.baseAddress!) >= raw && UInt(bitPattern: $0.baseAddress!) < raw + 80 } }
        #expect(inside(blob.dropFirst(16).prefix(32)), "o controle: a fatia crua (a da chave) divide o buffer — a conferência não o viu")
        #expect(!inside(salt) && !inside(commitment), "a cópia da fatia divide o buffer do original")
        blob.secureScrub()
        #expect(blob.withUnsafeBytes { UInt(bitPattern: $0.baseAddress!) } == raw, "o scrub não zerou o buffer original (copiou antes)")
        #expect(UnsafeRawBufferPointer(start: UnsafeRawPointer(bitPattern: raw), count: 80).allSatisfy { $0 == 0 },
                "a chave ficou no buffer original")
        #expect(salt == Data(1...16) && commitment == Data(49...80), "zerar o original tocou as cópias")
    }

    @Test("Data(concatenating:) — sem partes, ou só partes vazias, é o Data vazio")
    func concatenatingEmpty() {
        #expect(Data(concatenating: []).isEmpty)
        #expect(Data(concatenating: [Data(), Data()]).isEmpty)
        #expect(Data(concatenating: [Data(), Data([7]), Data()]) == Data([7]))
    }

    /// Se `pattern` aparece nos bytes brutos de `raw` (o valor inteiro, não o que o `Data` expõe).
    private func contains(_ raw: UnsafeRawBufferPointer, _ pattern: [UInt8]) -> Bool {
        guard raw.count >= pattern.count else { return false }
        return (0...(raw.count - pattern.count)).contains { i in (0..<pattern.count).allSatisfy { raw[i + $0] == pattern[$0] } }
    }

    @Test("o Data curto (até 14 bytes) mora INLINE, no próprio valor, e o secureScrub o zera no lugar (medido 27/09): os bytes brutos da variável têm o segredo antes e não têm depois — num Data solto e no texto curto de um SessionBody decodificado (\"ok\") (G4, área 1, rodada 10)")
    func scrubsInlineDataInPlace() throws {
        for n in [1, 2, 13, 14] {
            let pattern = (0..<n).map { UInt8(0xA0 &+ UInt8($0)) }
            var d = Data(pattern)
            #expect(withUnsafeBytes(of: &d) { contains($0, pattern) }, "tamanho \(n): o Data não está inline — o teste não mede o que diz")
            d.secureScrub()
            #expect(!withUnsafeBytes(of: &d) { contains($0, pattern) } && d.allSatisfy { $0 == 0 }, "tamanho \(n): o segredo ficou no valor")
        }
        let wire = SessionBodyCodec.encode(SessionBody(kind: .attachment, copy: .blocked, text: Data("ok".utf8), repostedOpening: nil, certObject: nil))
        var body = try SessionBodyCodec.decode(wire)
        #expect(withUnsafeBytes(of: &body) { contains($0, Array("ok".utf8)) }, "o texto curto não está no valor do SessionBody")
        body.scrub()
        #expect(!withUnsafeBytes(of: &body) { contains($0, Array("ok".utf8)) }, "o scrub do SessionBody deixou o texto curto no valor")
    }
}
