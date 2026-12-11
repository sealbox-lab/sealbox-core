import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O segredo do compromisso do pareamento remoto (TASK-76, spec v2.6, 76.3.2): `R` de 70 bits em 9 bytes (os 2 bits altos do 1º byte
/// em zero) e `nonce` de 16 bytes, num `Data` único de 25 bytes com buffer próprio de heap (> 14 bytes: não mora inline).
@Suite("PairingSecret — R de 70 bits, nonce de 128, zerável (TASK-76, PR-2 e PR-18)")
struct PairingSecretTests {
    /// Um gerador que enche o buffer com um byte só: o pior caso para a máscara (todos os bits em 1).
    private func filling(_ byte: UInt8) -> SecureRandom {
        SecureRandom { count, into in
            memset(into, Int32(byte), count)
            return errSecSuccess
        }
    }

    @Test("PR-2: R tem 9 bytes com os 2 bits altos do 1º byte em zero, e o nonce 16 — na real, 1000 vezes")
    func shapeWithTheSystemGenerator() throws {
        for _ in 0..<1000 {
            let secret = try PairingSecret.generate()
            #expect(secret.bytes.count == 25)
            #expect(secret.r.count == 9)
            #expect(secret.nonce.count == 16)
            #expect(secret.r[secret.r.startIndex] & 0xC0 == 0)
        }
    }

    @Test("PR-2: com o gerador todo em 1, a máscara deixa exatamente 70 bits em 1 (0x3F e oito 0xFF) e o nonce intocado")
    func maskKeepsExactly70Bits() throws {
        let secret = try PairingSecret.generate(random: filling(0xFF))
        #expect(secret.r == Data([0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
        #expect(secret.nonce == Data(repeating: 0xFF, count: 16))
    }

    @Test("PR-2: R vem dos 9 primeiros bytes e o nonce dos 16 seguintes, na ordem R ‖ nonce")
    func layoutIsRThenNonce() throws {
        let counting = SecureRandom { count, into in   // pelo índice: o `SecureRandom` é `Sendable`, e o fechamento não captura `var`
            let p = into.assumingMemoryBound(to: UInt8.self)
            for i in 0..<count { p[i] = UInt8(truncatingIfNeeded: i) }
            return errSecSuccess
        }
        let secret = try PairingSecret.generate(random: counting)
        #expect(secret.r == Data(0..<9))
        #expect(secret.nonce == Data(9..<25))
    }

    @Test("sem entropia nenhum segredo nasce: o erro do gerador sobe tipado")
    func entropyFailureThrows() {
        let failing = SecureRandom { _, _ in errSecAllocate }
        #expect(throws: SecureRandomError.entropyUnavailable) { _ = try PairingSecret.generate(random: failing) }
    }

    @Test("init(bytes:) só aceita 25 bytes com os 2 bits altos de R em zero")
    func initRefusesWhatTheTypeCannotHold() {
        #expect(PairingSecret(bytes: Data(count: 25)) != nil)
        #expect(PairingSecret(bytes: Data(count: 24)) == nil)
        #expect(PairingSecret(bytes: Data(count: 26)) == nil)
        var high = Data(count: 25)
        high[0] = 0x40
        #expect(PairingSecret(bytes: high) == nil)
        high[0] = 0x80
        #expect(PairingSecret(bytes: high) == nil)
    }

    @Test("init(adopting:) recusa o mesmo que o init(bytes:) e adota o buffer do chamador SEM copiar: o scrub() zera esse mesmo buffer (TASK-76, U3, o decode do estado)")
    func adoptingRefusesLikeBytesAndDoesNotCopy() throws {
        #expect(PairingSecret(adopting: Data(count: 24)) == nil)
        #expect(PairingSecret(adopting: Data(count: 26)) == nil)
        for high: UInt8 in [0x40, 0x80, 0xC0, 0xFF] {
            var bad = Data(count: 25)
            bad[0] = high
            #expect(PairingSecret(adopting: bad) == nil)
        }
        var data = Data(repeating: 0x11, count: 25)
        data[0] = 0x01
        let address = data.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        var secret = try #require(PairingSecret(adopting: data))
        data = Data()   // o chamador solta a dele: o segredo é o único dono do buffer
        #expect(secret.bytes.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) } == address)

        secret.scrub()

        let after = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<25).allSatisfy { after.load(fromByteOffset: $0, as: UInt8.self) == 0 })
        withExtendedLifetime(secret) {}
    }

    @Test("init(bytes:) copia para um buffer ÚNICO e próprio: a fatia de um buffer maior não vira o segredo (contrato do secureScrub)")
    func initFromASliceOfALargerBufferOwnsItsBuffer() throws {
        var big = Data(repeating: 0xEE, count: 100)
        big.replaceSubrange(10..<35, with: Data(repeating: 0x11, count: 25))
        let slice = big[10..<35]
        #expect(slice.startIndex == 10)
        var secret = try #require(PairingSecret(bytes: slice))
        #expect(secret.bytes.startIndex == 0)
        #expect(secret.r == Data(repeating: 0x11, count: 9))
        #expect(secret.nonce == Data(repeating: 0x11, count: 16))

        let address = secret.bytes.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        let before = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<25).allSatisfy { before.load(fromByteOffset: $0, as: UInt8.self) == 0x11 })

        secret.scrub()

        // o scrub zerou o buffer do segredo NO LUGAR (não uma cópia por copy-on-write), e o buffer maior do chamador ficou como estava
        let after = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<25).allSatisfy { after.load(fromByteOffset: $0, as: UInt8.self) == 0 })
        #expect(big[10..<35] == Data(repeating: 0x11, count: 25))
        withExtendedLifetime((secret, big)) {}
    }

    @Test("PR-2: scrub() zera a MEMÓRIA FÍSICA do segredo (ponteiro cru capturado antes, relido depois)")
    func scrubZeroesPhysicalMemory() throws {
        var secret = try PairingSecret.generate(random: filling(0xAB))
        let address = secret.bytes.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(address != 0)
        let before = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<25).contains { before.load(fromByteOffset: $0, as: UInt8.self) != 0 })

        secret.scrub()

        let after = UnsafeRawPointer(bitPattern: address)!
        #expect((0..<25).allSatisfy { after.load(fromByteOffset: $0, as: UInt8.self) == 0 })
        withExtendedLifetime(secret) {}
    }

    @Test("PR-18: 1000 gerações do sistema sem repetir R (um R constante, ou um gerador que devolve zeros, é pego)")
    func noRepeatedRIn1000() throws {
        var seen = Set<Data>()
        for _ in 0..<1000 { seen.insert(try PairingSecret.generate().r) }
        #expect(seen.count == 1000)
    }
}
