import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — cadeia da sessão 1:1 (criptografia.md §19.5). `advance` devolve `MK`s distintas e o
/// `ck` muda; o buffer do `ck` antigo **está zerado** após o avanço (teste observando o buffer);
/// `begin` dá só a cadeia A→B da rodada 0, tirada do `ss₀`; `step` alterna a direção pela paridade da rodada, zera o
/// contador, muda o `rk` e devolve a `LK` do `rk` anterior (§19.16.1).
@Suite("SessionChain (D1, §19.5)")
struct SessionChainTests {
    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    // ===== advance: MK distinta, ck muda, ck antigo zerado =====

    @Test("advance — devolve MKs distintas e o ck muda")
    func advanceReturnsDistinctMKs() {
        var rng = SplitMix64(state: 0xC411)
        let ss = rand(32, using: &rng)
        var aToB = SessionRoot.begin(sharedSecret: ss).aToB
        let id = aToB.sessionID
        let mk1 = aToB.advance(sessionID: id)
        let mk2 = aToB.advance(sessionID: id)
        #expect(mk1 != mk2)
        #expect(mk1.count == 32)
    }

    @Test("advance — o ck muda")
    func advanceChangesCK() {
        var rng = SplitMix64(state: 0xC412)
        let ss = rand(32, using: &rng)
        var aToB = SessionRoot.begin(sharedSecret: ss).aToB
        let id = aToB.sessionID
        let ckBefore = aToB.ck
        _ = aToB.advance(sessionID: id)
        #expect(aToB.ck != ckBefore)
    }

    // ===== begin e step (§19.16.1): uma cadeia por passo, direção pela paridade, LK do rk anterior =====

    @Test("begin — rodada 0: só a cadeia A→B, contador 0, com o id da sessão e o CK tirado do ss₀")
    func begin() {
        var rng = SplitMix64(state: 0xC413)
        let ss = rand(32, using: &rng)
        let (root, aToB) = SessionRoot.begin(sharedSecret: ss)
        #expect(root.round == 0)
        #expect(aToB.direction == .aToB && aToB.round == 0 && aToB.counter == 0)
        #expect(aToB.sessionID == SessionDerivation.sessionID(ss: ss) && root.sessionID == aToB.sessionID)
        #expect(aToB.ck == SessionDerivation.initialChainKey(ss: ss))
    }

    @Test("step — a direção alterna pela paridade (1 B→A, 2 A→B, 3 B→A), a rodada sobe, o contador zera e o rk muda")
    func stepAlternatesDirection() {
        var rng = SplitMix64(state: 0xC414)
        var root = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).root
        var directions: [Direction] = []
        var rounds: [UInt32] = []
        for _ in 0..<3 {
            let rkBefore = root.rk
            let chain = root.step(sharedSecret: rand(32, using: &rng)).chain
            directions.append(chain.direction)
            rounds.append(chain.round)
            #expect(chain.counter == 0 && root.round == chain.round)
            #expect(root.rk != rkBefore)
        }
        #expect(directions == [.bToA, .aToB, .bToA])
        #expect(rounds == [1, 2, 3])
    }

    @Test("step — a LK devolvida é a do rk ANTERIOR ao passo (a de nextRoundLabelKey antes dele), e o CK sai do material do passo")
    func stepLabelKeyFromPreviousRoot() {
        var rng = SplitMix64(state: 0xC415)
        var root = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).root
        let rkBefore = root.rk
        let expected = root.nextRoundLabelKey()
        let ss = rand(32, using: &rng)
        let (chain, labelKey) = root.step(sharedSecret: ss)
        #expect(labelKey == expected)
        #expect(labelKey == SessionDerivation.roundLabelKey(rk: rkBefore))
        #expect(labelKey != SessionDerivation.roundLabelKey(rk: root.rk))
        #expect(chain.ck == SessionDerivation.step(rk: rkBefore, ss: ss, direction: .bToA).ck)
    }

    @Test("scrub — zera a MEMÓRIA FÍSICA do ck (ponteiro capturado antes, relido depois; buffer vivo)")
    func scrubZerosPhysicalCK() {
        var rng = SplitMix64(state: 0xC418)
        var chain = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).aToB
        let addr = chain.ck.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        let p = UnsafeRawPointer(bitPattern: addr)!
        #expect((0..<32).contains { p.load(fromByteOffset: $0, as: UInt8.self) != 0 })
        chain.scrub()
        let addrAfter = chain.ck.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(addrAfter == addr, "scrub trocou o buffer em vez de zerar in-place")
        #expect((0..<32).allSatisfy { p.load(fromByteOffset: $0, as: UInt8.self) == 0 }, "ck não zerado in-place")
        withExtendedLifetime(chain) {}
    }

    @Test("scrub — zera a MEMÓRIA FÍSICA do rk (ponteiro capturado antes, relido depois; buffer vivo)")
    func rootScrubZerosPhysicalRK() {
        var rng = SplitMix64(state: 0xC419)
        var root = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).root
        let addr = root.rk.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        let p = UnsafeRawPointer(bitPattern: addr)!
        #expect((0..<32).contains { p.load(fromByteOffset: $0, as: UInt8.self) != 0 })
        root.scrub()
        let addrAfter = root.rk.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(addrAfter == addr, "scrub trocou o buffer em vez de zerar in-place")
        #expect((0..<32).allSatisfy { p.load(fromByteOffset: $0, as: UInt8.self) == 0 }, "rk não zerado in-place")
        withExtendedLifetime(root) {}
    }

    @Test("advance — zera IN-PLACE o CK anterior antes de trocá-lo (o ck mora num buffer do teste, vivo depois do avanço; §19.5b-9; G4 r33, K-diff-3)")
    func advanceScrubsPreviousCK() {
        var rng = SplitMix64(state: 0xC41B)
        let begun = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).aToB
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        begun.ck.withUnsafeBytes { buffer.copyMemory(from: $0) }
        var chain = SessionChain(direction: begun.direction, round: begun.round,
                                 ck: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                                 counter: 0, sessionID: begun.sessionID)
        #expect(buffer.contains { $0 != 0 })
        _ = chain.advance(sessionID: begun.sessionID)
        #expect(buffer.allSatisfy { $0 == 0 }, "o CK anterior sobreviveu ao avanço no buffer em que morava")
    }

    @Test("step — zera IN-PLACE o RK anterior antes de trocá-lo (o rk mora num buffer do teste, vivo depois do passo; §19.16.1)")
    func stepScrubsPreviousRK() {
        var rng = SplitMix64(state: 0xC41A)
        let begun = SessionRoot.begin(sharedSecret: rand(32, using: &rng)).root
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        defer { buffer.deallocate() }
        begun.rk.withUnsafeBytes { buffer.copyMemory(from: $0) }
        var root = SessionRoot(rk: Data(bytesNoCopy: buffer.baseAddress!, count: 32, deallocator: .none),
                               sessionID: begun.sessionID, round: 0)
        #expect(buffer.contains { $0 != 0 })
        _ = root.step(sharedSecret: rand(32, using: &rng))
        #expect(buffer.allSatisfy { $0 == 0 }, "o RK anterior sobreviveu ao passo no buffer em que morava")
    }
}
