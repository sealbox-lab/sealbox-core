@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// PRNG seeded (SplitMix64) — fuzz **determinístico/reproduzível**, requisito de um gate de merge
/// (uma falha tem de ser re-executável, não some no próximo run). Compartilhado pelos fuzzers do kit
/// (`CanonicalBundleSerializer` §8, `SBX1Codec` §7).
@_spi(TestSupport) public struct SplitMix64: RandomNumberGenerator {
    @_spi(TestSupport) public var state: UInt64

    // Espelho do memberwise sintetizado (reempacotamento §7.3).
    @_spi(TestSupport) public init(state: UInt64) { self.state = state }
    @_spi(TestSupport) public mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
