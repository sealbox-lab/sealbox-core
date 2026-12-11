import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// D2.3f — a abertura reposta que chega no corpo de sessão, antes de entrar no grafo do contato.
@Suite("InviteOpening(reposted:) — a abertura reposta do corpo de sessão (§19.3, §19.15, §19.16.11)")
struct RepostedOpeningTests {
    @Test("a reposta de cada modo volta como a pública e a série da privada; de outro modo, curta, ponto de ordem baixa ou ponto inválido ⇒ nil")
    func parse() throws {
        for mode in [CryptoMode.classic, .compact, .quantum] {
            let p = try PendingOpening.make(mode: mode, series: 7)
            #expect(InviteOpening(reposted: p.reposted, mode: mode) == p.inviteOpening)
        }
        let compact = try PendingOpening.make(mode: .compact, series: 3).reposted
        #expect(InviteOpening(reposted: compact, mode: .quantum) == nil)
        #expect(InviteOpening(reposted: Data(compact.prefix(4)), mode: .compact) == nil)
        #expect(InviteOpening(reposted: BE.u32(3) + Data(count: 32), mode: .compact) == nil)
        #expect(InviteOpening(reposted: BE.u32(3) + Data(repeating: 0x07, count: 33), mode: .classic) == nil)
    }
}
