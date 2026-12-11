import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// As leituras do estado da sessão que SÓ os testes pedem (a produção lê a tabela e os grupos pelos donos deles).
extension SessionState {
    /// As chaves registradas de um modo (§19.18.4), para o teste conferir o que a fachada registrou.
    @_spi(TestSupport) public func registeredKeys(mode: CryptoMode) -> [Data] { table.keys(of: mode) }

    /// Reserva (§19.2/§19.14): aberturas minhas ainda não usadas pelo contato, por modo.
    @_spi(TestSupport) public func unusedOpenings(for contact: UUID) -> [UInt8: Int] {
        openingCounts(groups.filter { $0.pairedContact == contact })
    }

    /// As aberturas ainda não usadas do grupo de id dado, por modo, pareado ou não (§62.5): `[:]` se o estado não tem o grupo.
    @_spi(TestSupport) public func openings(ofGroup id: Data) -> [UInt8: Int] {
        openingCounts(groups.filter { $0.id == id })
    }
}

/// A parte dos convites (§62.5), lida pelos testes: o KitCore nunca vê um grupo.
extension SessionInvitesPart {
    /// Os ids dos grupos da parte, na ordem.
    @_spi(TestSupport) public var ids: [Data] { groups.map(\.id) }

    /// As aberturas ainda não usadas do grupo de id dado, por modo, como no `SessionState`: o Q3 lê o mesmo grupo na parte, antes do
    /// INÍCIO, e no `load()`, depois.
    @_spi(TestSupport) public func openings(ofGroup id: Data) -> [UInt8: Int] {
        openingCounts(groups.filter { $0.id == id })
    }
}

/// A contagem de aberturas por modo dos grupos dados.
private func openingCounts(_ groups: [IssuedInviteGroup]) -> [UInt8: Int] {
    var count: [UInt8: Int] = [:]
    for g in groups {
        for o in g.openings { count[o.key.modeTag, default: 0] += 1 }
    }
    return count
}
