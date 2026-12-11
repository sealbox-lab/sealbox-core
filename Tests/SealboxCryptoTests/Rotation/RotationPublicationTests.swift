import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// §39.0 — o dono da regra "o ponteiro ainda não foi publicado" e do predicado da retida escondida: puras, sem Keychain.
@Suite("RotationPublication — a bandeira e a retida escondida (§39.0)")
struct RotationPublicationTests {
    @Test("unpublishedKeys: só a chave com introdução ESTRITAMENTE acima da época do bundle (a igual está publicada)")
    func unpublishedIsStrictlyAbove() {
        let introduced: [String: UInt32] = ["kemCompact": 3, "signClassic": 2, "kemClassic": 1]
        #expect(RotationPublication.unpublishedKeys(currentIntroducedAt: introduced, certEpoch: 2) == ["kemCompact"])
        #expect(RotationPublication.unpublishedKeys(currentIntroducedAt: introduced, certEpoch: 3).isEmpty)
        #expect(RotationPublication.unpublishedKeys(currentIntroducedAt: introduced, certEpoch: 1) == ["kemCompact", "signClassic"])
        #expect(RotationPublication.unpublishedKeys(currentIntroducedAt: [:], certEpoch: 1).isEmpty)
    }

    @Test("isHidden: a conjunção — a chave na bandeira E a aposentadoria acima da época do bundle; cada lado sozinho não esconde")
    func hiddenNeedsBothSides() {
        let flag: Set<String> = ["kemCompact"]
        #expect(RotationPublication.isHidden(key: .kemCompact, retiredAtEpoch: 3, unpublished: flag, certEpoch: 2))
        #expect(!RotationPublication.isHidden(key: .kemCompact, retiredAtEpoch: 2, unpublished: flag, certEpoch: 2), "sem o lado da época")
        #expect(!RotationPublication.isHidden(key: .kemCompact, retiredAtEpoch: 3, unpublished: [], certEpoch: 2), "sem o lado da bandeira")
        #expect(!RotationPublication.isHidden(key: .kemQuantum, retiredAtEpoch: 3, unpublished: flag, certEpoch: 2), "outra chave")
    }
}
