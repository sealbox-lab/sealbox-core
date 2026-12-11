@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import Foundation

/// §22.10b — a forma de teste do `SessionKeyProvider` sem `unlock:` explícito. Desde a §22.2 a `SessionUnlock` exige o gancho
/// `beforeFetch` (P8): em produção, quem monta decide (o grafo passa o passo de destruição sem SUK); aqui, onde o teste não é do
/// gancho, a SUK nasce com `beforeFetch: {}`. Mora só nos alvos de teste e no F2Bench (o que linka `SealboxCryptoTestSupport`);
/// a produção nunca a vê.
/// TASK-119 (a classe do M2l, 28/11): o `account` sem valor fica OMITIDO e vale o padrão do `init` de produção
/// (`SessionKeyProvider.metadataAccountBase`); a cópia `"metadata.key"` aqui deixava aquele padrão sem teste.
extension SessionKeyProvider {
    @_spi(TestSupport) public convenience init(itemStore: any KeychainItemStore, account: String? = nil) {
        let unlock = SessionUnlock(itemStore: itemStore, beforeFetch: {})
        if let account {
            self.init(itemStore: itemStore, unlock: unlock, account: account)
        } else {
            self.init(itemStore: itemStore, unlock: unlock)
        }
    }
}

/// TASK-139 (`spec-t139-chave-de-sessao-sem-orfaos.md` §2 item 4) — a forma de teste da SUK sem `dependents:`: o censo dos embrulhos sobre o próprio
/// `itemStore`, pela mesma função da produção (`SessionKeyProvider.hasSessionWrapped(in:)`). Mora só aqui; a produção decide o censo no grafo.
extension SessionUnlock {
    @_spi(TestSupport) public convenience init(itemStore: any KeychainItemStore, beforeFetch: @escaping () throws -> Void) {
        self.init(itemStore: itemStore, beforeFetch: beforeFetch, dependents: {
            try SessionKeyProvider.hasSessionWrapped(in: [KeychainAttributeStore(store: itemStore)])
        })
    }
}
