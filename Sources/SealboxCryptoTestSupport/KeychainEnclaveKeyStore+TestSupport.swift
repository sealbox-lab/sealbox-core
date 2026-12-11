@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

extension KeychainEnclaveKeyStore {
    /// A forma sem as raízes da limpeza dos órfãos (§28.1c), só para os testes que montam o keystore à mão: a limpeza vazia
    /// (`OrphanedGroupFiles.none`), que não apaga nada. Nenhum alvo de produção linka este suporte, então esquecer as raízes na
    /// produção não compila (medido, 28.13 M-G). Os testes da limpeza passam a de verdade, ou usam a fábrica efêmera, que a monta
    /// pelo `SealboxGraph`, a fiação de produção.
    @_spi(TestSupport) public init(itemStore: any KeychainItemStore, keyFactory: any OperationKeyMaterialFactory,
                                   lock: any AppGroupLock, certEpoch: UInt32, notAfter: UInt64) {
        self.init(itemStore: itemStore, keyFactory: keyFactory, lock: lock, orphans: .none, certEpoch: certEpoch, notAfter: notAfter)
    }
}
