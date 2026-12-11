import Foundation

@_spi(SealboxInternal) public struct SessionStateSection {
    private let store: any SessionStateStoring
    private let clock: @Sendable () -> Date
    private let windowConfig: () -> Data?

    @_spi(SealboxInternal) public init(store: any SessionStateStoring, clock: @escaping @Sendable () -> Date,
                                       windowConfig: @escaping () -> Data?) {
        self.store = store
        self.clock = clock
        self.windowConfig = windowConfig
    }

    /// A seção crítica do estado de sessão (§19.11, §19.12). Aquece a chave FORA do lock — a primeira leitura do processo pede a SUK, e a
    /// cancelada aborta antes —; pega o lock (ocupado ⇒ `sessionBusy`, e nada é lido); carrega, ou começa vazio; expira (§19.14: no
    /// carregamento); roda o corpo; grava se o estado mudou, no sucesso e no erro (a colisão da §19.5b-5 compromete um descarte); roda o
    /// `afterSave`, ainda sob o lock; e zera o carregado e o de trabalho — os dois, porque o que o corpo não tocou é o mesmo buffer nos
    /// dois (COW), e zerar um só deixa o outro vivo.
    /// No núcleo aberto o lock ocupado sobe como `AppGroupLockBusy`; a fachada o mapeia para `sessionBusy`.
    @_spi(SealboxInternal) public func run<T>(_ body: (inout SessionState) throws -> T, afterSave: () throws -> Void = {}) throws -> T {
        try store.prepareKey()
        return try store.withExclusiveLock { try runLocked(body, afterSave: afterSave) }
    }

    /// A seção crítica do `withSessionState`, com o lock já na mão (§51: a remoção de contato a chama depois do veredito, sob o mesmo
    /// lock). O corpo é o de antes, sem mudança: carrega (ou começa vazio), expira, roda o corpo, grava se mudou, roda o `afterSave` e
    /// zera o carregado e o de trabalho.
    @_spi(SealboxInternal) public func runLocked<T>(_ body: (inout SessionState) throws -> T, afterSave: () throws -> Void) throws -> T {
        var loaded = try store.load() ?? SessionState()
        var state = loaded
        defer {
            state.scrub()
            loaded.scrub()
        }
        // §26.1: o mesmo validador do KeyRotation — config ilegível desliga os dois juntos (a regra da §21.5)
        state.expire(now: clock(), sessionTTL: KeyRotation.retentionWindow(from: windowConfig()).map { UInt64($0) * 86_400 })
        let result: T
        do {
            result = try body(&state)
        } catch {
            if state != loaded { try store.save(state) }
            throw error
        }
        if state != loaded { try store.save(state) }
        try afterSave()
        return result
    }
}
