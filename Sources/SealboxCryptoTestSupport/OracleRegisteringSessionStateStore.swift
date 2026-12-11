import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O store do estado de sessão que repassa tudo a outro e, em cada `save(_:)`, registra no oráculo de memória (`ProcessMemoryOracle`)
/// os segredos PERSISTIDOS do estado — no instante em que chegam, como o `InMemoryKeychainItemStore` faz com os itens do Keychain
/// (G4, A7): a varredura passa a procurar o `rk`, o `ck` das duas cadeias, as `LK`, as `MK` das skipped keys, o `dk` e as privadas
/// das aberturas. Sem isso o oráculo só via o texto das mensagens e o que passa pelo Keychain, e uma cópia retida do estado antigo
/// (o `work` das rotinas do `SessionCipher`) sobreviveria a ele.
///
/// Não retém NADA do estado (nem ele, nem um `Data` dele, nem cópia para não repetir: o registro viraria a retenção): cada segredo
/// é copiado direto para a página do oráculo, DENTRO do `fill`, que roda no fio dele — a pilha que a varredura exclui. Só de teste.
@_spi(TestSupport) public final class OracleRegisteringSessionStateStore: SessionStateStoring {
    /// O store real: o teste de controle o lê (`load`) por um caminho que não passa pelo registro.
    public let inner: any SessionStateStoring
    private let oracle: ProcessMemoryOracle

    public init(inner: any SessionStateStoring, oracle: ProcessMemoryOracle) {
        self.inner = inner
        self.oracle = oracle
    }

    public func hasPersistedData() -> Bool { inner.hasPersistedData() }
    public func load() throws -> SessionState? { try inner.load() }
    public func save(_ state: SessionState) throws {
        register(state)
        try inner.save(state)
    }
    public func loadInvites() throws -> SessionInvitesPart? { try inner.loadInvites() }
    /// §62.5: as privadas dos convites da parte entram no oráculo como no `save` (o gancho do dublê segue a leitura, P11). Os bytes das sessões
    /// ele não decodifica: os segredos delas já foram registrados pelo `save` que as gravou.
    public func saveInvites(_ part: SessionInvitesPart) throws {
        register(groups: part.groups)
        try inner.saveInvites(part)
    }
    public func wipeAll() throws { try inner.wipeAll() }
    public func withExclusiveLock<T>(_ body: () throws -> T) throws -> T { try inner.withExclusiveLock(body) }
    public func prepareKey() throws { try inner.prepareKey() }
    public func markRestartPending() throws { try inner.markRestartPending() }
    public func clearRestartPending() throws { try inner.clearRestartPending() }
    public func isRestartPending() throws -> Bool { try inner.isRestartPending() }

    // MARK: - O registro

    private func register(groups: [IssuedInviteGroup]) {
        for group in groups {
            for opening in group.openings { addPrivate("session opening", opening.key) }
        }
    }

    private func register(_ state: SessionState) {
        register(groups: state.groups)
        for s in state.sessions {
            addData("session rk", s.root.rk)
            if let send = s.send { addData("session ck send", send.chain.ck) }
            if let recv = s.recv {
                addData("session ck recv", recv.chain.ck)
                if let label = recv.labelKey { addData("session lk recv", label) }
            }
            if let pending = s.pending { addData("session lk pending", pending.labelKey) }
            if let dk = s.dk { addPrivate("session dk", dk) }
            for skipped in s.skipped { addData("session mk skipped", skipped.mk) }
        }
    }

    /// Um segredo em `Data`: pulado se tem menos de 8 bytes (o `add` exige) ou se é todo zero (casaria com a memória inteira).
    private func addData(_ name: String, _ secret: Data) {
        guard secret.count >= 8, secret.contains(where: { $0 != 0 }) else { return }
        oracle.add(name, count: secret.count) { dst in _ = secret.copyBytes(to: dst) }
    }

    /// Uma privada (abertura ou `dk`): sempre 32 B (o codec exige). O `scrubbableSecret()` — a cópia própria, nunca o
    /// `rawRepresentation` que aliasa a chave viva — roda UMA vez, dentro do `fill`, e a cópia é zerada depois de copiada.
    private func addPrivate(_ name: String, _ key: OpeningPrivateKey) {
        oracle.add(name, count: 32) { dst in
            var secret = key.scrubbableSecret()
            defer { secret.secureScrub() }
            precondition(secret.count == 32 && secret.contains(where: { $0 != 0 }), "privada de sessão fora do contrato (32 B, não nula)")
            _ = secret.copyBytes(to: dst)
        }
    }
}
