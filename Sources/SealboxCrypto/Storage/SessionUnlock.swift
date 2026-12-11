import CryptoKit
import Foundation
import os
import Security

/// A chave-mestra de SESSÃO — UM item Keychain `.biometryCurrentSet`. 1 biometria/sessão a libera
/// (avaliada DENTRO do SEP) e ela DESEMBRULHA as chaves de DADOS de baixo valor (a metadataKey do
/// grafo §11 e a draftKey §12.7), via os `SessionKeyProvider` que a compartilham — por isso 1 toque
/// abre contatos E drafts. **Não toca** cofres, compartilhadas nem a identidade: esses têm
/// `.biometryCurrentSet` próprio e re-pedem biometria a cada uso (`modelo-de-seguranca` §13: o gate
/// é a chave no SEP, não um booleano `evaluatePolicy` — não há "autenticação" capturável p/ replay).
/// Cacheada em `SymmetricKey` 1×/sessão (Camada 1, ver `SecureText`); `Sealbox.lockSession()` chama
/// `lock()` no background, e a re-leitura seguinte re-pede biometria.
@_spi(SealboxInternal) public final class SessionUnlock {
    @_spi(SealboxInternal) public enum Failure: Error, Equatable {
        case keychainFailed(OSStatus)   // status inesperado do SecItem* (verbatim p/ diagnóstico)
        case corruptedKey               // item presente mas ≠ 32B, ou o desembrulho falhou (tamper/chave errada)
        case lockBusy                   // o gancho recusou a abertura: o passo de destruição achou em conflito o lock do App Group (G) ou o dos rascunhos (D) (T70)
        case sessionKeyLost             // TASK-139: a leitura e a consulta quieta dizem ausente, e há embrulho dela de pé; nada se cunha (passageiro até a medida, §7 da spec)
    }

    /// Mesmo service da família de sessão (a SUK e as chaves embrulhadas convivem; o wipe varre tudo).
    @_spi(SealboxInternal) public static let service = "io.sealbox.session.v1"
    private static let account = "session.unlock"

    private let itemStore: any KeychainItemStore
    private let cache = SessionKeyCache()   // lido e trancado de threads diferentes (§13): sob lock, e a tranca pega
    /// RED3-01: o export do `AutoBackupService` roda sob `withNoInteractiveFetchWhenLocked` para nunca disparar Face ID da SUK nem aquecer
    /// `cache` por cima da parede de bloqueio após `lockSession()`. O estado de sessão trancada vive sob `OSAllocatedUnfairLock` (sem `.lock()`,
    /// preservando a regra `AT111-01` do `verify callsites`); nasce `false` para não afetar processos frios sem `lockSession()` prévio.
    @TaskLocal private static var forbidInteractiveWhenLocked = false
    /// RED3-01 residual: guarda de sessão aberta vinculada ao escopo do export automático (`withSessionLockGuard`),
    /// consultada por `BackupService.createAutoBackupGuarded` imediatamente antes de `AuthContextScope.run` (`kV2Account`).
    @TaskLocal private static var sessionLockedCheck: (@Sendable () -> Bool)? = nil
    private struct SessionLockState {
        var locked = false
        var generation: UInt64 = 0
    }
    private let sessionLockState = OSAllocatedUnfairLock(initialState: SessionLockState())
    /// §22.2 — o passo de destruição sem SUK (§22.1): roda no cache-miss, ANTES do `copyMatching` — o único instante em que o
    /// Sealbox pede a biometria da SUK. Obrigatório (sem valor-padrão): nenhuma porta nasce sem decidir o gancho (P8). O passo
    /// não chama a SUK, então não há recursão. Pode RECUSAR a busca: o que ele lança sai do `key()` antes do `copyMatching` (§36: de dentro de uma seção, o status da sessão trancada; T70: o passo que não obteve o lock, `lockBusy`).
    private let beforeFetch: () throws -> Void
    /// TASK-139 (`spec-t139-chave-de-sessao-sem-orfaos.md` v1.1, §2) — o censo dos embrulhos da SUK: verdadeiro se o serviço ainda guarda algum
    /// (`SessionKeyProvider.hasSessionWrapped(in:)`). Roda só no ramo «ausente», antes do `add`: a SUK só nasce sobre um serviço sem embrulho dela. Obrigatório
    /// (sem valor-padrão, P8, o molde do `beforeFetch`); o censo que lança sobe como está, e nada se cunha (fail-closed).
    private let dependents: () throws -> Bool

    @_spi(SealboxInternal) public init(itemStore: any KeychainItemStore, beforeFetch: @escaping () throws -> Void, dependents: @escaping () throws -> Bool) {
        self.itemStore = itemStore
        self.beforeFetch = beforeFetch
        self.dependents = dependents
    }

    /// A SUK: 1ª vez da sessão pede biometria (`.biometryCurrentSet`); cacheada. 1ª vez da VIDA:
    /// gera (CryptoKit = CSPRNG do sistema, §14) e persiste com o AC do dono.
    /// @_spi (11/07): o BackupService (Core) embrulha a K cacheada por ela — mesma superfície
    /// interna que o SessionKeyProvider usa dentro do módulo.
    @_spi(SealboxInternal) public func key() throws -> SymmetricKey {
        try key(context: .absent)
    }

    /// TASK-136 (o dono, 18-19/11: UM Face ID ao abrir o arquivo com o app trancado): a mesma busca, com o contexto do ato.
    /// Com o contexto do ato (`AuthContextScope.run`), esta leitura pede o Face ID e avalia o contexto; a privada do modo, lida depois sob o mesmo
    /// contexto, não pede de novo (P-a, `criptografia.md` §55.1). Com o passe ausente (`key()`), o padrão de sempre: o sistema cria um, usa e descarta.
    /// Com o cache quente, o contexto não é usado.
    /// RED3-01: executa `body` impedindo leitura interativa da SUK no Keychain quando a sessão está trancada (`lock()` correu e nenhum
    /// `key()` autenticado reabriu a sessão). Se o cache estiver frio e a sessão trancada, `key(context:)` falha fechado com
    /// `keychainFailed(errSecInteractionNotAllowed)` antes de `beforeFetch()` e `copyMatching`.
    @_spi(SealboxInternal) public static func withNoInteractiveFetchWhenLocked<T>(_ body: () throws -> T) rethrows -> T {
        try $forbidInteractiveWhenLocked.withValue(true, operation: body)
    }

    /// RED3-01 residual: verdadeiro quando há uma guarda de sessão ativa no escopo atual (`withSessionLockGuard`)
    /// indicando que a sessão trancou (ou mudou de geração) — usado antes de ler `backup.cachedkey.v2`.
    @_spi(SealboxInternal) public static var isSessionLocked: Bool {
        sessionLockedCheck?() ?? false
    }

    /// RED3-01 residual: vincula uma guarda de sessão aberta ao escopo do export automático, propagada sincronamente na `exportQueue`.
    @_spi(SealboxInternal) public static func withSessionLockGuard<T>(
        _ isLocked: @escaping @Sendable () -> Bool,
        _ body: () throws -> T
    ) rethrows -> T {
        try $sessionLockedCheck.withValue(isLocked, operation: body)
    }

    @_spi(SealboxInternal) public func key(context: borrowing AuthGrant) throws -> SymmetricKey {
        let (hit, generation) = cache.lookup()
        if let hit { return hit }
        let (sessionLocked, lockGeneration) = sessionLockState.withLock { ($0.locked, $0.generation) }
        if Self.forbidInteractiveWhenLocked, sessionLocked {
            throw Failure.keychainFailed(errSecInteractionNotAllowed)
        }
        try beforeFetch()   // §22.2: nada vencido sobrevive ao cache-miss; §36: dentro de uma seção, a busca é recusada aqui; T70: o passo sem o lock (ocupado) recusa aqui, antes do Face ID
        let (status, result) = itemStore.copyMatching(SecretItemAttributes.query(service: Self.service, account: Self.account), under: context)
        switch status {
        case errSecSuccess:
            guard var data = result.take() else { throw Failure.corruptedKey }
            defer { data.secureScrub() }   // espelho do VaultStore.material (auditoria B2-c)
            guard data.count == 32 else { throw Failure.corruptedKey }   // pós-defer: corrompido morre zerado
            let k = SymmetricKey(data: data); cache.store(k, from: generation)
            sessionLockState.withLock { if $0.generation == lockGeneration { $0.locked = false } }
            return k
        case errSecItemNotFound:
            // TASK-139: com embrulho de pé nada se cunha; a consulta quieta (só o status, sem Face ID) separa a SUK que sumiu (`sessionKeyLost`) da leitura
            // que disse «ausente» com ela no lugar (o ramo (a′): o status da quieta sobe, passageiro, como o duplicado do `add` subia)
            if try dependents() {
                let quiet = itemStore.copyMatchingQuiet(SecretItemAttributes.query(service: Self.service, account: Self.account, returnData: false))
                throw quiet == errSecItemNotFound ? Failure.sessionKeyLost : Failure.keychainFailed(quiet)
            }
            let k = SymmetricKey(size: .bits256)
            var transient = k.withUnsafeBytes { Data($0) }
            defer { transient.secureScrub() }
            let addStatus = itemStore.add(try SecretItemAttributes.add(
                service: Self.service, account: Self.account, data: transient))
            guard addStatus == errSecSuccess else { throw Failure.keychainFailed(addStatus) }
            cache.store(k, from: generation)
            sessionLockState.withLock { if $0.generation == lockGeneration { $0.locked = false } }
            return k
        default:
            throw Failure.keychainFailed(status)
        }
    }

    /// §13: a sessão não sobrevive ao background. Zera o cache da SUK → toda chave de dados que
    /// dela depende re-pede biometria no próximo acesso.
    func lock() {
        sessionLockState.withLock {
            $0.locked = true
            $0.generation &+= 1
        }
        cache.clear()
    }

    /// TASK-129: a SUK está no cache? Só lê o cache: nunca chama `key()` nem o `copyMatching` (o par do `wrapFromCache`, para quem grava no trancar).
    var isCached: Bool { cache.isFilled }

    // MARK: - o EMBRULHO pela SUK (dono único, 11/07 — 2º consumidor: a K do backup)

    /// AES-GCM sob a SUK com AAD = `aad` (anti-swap entre accounts). O blob resultante vive num
    /// item SEM AC próprio (`addWrapped`) — 1 biometria por sessão (a da SUK), nunca por leitura.
    @_spi(SealboxInternal) public func wrap(_ data: Data, aad: String) throws -> Data {
        try wrap(data, aad: aad, using: try key())
    }

    /// O inverso — tamper/SUK trocada/forma inválida = `corruptedKey` (falha fechada).
    @_spi(SealboxInternal) public func unwrap(_ blob: Data, aad: String) throws -> Data {
        try unwrap(blob, aad: aad, using: try key())
    }

    /// §37.2 — o embrulho SÓ com a SUK que já está no cache: nil com o cache frio, e nunca chama `key()` nem o `copyMatching`. O selo
    /// em repouso roda no `lockForIdle`, onde buscar a SUK seria Face ID fora de gesto. Mesmo formato do `wrap` (AES-GCM sob a SUK, AAD
    /// = `aad`), então o `unwrap` abre o que ele embrulha.
    @_spi(SealboxInternal) public func wrapFromCache(_ data: Data, aad: String) throws -> Data? {
        guard let suk = cache.lookup().key else { return nil }
        return try wrap(data, aad: aad, using: suk)
    }

    /// O par de leitura: nil SÓ com o cache frio (o `didEnterBackground` que chega dentro do Face ID zera o cache antes do abrir,
    /// o registro da corrida em `key()`); o embrulho que não confere continua `corruptedKey` — nil não o esconde.
    @_spi(SealboxInternal) public func unwrapFromCache(_ blob: Data, aad: String) throws -> Data? {
        guard let suk = cache.lookup().key else { return nil }
        return try unwrap(blob, aad: aad, using: suk)
    }

    /// As duas com a SUK que quem chama já abriu: uma leitura pede a SUK uma vez só. Pedir de novo no meio (revisão dos consertos,
    /// 26/09) relia o Keychain depois de um `lock()` concorrente — no aparelho, um Face ID a mais — e repunha a SUK no cache.
    func wrap(_ data: Data, aad: String, using suk: SymmetricKey) throws -> Data {
        let box = try AES.GCM.seal(data, using: suk, authenticating: Data(aad.utf8))
        guard let combined = box.combined else { throw Failure.keychainFailed(errSecParam) }  // nonce 12B → inatingível
        return combined
    }

    func unwrap(_ blob: Data, aad: String, using suk: SymmetricKey) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: blob)
            return try AES.GCM.open(box, using: suk, authenticating: Data(aad.utf8))
        } catch { throw Failure.corruptedKey }
    }
}
