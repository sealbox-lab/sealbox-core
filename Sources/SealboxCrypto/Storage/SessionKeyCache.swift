import CryptoKit
import Foundation

/// O cache de uma chave de sessão (§13) — a SUK e as chaves de dados que ela desembrulha. É lido por mais de uma thread (a fila do
/// backup exporta; a main e a thread do intent do pânico trancam), então todo acesso é sob lock: sem ele, ler e zerar ao mesmo
/// tempo derrubava o processo (medido em 25/09: `EXC_BAD_ACCESS` num `retain` dentro de `SessionUnlock.key()`).
/// E a tranca pega sempre: a leitura do Keychain que começou antes de um `clear()` não devolve a chave ao cache depois dele — a
/// geração avança a cada `clear()`, e `store(_:from:)` só guarda se ela não mudou. A leitura do Keychain fica FORA do lock: nenhum
/// pedido segura outro durante um Face ID (dois pedidos simultâneos numa abertura fazem o trabalho em dobro, como antes).
final class SessionKeyCache {
    private let lock = NSLock()
    private var key: SymmetricKey?
    private var generation: UInt64 = 0

    #if DEBUG
    /// AT111-01: o evento «uma limpeza terminou», já fora do `lock`, só na tarefa do teste que o liga (as suítes em paralelo não se veem). Ele abre o
    /// intervalo entre as limpezas do trancar sem depender do tempo. Nil fora do teste, e não existe no Release.
    @TaskLocal static var afterClear: (@Sendable () -> Void)?
    #endif

    /// A chave em cache, e a geração em que a leitura começa (para o `store`).
    func lookup() -> (key: SymmetricKey?, generation: UInt64) {
        lock.lock(); defer { lock.unlock() }
        return (key, generation)
    }

    /// Guarda a chave aberta só se ninguém trancou desde o `lookup` daquela leitura.
    func store(_ newKey: SymmetricKey, from readGeneration: UInt64) {
        lock.lock(); defer { lock.unlock() }
        if generation == readGeneration { key = newKey }
    }

    /// Tranca: esvazia o cache e invalida toda leitura em curso.
    func clear() {
        #if DEBUG
        defer { Self.afterClear?() }   // o primeiro `defer` roda por último: depois do `unlock`
        #endif
        lock.lock(); defer { lock.unlock() }
        key = nil
        generation &+= 1
    }

    var isFilled: Bool {
        lock.lock(); defer { lock.unlock() }
        return key != nil
    }
}
