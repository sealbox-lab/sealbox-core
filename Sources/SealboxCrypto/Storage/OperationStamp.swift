import Darwin
import os

/// Carimbo de operação por thread do SO (`SPEC-ESCRITOR-EM-VOO-3011-v4.1.md` §C.1, TASK-35):
/// numera o instante em que a operação entrou no kit para que `WriteFence` recuse gravações
/// começadas antes de uma destruição local.
///
/// Usa uma chave POSIX `pthread_key_t` criada uma única vez (sem destrutor; o tempo de vida é
/// governado pelo `defer` de `enter`/`leave`/`resuming`/`isolated` via `Unmanaged.passUnretained`),
/// estritamente presa à thread do SO (sem herança em `Task` filha) e sem alocação por consulta.
@_spi(SealboxInternal) public final class OperationStamp: Sendable {
    private static let clock = OSAllocatedUnfairLock<UInt64>(initialState: 0)

    private static let threadKey: pthread_key_t = {
        var key: pthread_key_t = 0
        let rc = pthread_key_create(&key, nil)
        precondition(rc == 0, "pthread_key_create falhou")
        return key
    }()

    private let state: OSAllocatedUnfairLock<UInt64>

    @_spi(SealboxInternal) public var number: UInt64 {
        state.withLock { $0 }
    }

    /// Atualiza o número deste objeto (usado exclusivamente por `WriteFence.readmit`, §C.1/§D.2).
    func updateNumber(_ newNumber: UInt64) {
        state.withLock { $0 = newNumber }
    }

    @_spi(SealboxInternal) public init(number: UInt64) {
        self.state = OSAllocatedUnfairLock(initialState: number)
    }

    /// Soma 1 ao relógio do processo e devolve o valor já somado (§C.1). Só `WriteFence.reopen()` o chama.
    @_spi(SealboxInternal) public static func tick() -> UInt64 {
        clock.withLock { value in
            value &+= 1
            return value
        }
    }

    /// Lê o relógio do processo sem somar 1 (§C.1).
    @_spi(SealboxInternal) public static func capture() -> UInt64 {
        clock.withLock { $0 }
    }

    /// Cria um novo objeto de carimbo com o valor atual do relógio do processo (`capture()`).
    @_spi(SealboxInternal) public static func captured() -> OperationStamp {
        OperationStamp(number: capture())
    }

    /// O carimbo atual da thread do SO, ou `nil` (§C.1).
    @_spi(SealboxInternal) public static var current: OperationStamp? {
        guard let raw = pthread_getspecific(threadKey) else { return nil }
        return Unmanaged<OperationStamp>.fromOpaque(raw).takeUnretainedValue()
    }

    /// Token de escopo para `StackScrub.run` usar `enter()` + `defer { leave(token) }` sem closure extra (§C.2).
    @_spi(SealboxInternal) public struct Token {
        fileprivate let installed: OperationStamp?
    }

    /// Usa o carimbo que a thread já tem; se não houver, cria um com `capture()` e o instala na thread (§C.1).
    @_spi(SealboxInternal) public static func enter() -> Token {
        if pthread_getspecific(threadKey) != nil {
            return Token(installed: nil)
        }
        let stamp = OperationStamp(number: capture())
        pthread_setspecific(threadKey, Unmanaged.passUnretained(stamp).toOpaque())
        return Token(installed: stamp)
    }

    /// Remove o carimbo instalado por `enter()` e estende o tempo de vida do objeto até depois do `pthread_setspecific`.
    @_spi(SealboxInternal) public static func leave(_ token: Token) {
        guard let stamp = token.installed else { return }
        pthread_setspecific(threadKey, nil)
        withExtendedLifetime(stamp) {}
    }

    /// Usa o carimbo dado na thread atual (ou `nil`) e restaura o anterior na saída (§C.1).
    @_spi(SealboxInternal) public static func resuming<T, E: Error>(_ stamp: OperationStamp?, _ body: () throws(E) -> T) throws(E) -> T {
        let previous = pthread_getspecific(threadKey)
        pthread_setspecific(threadKey, stamp.map { Unmanaged.passUnretained($0).toOpaque() })
        defer {
            pthread_setspecific(threadKey, previous)
            withExtendedLifetime(stamp) {}
        }
        return try body()
    }

    /// Usa um objeto novo na thread atual (com `capture()` se `fresh`, ou com o número do anterior) e restaura o anterior na saída (§C.1/§D.2).
    @_spi(SealboxInternal) public static func isolated<T, E: Error>(fresh: Bool, _ body: () throws(E) -> T) throws(E) -> T {
        let previous = pthread_getspecific(threadKey)
        let num: UInt64
        if fresh {
            num = capture()
        } else if let previous {
            num = Unmanaged<OperationStamp>.fromOpaque(previous).takeUnretainedValue().number
        } else {
            num = capture()
        }
        let stamp = OperationStamp(number: num)
        pthread_setspecific(threadKey, Unmanaged.passUnretained(stamp).toOpaque())
        defer {
            pthread_setspecific(threadKey, previous)
            withExtendedLifetime(stamp) {}
        }
        return try body()
    }
}
