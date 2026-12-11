import Foundation

/// O relógio da morte (G4, etapa 4.1): conta toda CHAMADA de mutação que chega a uma porta mortal (o Keychain, o sistema de arquivos),
/// olhe ou não o efeito (um `add` duplicado conta, um `delete` do ausente conta), e marca o processo como morto no tick `deathAt`: a
/// chamada `deathAt` e todas depois dela NÃO se aplicam. O tick e a aplicação rodam sob o MESMO lock — nenhuma outra thread entra
/// entre o tick e o efeito. `deathAt` nulo = o processo não morre (o controle: o relógio só registra). O registro (`ticks`) guarda toda
/// chamada, também as de depois da morte, com `applied`: a varredura compara o prefixo dele com o do controle.
@_spi(TestSupport) public final class DeathClock: @unchecked Sendable {
    /// O que uma porta mortal lança (arquivo) depois da morte. O Keychain devolve `errSecIO`.
    @_spi(TestSupport) public struct ProcessDied: Error, Equatable {
        public init() {}
    }

    /// Uma chamada de mutação: o número (a partir de 1), a porta, a chamada, o nome cru (serviço/conta ou arquivo) e se foi aplicada.
    @_spi(TestSupport) public struct Tick: Equatable, Sendable {
        public let n: Int
        public let port: String
        public let call: String
        public let name: String
        public let applied: Bool
    }

    private let lock = NSLock()
    private var deathAt: Int?
    private var count = 0
    private var died: Int?
    private var recorded: [Tick] = []

    /// O gancho (G4 §4.3): `quando` decide se dispara, `rodar` roda FORA do lock. Armado = ambos
    /// definidos; o disparo desarma (ambos nil).
    private var ganchoQuando: ((_ porta: String, _ chamada: String, _ nome: String) -> Bool)?
    private var ganchoRodar: (() -> Void)?
    /// Sube a cada disparo.
    public var ganchoDisparou: Int = 0

    public init(deathAt: Int? = nil) { self.deathAt = deathAt }

    /// O processo morreu (a chamada `deathAt` já chegou).
    public var isDead: Bool { lock.withLock { died != nil } }
    /// O número da chamada em que o relógio marcou a morte; nulo enquanto vive.
    public var diedAt: Int? { lock.withLock { died } }
    /// Quantas chamadas de mutação chegaram às portas, as de depois da morte também.
    public var callCount: Int { lock.withLock { count } }
    public var ticks: [Tick] { lock.withLock { recorded } }

    /// A mutação: conta, decide e aplica sob o mesmo lock. Vivo, roda `apply`; morto (ou morrendo
    /// neste tick), roda `dead` e o efeito não existe. `apply` e `dead` não podem chamar outra
    /// porta deste relógio (o lock não é reentrante).
    ///
    /// ANTES do lock, dispara o gancho: se armado e `quando(port, call, name)` for verdadeiro, o
    /// gancho se DESARMA e roda `rodar()` FORA do lock — as mutações que `rodar` faz passam por
    /// `mutate` normalmente (contam e aplicam, e NÃO re-disparam, pois o gancho já se desarmou).
    /// Só depois disso o `mutate` do dia anda.
    public func mutate<T>(port: String, call: String, name: String, apply: () throws -> T, dead: () throws -> T) rethrows -> T {
        if let quando = ganchoQuando, quando(port, call, name) {
            ganchoQuando = nil
            if let rodar = ganchoRodar {
                ganchoRodar = nil
                ganchoDisparou += 1
                rodar()
            }
        }
        lock.lock()
        defer { lock.unlock() }
        count += 1
        if died == nil, let deathAt, count >= deathAt { died = count }
        let applies = died == nil
        recorded.append(Tick(n: count, port: port, call: call, name: name, applied: applies))
        return applies ? try apply() : try dead()
    }

    /// Arma a morte: `morteNoProximo == true` faz a PRÓXIMA mutação (`count + 1`) ser a que morre
    /// (`deathAt = count + 1`); `false` desarma a morte pendida (`deathAt = nil`).
    public func armar(morteNoProximo: Bool) {
        lock.withLock { deathAt = morteNoProximo ? (count + 1) : nil }
    }

    /// Arma o gancho: `quando` decide se dispara, `rodar` roda FORA do lock (o rodador é a própria
    /// mutação que ele dispara).
    public func armarGancho(quando: @escaping (_ porta: String, _ chamada: String, _ nome: String) -> Bool,
                            rodar: @escaping () -> Void) {
        ganchoQuando = quando
        ganchoRodar = rodar
    }
}
