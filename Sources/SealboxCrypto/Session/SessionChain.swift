import Foundation

/// Direção da cadeia (§19.5): A é quem **iniciou** — a ordem é fixada pelo início, não pelo papel
/// no momento.
enum Direction: Sendable, Equatable {
    case aToB
    case bToA
}

/// Raiz da sessão 1:1 (§19.16.1). O início dá `RK₀ = HKDF(ss₀, "Sealbox v1 root")` e a única cadeia da rodada 0, A→B,
/// tirada do `ss₀`. Cada passo dá `RKₙ = HKDF(RKₙ₋₁ ‖ ss, "Sealbox v1 root")` e renasce SÓ a cadeia de quem dá o passo
/// (B→A nas rodadas ímpares, A→B nas pares), do mesmo material — nunca do `RK` guardado (F5).
struct SessionRoot: Sendable, Equatable {
    private(set) var rk: Data
    let sessionID: Data
    private(set) var round: UInt32

    /// Zera o `rk` in-place (destruição da sessão, §19.7; o `step` chama antes de substituir).
    /// `rk` é o dono do storage: zerar uma cópia com o original vivo zeraria só a cópia (contrato do
    /// `Data.secureScrub`, medido 14/09).
    mutating func scrub() { rk.secureScrub() }

    /// Reconstrução a partir do estado persistido (§19.14) — o codec é o único chamador.
    init(rk: Data, sessionID: Data, round: UInt32) {
        self.rk = rk
        self.sessionID = sessionID
        self.round = round
    }

    /// Início (§19.16.1): a raiz da rodada 0 e a cadeia A→B, as duas tiradas do `ss₀` (quem chama zera o `ss₀`).
    static func begin(sharedSecret: Data) -> (root: SessionRoot, aToB: SessionChain) {
        let sessionID = SessionDerivation.sessionID(ss: sharedSecret)
        let root = SessionRoot(rk: SessionDerivation.root(ss: sharedSecret), sessionID: sessionID, round: 0)
        let aToB = SessionChain(direction: .aToB, round: 0, ck: SessionDerivation.initialChainKey(ss: sharedSecret),
                                sessionID: sessionID)
        return (root, aToB)
    }

    /// Passo da rodada seguinte (§19.16.1): a direção sai da paridade da rodada nova (ímpar B→A, par A→B) e renasce só a
    /// cadeia dela, contador 0. Devolve também a `LK` da rodada nova, tirada do `rk` anterior antes de ele ser zerado
    /// IN-PLACE pela `scrub()` (§19.5b-9). A cadeia que o passo substitui é zerada por quem a guarda.
    mutating func step(sharedSecret: Data) -> (chain: SessionChain, labelKey: Data) {
        let newRound = round &+ 1
        let direction: Direction = newRound % 2 == 1 ? .bToA : .aToB
        let labelKey = SessionDerivation.roundLabelKey(rk: rk)
        let (newRK, ck) = SessionDerivation.step(rk: rk, ss: sharedSecret, direction: direction)
        scrub()
        rk = newRK
        round = newRound
        return (SessionChain(direction: direction, round: newRound, ck: ck, sessionID: sessionID), labelKey)
    }

    /// A `LK` do próximo passo, tirada do `rk` atual (§19.16.5): quem publica uma `ek` registra com ela a janela do passo
    /// que espera do outro.
    func nextRoundLabelKey() -> Data {
        SessionDerivation.roundLabelKey(rk: rk)
    }
}

/// Cadeia da sessão 1:1 (§19.5). `MKₙ = HKDF(CKₙ, "Sealbox v1 msg" ‖ id_sessão(16) ‖ rodada(4 BE)
/// ‖ contador(4 BE))`; `CKₙ₊₁ = HKDF(CKₙ, "Sealbox v1 chain")`. O contador é **por cadeia**,
/// `UInt32`, começa em 0 na rodada. `advance` devolve a `MK`, avança `CK`, **scruba o CK
/// antigo**; a `MK` devolvida é responsabilidade de quem chama scrubar após uso.
struct SessionChain: Sendable, Equatable {
    let direction: Direction
    let round: UInt32
    private(set) var ck: Data
    private(set) var counter: UInt32
    /// Só carregado e persistido (o codec o grava e o relê): a derivação da `MK` NÃO o usa — o `advance(sessionID:)` deriva do
    /// PARÂMETRO que o chamador passa (o id da sessão que ele tem na mão), nunca deste campo (G4 r24, K1-3).
    let sessionID: Data

    init(direction: Direction, round: UInt32, ck: Data, sessionID: Data = Data()) {
        self.direction = direction
        self.round = round
        self.ck = ck
        self.counter = 0
        self.sessionID = sessionID
    }

    /// Reconstrução a partir do estado persistido (§19.14) — o codec é o único chamador.
    init(direction: Direction, round: UInt32, ck: Data, counter: UInt32, sessionID: Data) {
        self.direction = direction
        self.round = round
        self.ck = ck
        self.counter = counter
        self.sessionID = sessionID
    }

    /// `MKₙ = HKDF(CKₙ, "Sealbox v1 msg" ‖ id_sessão ‖ rodada(4 BE) ‖ contador(4 BE))`; avança
    /// `CK` e zera o CK antigo IN-PLACE pela `scrub()` (§19.5b-9) — `ck` é referência única aqui:
    /// `messageKey(ck:)` e `nextChainKey(ck:)` recebem por valor e não retêm. A `MK` devolvida é
    /// responsabilidade de quem chama zerar após uso.
    mutating func advance(sessionID: Data) -> Data {
        let mk = SessionDerivation.messageKey(ck: ck, sessionID: sessionID, round: round, counter: counter)
        let next = SessionDerivation.nextChainKey(ck: ck)
        scrub()
        ck = next
        counter &+= 1
        return mk
    }

    /// Rótulo do contador **atual** com a chave estática (§19.4, §19.18.3): `HKDF(CK, domínio ‖ contador(4 BE) ‖ idChave(32), 8)`.
    func label(form: SessionForm, keyID: Data) -> Data {
        SessionDerivation.label(ck: ck, counter: counter, form: form, keyID: keyID)
    }

    /// Zera o CK in-place (fim da cadeia: substituída pelo ratchet de rodada, §19.5b-9, ou destruída, §19.7).
    /// O `counter` fica; a cadeia não deriva mais nada. Se houver outra cópia viva da cadeia, o COW
    /// preserva a cópia e zera só a desta — quem guarda cópia zera a sua.
    mutating func scrub() { ck.secureScrub() }
}
