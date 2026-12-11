import Foundation

/// O segredo do compromisso do pareamento remoto (TASK-76, spec v2.6, 76.3.2): `R` (a contribuição à SAS, 70 bits uniformes em 9 bytes
/// big-endian com os 2 bits altos do 1º byte em zero) e `nonce` (16 bytes uniformes, que esconde o compromisso: `R` tem só 70 bits, e
/// sem o `nonce` um hash dele cairia por força bruta em 2^70).
///
/// Mora em UM `Data` de 25 bytes (`R ‖ nonce`), com buffer próprio de heap (> 14 bytes: não é inline) — o idioma de zeragem da casa: o
/// `scrub()` zera o buffer no lugar (`memset_s`), e quem o solta sem zerar deixa o segredo na memória. Sem `Equatable` de propósito: um
/// `==` sobre segredo é o que a regra 6 proíbe.
@_spi(SealboxInternal) public struct PairingSecret: Sendable {
    static let rLength = 9
    static let nonceLength = 16

    /// `R ‖ nonce`, 25 bytes, com `R[0] & 0xC0 == 0` (garantido por todo `init`).
    private(set) var bytes: Data

    private init(owning bytes: Data) {
        self.bytes = bytes
    }

    /// Adota 25 bytes já formados (o vetor do oráculo; o decode do estado, mais adiante). Recusa o que o tipo não pode guardar: outro
    /// comprimento, ou `R` com um dos 2 bits altos ligado (seria uma SAS de mais de 70 bits). Copia para UM buffer próprio
    /// (`Data(scrubbableCopyOf:)`, o contrato de `Data+SecureScrub.swift`): o `scrub()` zera de verdade, mesmo que `bytes` seja uma fatia de
    /// um buffer maior ou aliase outro. O `bytes` do chamador segue dele, e é ele quem o zera.
    init?(bytes: Data) {
        guard bytes.count == Self.rLength + Self.nonceLength, bytes[bytes.startIndex] & 0xC0 == 0 else { return nil }
        self.init(owning: Data(scrubbableCopyOf: bytes))
    }

    /// Adota um buffer de 25 bytes que JÁ é do chamador — o do decode do estado, alocado pelo provedor de buffers do leitor —, SEM copiar: o
    /// `scrub()` zera esse buffer no lugar, e quem o entregou não fica com outra referência. Recusa o mesmo que o `init?(bytes:)`.
    init?(adopting bytes: Data) {
        guard bytes.count == Self.rLength + Self.nonceLength, bytes[bytes.startIndex] & 0xC0 == 0 else { return nil }
        self.init(owning: bytes)
    }

    /// Gera `R` (70 bits) e o `nonce` (128 bits) do CSPRNG; sem entropia nada nasce (`SecureRandomError.entropyUnavailable`).
    @_spi(SealboxInternal) public static func generate(random: SecureRandom = .system) throws -> PairingSecret {
        try generate(random: random, buffers: PlaintextReader.heap)
    }

    /// O mesmo, com o provedor do buffer do segredo (`PlaintextReader.Buffers`, TASK-76, 76.6.5): em produção o heap; num teste, memória dele, para ver se o
    /// `PreparedInvite` o zera. Os bytes do CSPRNG saem zerados daqui: o segredo mora só no buffer do provedor.
    static func generate(random: SecureRandom, buffers: PlaintextReader.Buffers) throws -> PairingSecret {
        var raw = try random.bytes(rLength + nonceLength)
        defer { raw.secureScrub() }
        var owned = PlaintextReader.copy(raw, from: buffers)
        owned[owned.startIndex] &= 0x3F   // 72 → 70 bits: os 2 bits altos de R em zero
        return PairingSecret(owning: owned)
    }

    /// Uma cópia do segredo num buffer PRÓPRIO do provedor: é a que o grupo guarda (o `PreparedInvite` zera a dele, e a do grupo segue íntegra, 76.6.5).
    func copied(from buffers: PlaintextReader.Buffers) -> PairingSecret {
        PairingSecret(owning: PlaintextReader.copy(bytes, from: buffers))
    }

    /// O `R` (9 bytes), uma cópia com buffer próprio: quem a recebe a zera (`secureScrub`) sem tocar o segredo.
    @_spi(SealboxInternal) public var r: Data { Data(scrubbableCopyOf: bytes.prefix(Self.rLength)) }

    /// O `nonce` (16 bytes), uma cópia com buffer próprio, como o `r`.
    @_spi(SealboxInternal) public var nonce: Data { Data(scrubbableCopyOf: bytes.suffix(Self.nonceLength)) }

    /// Zera o segredo no lugar.
    @_spi(SealboxInternal) public mutating func scrub() {
        bytes.secureScrub()
    }
}
