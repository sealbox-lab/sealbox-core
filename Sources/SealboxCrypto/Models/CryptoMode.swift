/// Modo criptográfico de uma mensagem/identidade — seleciona a ciphersuite HPKE e o
/// algoritmo de assinatura de operação (criptografia.md §1). Quantum é o default.
public enum CryptoMode: Sendable, Equatable {
    case quantum
    case classic
    case compact
}

extension CryptoMode {
    /// O byte do modo nos formatos internos (§19.13 convite, §19.14 SBXT, §19.18.2 `idChave`): 0x01 Clássico, 0x02 Compacto,
    /// 0x03 Quantum — o mesmo das chaves KEM no bundle (§8, type_tag 0x01…0x03).
    @_spi(SealboxInternal) public var tag: UInt8 {
        switch self {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
    }
}
