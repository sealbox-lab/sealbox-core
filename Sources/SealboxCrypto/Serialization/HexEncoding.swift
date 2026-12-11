import Foundation

/// hex minúsculo — dono único extraído na varredura DRY do GATE F4.9 (2º consumidor:
/// VendoredWordlist [digest p/ comparação de SHA pinado] + KeychainVaultStore [keyId → account]).
extension Data {
    @_spi(SealboxInternal) public func hexEncodedString() -> String {
        map { String(format: "%02x", $0) }.joined()
    }
}
