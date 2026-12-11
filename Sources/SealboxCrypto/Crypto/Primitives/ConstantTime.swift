import Foundation

/// Comparação CONSTANT-TIME (§8.5: segredo/autenticador NUNCA por `==`). XOR-acumula TODOS os
/// bytes, sem early-exit — o tempo não depende de ONDE difere. (CryptoKit não expõe um memcmp
/// seguro público; isto é o fold clássico, utilitário — não é construção criptográfica nova.)
/// Comprimentos diferentes devolvem `false` direto: aqui o comprimento nunca é segredo (commit =
/// 32B fixos de wire público).
public func isConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var acc: UInt8 = 0
    for (x, y) in zip(a, b) { acc |= x ^ y }
    return acc == 0
}
