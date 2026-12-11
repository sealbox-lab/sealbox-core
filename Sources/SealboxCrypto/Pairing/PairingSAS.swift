import Foundation

/// A SAS do pareamento remoto (TASK-76, spec v2.6, 76.3.2): `S = R_A ⊕ R_B` (9 bytes) lida como 7 palavras. O XOR é comutativo, então
/// o cálculo não depende do papel (o papel decide só a ORDEM das revelações): nenhuma ordenação por raiz, ao contrário do código de
/// segurança de 26 palavras de antes (que saiu do kit em 13/11, nota da TASK-76 na §49). `S` NÃO é segredo (as duas pessoas o leem em voz alta, ou o texto o carrega cifrado).
@_spi(SealboxInternal) public enum PairingSAS {
    @_spi(SealboxInternal) public enum Failure: Error, Equatable {
        case invalidLength   // `S` ou `R` fora de 9 bytes
    }

    /// `R_A ⊕ R_B`. O `rB` vem de fora (a revelação `0x05` e o registro), então o comprimento é entrada externa: `R` fora de 9 bytes, de
    /// qualquer dos lados, falha fechada com `Failure.invalidLength` (nunca uma SAS truncada pelo `zip`).
    @_spi(SealboxInternal) public static func code(_ rA: Data, _ rB: Data) throws -> Data {
        guard rA.count == PairingSecret.rLength, rB.count == PairingSecret.rLength else { throw Failure.invalidLength }
        return Data(zip(rA, rB).map { $0 ^ $1 })
    }

    /// Os 7 índices de 10 bits: `S` como inteiro de 72 bits big-endian, os 70 bits baixos; `índice_i = (S >> (60 − 10·i)) & 0x3FF`.
    static func indices(_ s: Data) throws -> [Int] {
        guard s.count == PairingSecret.rLength else { throw Failure.invalidLength }
        let value = s.reduce(UInt128(0)) { ($0 << 8) | UInt128($1) }
        return (0..<7).map { Int((value >> UInt128(60 - 10 * $0)) & 0x3FF) }
    }

    /// As 7 palavras de `S` na lista vendida de 1024 (`SecurityCode.wordlist()`, o mesmo load com o digest pinado).
    @_spi(SealboxInternal) public static func words(_ s: Data) throws -> [String] {
        try words(s, list: try SecurityCode.wordlist())
    }

    /// A lista entra por parâmetro para o teste da falha fechada (o molde do `SecurityCode.wordlist(from:)`).
    static func words(_ s: Data, list: [String]?) throws -> [String] {
        let list = try SecurityCode.wordlist(from: list)
        return try indices(s).map { list[$0] }
    }
}
