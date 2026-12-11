import Foundation
import Security
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// O `KeychainResult` (G4, rodada 17, achado 5): o resultado do `copyMatching` sai FECHADO — o valor só pelo `take()`, que o copia e
/// zera o buffer do `CFData` da plataforma; os atributos (de um item ou da lista) só sem o valor, e o valor que viesse junto sai zerado, não entregue. Não há
/// como pegar o `CFTypeRef` cru, então nenhum leitor, em arquivo nenhum, casta o valor para um `Data` que solte o `CFData` sem zerar.
@Suite("KeychainResult — o resultado do Keychain só se abre pelo take() ou pelos atributos sem o valor")
struct KeychainResultTests {
    /// `n` bytes sem nenhum zero.
    private func pattern(_ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 1) | 1 } }

    private func isZeroed(_ cf: CFData) -> Bool {
        guard let src = CFDataGetBytePtr(cf) else { return false }
        return UnsafeBufferPointer(start: src, count: CFDataGetLength(cf)).allSatisfy { $0 == 0 }
    }

    @Test("o valor: o take() devolve a cópia e deixa o buffer da plataforma zerado")
    func takeCopiesAndZeroes() throws {
        let bytes = pattern(64)
        let cf = try #require(CFDataCreate(nil, bytes, bytes.count))
        #expect(KeychainResult(cf).take() == Data(bytes))
        #expect(isZeroed(cf), "o buffer da plataforma ficou com o valor")
    }

    @Test("o take() é de uma vez só: o segundo dá nil, não um valor de zeros (G4, rodada 19, achado 5: o CFData zerado seguia com o comprimento)")
    func takeIsOnce() throws {
        let bytes = pattern(32)
        let cf = try #require(CFDataCreate(nil, bytes, bytes.count))
        let result = KeychainResult(cf)
        #expect(result.take() == Data(bytes))
        #expect(result.take() == nil, "o segundo take() entregou um valor")
    }

    @Test("o take() do que não é valor (atributos, lista, nada) dá nil")
    func takeOfNonValueIsNil() {
        let attributes = [kSecAttrAccount as String: "conta"] as CFDictionary
        #expect(KeychainResult(attributes).take() == nil)
        #expect(KeychainResult([attributes] as CFArray).take() == nil)
        #expect(KeychainResult(nil).take() == nil)
    }

    @Test("os atributos: o de um item só (o dicionário) pelo attributes(), os de muitos (a lista) pelo attributeList(); um formato não sai pelo acessor do outro")
    func attributesOfOneAndMany() throws {
        let created = Date(timeIntervalSince1970: 1_800_000_000)
        let one = [kSecAttrAccount as String: "a", kSecAttrCreationDate as String: created] as CFDictionary
        let single = try #require(KeychainResult(one).attributes())
        #expect(single[kSecAttrAccount as String] as? String == "a")
        #expect(single[kSecAttrCreationDate as String] as? Date == created)
        let list = [one, [kSecAttrAccount as String: "b"] as CFDictionary] as CFArray
        let many = try #require(KeychainResult(list).attributeList())
        #expect(many.compactMap { $0[kSecAttrAccount as String] as? String } == ["a", "b"])
        #expect(KeychainResult(list).attributes() == nil, "a lista saiu como um item")
        #expect(KeychainResult(one).attributeList() == nil, "o item saiu como lista")
    }

    @Test("a recusa zera na hora, com o resultado ainda vivo: todo acessor que não entrega o valor (os atributos de um item ou da lista que o trazem, o take() do que não é o valor) dá nil e deixa o CFData do valor zerado")
    func refusalZeroesNow() throws {
        let opens: [(String, (KeychainResult) -> Bool)] = [
            ("take", { $0.take() == nil }), ("attributes", { $0.attributes() == nil }), ("attributeList", { $0.attributeList() == nil }),
        ]
        for (name, open) in opens {
            for format in 0..<4 where !(name == "take" && format == 0) {   // o take() do valor o entrega (o teste do valor)
                let value = try #require(CFDataCreate(nil, pattern(48), 48))
                let item = [kSecAttrAccount as String: "a", kSecValueData as String: value] as CFDictionary
                let formats: [CFTypeRef] = [value, item, [value] as CFArray, [item] as CFArray]
                let result = KeychainResult(formats[format])
                #expect(open(result), "\(name) entregou o valor do formato \(format)")
                #expect(isZeroed(value), "\(name) recusou o formato \(format) sem zerar o valor")
                withExtendedLifetime(result) {}
            }
        }
    }

    @Test("o valor que o resultado não entrega sai zerado: em todo formato (o valor, o item com o valor, a lista de valores, a lista de itens com o valor), aberto por qualquer acessor ou por nenhum, quando o resultado morre (G4, rodada 18, achado 2)")
    func everyValueZeroedWhenTheResultDies() throws {
        let opens: [(String, (KeychainResult) -> Void)] = [
            ("nenhum", { _ in }), ("take", { _ = $0.take() }),
            ("attributes", { _ = $0.attributes() }), ("attributeList", { _ = $0.attributeList() }),
        ]
        for (name, open) in opens {
            let values = try (0..<4).map { _ in try #require(CFDataCreate(nil, pattern(32), 32)) }
            let item = { (value: CFData) in [kSecAttrAccount as String: "a", kSecValueData as String: value] as CFDictionary }
            let formats: [CFTypeRef] = [values[0], item(values[1]), [values[2]] as CFArray, [item(values[3])] as CFArray]
            for format in formats { open(KeychainResult(format)) }
            for (index, value) in values.enumerated() {
                #expect(isZeroed(value), "o valor do formato \(index) ficou com conteúdo — aberto por: \(name)")
            }
        }
    }

    @Test("os atributos do que não é dicionário (o valor, uma lista com outra coisa, nada): nil")
    func attributesOfNonDictionaryIsNil() throws {
        let value = try #require(CFDataCreate(nil, [1, 2, 3], 3))
        #expect(KeychainResult(value).attributes() == nil && KeychainResult(value).attributeList() == nil)
        #expect(KeychainResult([value] as CFArray).attributeList() == nil, "a lista com outra coisa saiu")
        #expect(KeychainResult(nil).attributes() == nil && KeychainResult(nil).attributeList() == nil)
    }
}
