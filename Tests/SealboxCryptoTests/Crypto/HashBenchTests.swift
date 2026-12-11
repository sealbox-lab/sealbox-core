import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @testable import SealboxCrypto

/// A MEDIÇÃO que decide o custo de trocar SHA-2 por Keccak nas derivações que são escolha nossa (`decisoes/agilidade-do-hash.md`
/// §8): o SHA-256 tem instrução dedicada no silício da Apple e o SHA-3 não, então a diferença precisa sair do APARELHO e não de
/// estimativa. Mede o que o Sealbox de fato faz: a derivação de uma chave de mensagem (32 B de saída) e um hash de corpo
/// pequeno, nos dois algoritmos, no mesmo laço.
///
/// É SONDA: o resultado sai pela mensagem de um `#expect` que falha de propósito (o padrão da casa — zero logs). Fica
/// DESABILITADA no dia a dia; ligar só para medir.
///
/// **Medido em 21/09/2026, nativo em arm64 (Apple Silicon, com as instruções de aceleração de SHA-2 ativas — o simulador NÃO
/// as expõe e mediu errado):** derivar chave de mensagem 4,34 µs (SHA-256) contra 5,11 µs (SHA-3); avanço de cadeia 1,14 contra
/// 1,59; hash de 300 B 0,25 contra 0,51; hash de 64 KB 18,9 contra 59,2. Ou seja: **menos de 1 µs a mais por mensagem** no que
/// o produto faz de fato, e 3x só no volume grande, que aqui existe uma vez por sessão (verificação das listas embutidas).
@Suite("Hash — o custo real de SHA-256 × SHA-3 no aparelho (sonda)")
struct HashBenchTests {
    private func medir(_ nome: String, repeticoes: Int, _ corpo: () -> Void) -> String {
        corpo()   // aquece (primeira chamada paga alocação e página)
        let inicio = DispatchTime.now().uptimeNanoseconds
        for _ in 0..<repeticoes { corpo() }
        let fim = DispatchTime.now().uptimeNanoseconds
        let porOperacao = Double(fim - inicio) / Double(repeticoes) / 1000.0
        return String(format: "%@: %.2f µs por operação", nome, porOperacao)
    }

    @Test("SONDA — derivação de chave e hash de corpo: SHA-256 contra SHA-3, no mesmo laço", .disabled("sonda de medição: ligar só para medir — o resultado de 21/09 está no comentário do tipo e em decisoes/agilidade-do-hash.md §9"))
    func custoDeTrocarOHash() {
        let segredo = SymmetricKey(data: Data(repeating: 0x5A, count: 32))
        let info = Data("Sealbox v1 message key".utf8)
        let corpo = Data(repeating: 0x42, count: 300)     // uma mensagem curta, o caso comum
        let corpoGrande = Data(repeating: 0x42, count: 64 * 1024)
        let n = 2_000

        var linhas: [String] = []
        linhas.append(medir("HKDF-SHA256 (chave de mensagem, 32 B)", repeticoes: n) {
            _ = HKDF<SHA256>.deriveKey(inputKeyMaterial: segredo, info: info, outputByteCount: 32)
        })
        linhas.append(medir("HKDF-SHA3_256 (chave de mensagem, 32 B)", repeticoes: n) {
            _ = HKDF<SHA3_256>.deriveKey(inputKeyMaterial: segredo, info: info, outputByteCount: 32)
        })
        linhas.append(medir("SHA256 de 300 B", repeticoes: n) { _ = SHA256.hash(data: corpo) })
        linhas.append(medir("SHA3_256 de 300 B", repeticoes: n) { _ = SHA3_256.hash(data: corpo) })
        linhas.append(medir("SHA256 de 64 KB", repeticoes: 200) { _ = SHA256.hash(data: corpoGrande) })
        linhas.append(medir("SHA3_256 de 64 KB", repeticoes: 200) { _ = SHA3_256.hash(data: corpoGrande) })
        #expect(Bool(false), Comment(rawValue: linhas.joined(separator: "\n")))
    }
}
