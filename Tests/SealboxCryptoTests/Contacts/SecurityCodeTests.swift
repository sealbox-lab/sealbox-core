import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// A lista do código de segurança (§10): a EN-1024 que as 7 palavras do pareamento usam. Artefato vendorizado
/// (a lista grande da EFF filtrada, TASK-80; receita em `verify/internal/securitycode/testdata/receita-en1024`) com SHA3-256
/// do canônico cravado AQUI (o gate de build) e verificado também no load de produção. O algoritmo das 26 palavras saiu (TASK-76 «uma contagem», U2b).
@Suite("SecurityCode — a wordlist vendorizada")
struct SecurityCodeTests {

    @Test("wordlist vendorizada — 1024 palavras, únicas, prefixo-4 único, SHA3-256 do canônico CRAVADO")
    func wordlistIntegrity() throws {
        // wordlist() NÃO lançar já prova o hash-check do LOAD (o kit valida o SHA3-256 do recurso
        // e falha fechado se divergir — SecurityCode.cachedWordlist). O Bundle.module do TESTE é
        // o bundle dos testes (não o do kit), então o cross-check aqui RECONSTRÓI o canônico
        // (1024 linhas + \n, exatamente o que o awk da derivação emite) e o hasheia independente.
        let words = try SecurityCode.wordlist()
        #expect(words.count == 1024)
        #expect(Set(words).count == 1024)
        #expect(Set(words.map { String($0.prefix(4)) }).count == 1024)   // distinção auditiva (§10)
        let canonical = Data((words.joined(separator: "\n") + "\n").utf8)
        let digest = SHA3_256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
        #expect(digest == "95d982d0068a9fcd97b51ed5229070239c63b0c840f37d7124c6a802eeba7360")
    }
}
