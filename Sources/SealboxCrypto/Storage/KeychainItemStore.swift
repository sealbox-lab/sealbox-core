import Foundation
import Security

/// Boundary 1:1 sobre o `SecItem*` — TRADUÇÃO SEM LÓGICA (condição cravada 10/06): toda a
/// montagem de query/atributos/AC vive no `KeychainEnclaveKeyStore` (testável com o dublê em
/// memória); este boundary só executa as 4 chamadas, mais a consulta de existência quieta (§55.4.1). Assim o
/// não-testável-em-sim fica mínimo e mecânico (probe F3.0: o runner de teste SPM não tem entitlement — SecItem* = -34018).
@_spi(TestSupport) public protocol KeychainItemStore {
    func add(_ attributes: [String: Any]) -> OSStatus
    /// TASK-134: o contexto do ato não viaja no dicionário; vem no passe emprestado (`under`), que só o adaptador real lê.
    /// O resultado sai FECHADO (`KeychainResult`): o valor só pelo `take()`, os atributos só sem o valor (G4, rodada 17, achado 5).
    func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult)
    /// §55.4.1 — a EXISTÊNCIA de um item (a K do backup automático, que mora num item com controle de acesso), sem Face ID: só o status, e sem nenhum contexto do chamador. O adaptador real
    /// cria o `LAContext` que não permite interação e o invalida (a consulta de atributos de item com controle de acesso pede Face ID, A8 c1; com este contexto devolve -25300 se ausente e
    /// -25308 se presente, sem pedir, T22 M3). Sem valor-padrão: cada conformador decide, e o compilador lista os que faltam (P8).
    func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus
    func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
}
