import Testing
import Foundation
import LocalAuthentication

/// §55.9, G55-0 — a sonda de runner que a §55 pede ANTES do 1º RED: o produto passa a chamar `X.invalidate()` no `LAContext` que o teste devolve (MS:67, requisito 1; o envio, o ligar e o manual
/// invalidam o contexto que criaram), e os tokens dos testes são `LAContext()` só ALOCADOS. A flake de 31/10 foi do SETTER e do GETTER do `interactionNotAllowed` (um `dispatch_sync` no `LAClient`: com
/// as threads do pool do teste todas nele a fila do LocalAuthentication fica sem thread), e `invalidate()` num contexto intocado NÃO foi verificado no runner. Esta sonda
/// o mede: 100 × (`LAContext()` + `invalidate()`) em paralelo, dentro de uma suíte que roda junto com as outras do kit. Passa se terminar; se travar, a sessão decide um `invalidate` injetável (a
/// spec não desenha em volta antes). NUNCA toca o setter nem o getter.
@Suite("G55-0 — invalidate() de LAContext intocado, em paralelo, no runner (§55.9)")
struct LAContextInvalidateProbeTests {

    @Test("G55-0 — 100 × (LAContext() + invalidate()) em paralelo terminam (nenhuma trava na fila do LocalAuthentication)")
    func invalidatingUntouchedContextsInParallelDoesNotHang() {
        let group = DispatchGroup()
        for _ in 0..<100 {
            group.enter()
            DispatchQueue.global().async {
                let context = LAContext()
                context.invalidate()
                group.leave()
            }
        }
        #expect(group.wait(timeout: .now() + 120) == .success, "o invalidate() de um contexto intocado travou no runner: a spec pede um invalidate injetável")
    }
}
