import Testing
import Foundation
import Security
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F3.3a — o dono único do AC (§7 regra (a), exigência estrutural 10/06). O `SecAccessControl`
/// não expõe getter público de flags/classe → o teste valida pela DESCRIÇÃO CF (medida no sim
/// em 10/06 e cravada; formato mudar = o teste avisa). A garantia principal é POR TIPO (init
/// privado — call-site ad-hoc não compila); este teste cobre o conteúdo das 2 políticas.
@Suite("SealboxAccessControl — dono único do AC (§7 regra (a))")
struct SealboxAccessControlTests {

    /// Medido no sim em 10/06 (runtime 26.5/23F77), verbatim:
    ///   enclaveKey:   <SecAccessControlRef: aku;ock(cbio(pbioc()pbioh()));osgn(cbio(pbioc()pbioh()));odel(true);okd(cbio(pbioc()pbioh()));oa(true)>
    ///   keychainItem: <SecAccessControlRef: aku;od(cbio(pbioc()pbioh()));odel(true);oe(true)>
    /// Tokens: `aku` = WhenUnlockedTHISDEVICEONLY (o default PROIBIDO apareceria como `cku` =
    /// AfterFirstUnlock…); `cbio` = biometryCurrentSet; `osgn`/`okd`/`ock` = operações de CHAVE
    /// (o `.privateKeyUsage`) gateadas por cbio; `od` = leitura de dado gateada (item Keychain).
    /// §28.1a (26/09, medido na descrição CF, M-D): a classe passou a `WhenPasscodeSetThisDeviceOnly`, o token `akpu` — a
    /// classe que a Apple documenta fora de todo backup ("Aren't backed up"); a `aku` vai ao backup preso ao UID e volta no
    /// mesmo aparelho.
    @Test("as 2 políticas carregam a régua: a classe que não vai a backup (akpu, §28) + biometryCurrentSet (cbio)")
    func policies() throws {
        let dEnclave = String(describing: try SealboxAccessControl.enclaveKey().ref)
        let dItem = String(describing: try SealboxAccessControl.keychainItem().ref)

        // A regra (a) em forma de teste: a classe é WhenPasscodeSetThisDeviceOnly (§28) — NUNCA o default.
        #expect(dEnclave.hasPrefix("<SecAccessControlRef: akpu;"))
        #expect(dItem.hasPrefix("<SecAccessControlRef: akpu;"))
        // …e TODA operação sensível é gateada por biometria do conjunto corrente.
        #expect(dEnclave.contains("cbio") && dItem.contains("cbio"))
        // .privateKeyUsage distingue as políticas: ops de CHAVE no enclaveKey, leitura de DADO no item.
        #expect(dEnclave.contains("osgn(cbio") && dEnclave.contains("okd(cbio"))
        #expect(dItem.contains("od(cbio") && !dItem.contains("osgn"))
    }
}
