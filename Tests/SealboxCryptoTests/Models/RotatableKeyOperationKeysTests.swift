import Testing
@testable import SealboxCrypto

/// AR15/P11 — quais chaves de operação existem em cada modo, num dono só (o índice de rotação do
/// keystore e a renovação do app leem daqui).
@Suite("RotatableKey.operationKeys — o conjunto por modo")
struct RotatableKeyOperationKeysTests {

    @Test("hardware: os 6 casos, com a kemQuantumHW")
    func hardwareHasAllSix() {
        let keys = RotatableKey.operationKeys(for: .hardware)
        #expect(keys == Set(RotatableKey.allCases))
        #expect(keys.count == 6)
        #expect(keys.contains(.kemQuantumHW))
    }

    @Test("software: 5 casos, SEM a kemQuantumHW (rotacioná-la num bundle software lança keyNotInBundle)")
    func softwareOmitsQuantumHW() {
        let keys = RotatableKey.operationKeys(for: .software)
        #expect(keys == [.kemQuantum, .kemClassic, .kemCompact, .signQuantum, .signClassic])
        #expect(keys.count == 5)
        #expect(!keys.contains(.kemQuantumHW))
    }
}
