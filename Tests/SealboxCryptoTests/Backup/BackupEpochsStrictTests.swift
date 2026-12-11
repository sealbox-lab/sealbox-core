import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// KS14 (G4, onda 5) — o `currentKeyEpochs` do payload do backup é ESTRITO no decode: o produtor (`KeychainEnclaveKeyStore`) nasce
/// o índice com `RotatableKey.operationKeys(for: modo)` e só atualiza valores, então o pacote legítimo traz EXATAMENTE esse
/// conjunto, sem repetição. Chave a mais, a menos, desconhecida ou repetida = `malformedPayload` (o conjunto vem antes do campo
/// `hardware` no wire; a conferência dele é depois de lido o modo).
@Suite("BackupPayload — currentKeyEpochs estrito: o conjunto do modo, sem repetição (KS14)")
struct BackupEpochsStrictTests {
    /// O material que o produtor REAL grava (fábrica de software no lugar do SEP): identidade no modo e a rotação do conjunto cheio.
    private func producerMaterial(mode: HardwareMode) throws -> ExportableKeyMaterial {
        let store = KeychainEnclaveKeyStore(itemStore: InMemoryKeychainItemStore(), keyFactory: SoftwareOperationKeyFactory(),
                                            lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        _ = try store.generateIdentity(name: "Eu", hardwareMode: mode)
        _ = try store.rotate(RotatableKey.operationKeys(for: mode), certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        return try store.exportableForBackup(context: .absent)
    }

    /// Reescreve SÓ o bloco `currentKeyEpochs` do payload real: prefixo e cauda do encoder, contador novo e as entradas que o
    /// `edit` devolver (na ordem em que devolver). O bloco é achado por `"kemClassic"` — a primeira das épocas (ordenadas por chave)
    /// e única no payload (a retida só guarda KEM Quântica/Compacta) —, nunca por offset fixo.
    private func rewritingEpochs(_ payload: Data, original: [String: UInt32],
                                 _ edit: ([(String, UInt32)]) -> [(String, UInt32)]) throws -> Data {
        func entry(_ key: String, _ value: UInt32) -> Data { BE.u32(UInt32(key.utf8.count)) + Data(key.utf8) + BE.u32(value) }
        let sorted = original.sorted { $0.key < $1.key }
        let marker = BE.u32(UInt32("kemClassic".utf8.count)) + Data("kemClassic".utf8)
        let hits = payload.ranges(of: marker)
        try #require(hits.count == 1, "o marcador kemClassic tem de ser único no payload")
        let start = hits[0].lowerBound
        let end = start + sorted.reduce(0) { $0 + entry($1.key, $1.value).count }
        let edited = edit(sorted.map { ($0.key, $0.value) })
        var out = payload[..<(start - 4)]
        out += BE.u32(UInt32(edited.count))
        for (k, v) in edited { out += entry(k, v) }
        out += payload[end...]
        return Data(out)
    }

    @Test("controle positivo — o pacote do produtor real decodifica nos dois modos, com o conjunto do modo (5 no Software, 6 no Hardware)")
    func producerPackageDecodes() throws {
        for mode in [HardwareMode.software, .hardware] {
            let material = try producerMaterial(mode: mode)
            let restored = try BackupPayload.decode(try BackupPayload.encode(material))
            let expected = Set(RotatableKey.operationKeys(for: mode).map(\.rawValue))
            #expect(Set(restored.currentKeyEpochs.keys) == expected, "\(mode)")
            #expect(restored.currentKeyEpochs.count == (mode == .hardware ? 6 : 5), "\(mode)")
            #expect(restored.currentKeyEpochs == material.currentKeyEpochs, "\(mode)")
        }
    }

    @Test("chave repetida → malformedPayload: o conjunto completo MAIS uma entrada repetida (o Set sozinho não vê)")
    func duplicateKeyIsMalformed() throws {
        let material = try producerMaterial(mode: .software)
        let payload = try BackupPayload.encode(material)
        let bad = try rewritingEpochs(payload, original: material.currentKeyEpochs) { $0 + [("kemClassic", 9)] }
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(bad) }
        // o controle: a MESMA reescrita sem a repetição decodifica (a reescrita em si não quebra o payload)
        let same = try rewritingEpochs(payload, original: material.currentKeyEpochs) { $0 }
        _ = try BackupPayload.decode(same)
    }

    @Test("uma chave faltando → malformedPayload")
    func missingKeyIsMalformed() throws {
        let material = try producerMaterial(mode: .software)
        let payload = try BackupPayload.encode(material)
        let bad = try rewritingEpochs(payload, original: material.currentKeyEpochs) { Array($0.dropLast()) }
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(bad) }
    }

    @Test("uma chave desconhecida (\"x\") a mais → malformedPayload")
    func unknownKeyIsMalformed() throws {
        let material = try producerMaterial(mode: .software)
        let payload = try BackupPayload.encode(material)
        let bad = try rewritingEpochs(payload, original: material.currentKeyEpochs) { $0 + [("x", 1)] }
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(bad) }
    }

    @Test("o conjunto é o do MODO: kemQuantumHW num pacote Software, e sem ela num pacote Hardware → malformedPayload")
    func setFollowsTheMode() throws {
        let sw = try producerMaterial(mode: .software)
        let swBad = try rewritingEpochs(try BackupPayload.encode(sw), original: sw.currentKeyEpochs) {
            $0 + [(RotatableKey.kemQuantumHW.rawValue, 2)]
        }
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(swBad) }

        let hw = try producerMaterial(mode: .hardware)
        let hwBad = try rewritingEpochs(try BackupPayload.encode(hw), original: hw.currentKeyEpochs) {
            $0.filter { $0.0 != RotatableKey.kemQuantumHW.rawValue }
        }
        #expect(throws: BackupCryptoError.malformedPayload) { try BackupPayload.decode(hwBad) }
    }
}
