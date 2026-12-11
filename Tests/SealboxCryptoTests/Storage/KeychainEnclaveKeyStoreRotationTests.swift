import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// F4.4b — `RotatableKeyStore` (rotate-only, decisão 262b7fe) no KeyStore real: rotaciona
/// chaves selecionadas (re-certifica pela raiz, sobe certEpoch), RETÉM as KEM antigas
/// (material em accounts por id + índice de épocas — o `rotatedAt`/política são do
/// KeyRotation/grafo, F4.4c), `hpkeOperations(atEpoch:)` resolve corrente OU retida, e
/// `deleteOldKEMKey` é o burn (N24b no nível do material).
@Suite("KeychainEnclaveKeyStore — rotação (F4.4b, §11)")
struct KeychainEnclaveKeyStoreRotationTests {
    private func make(mode: HardwareMode = .software) throws -> (store: KeychainEnclaveKeyStore, items: InMemoryKeychainItemStore, factory: SoftwareOperationKeyFactory, bundle: KeyBundle) {
        let items = InMemoryKeychainItemStore()
        let factory = SoftwareOperationKeyFactory()
        let store = KeychainEnclaveKeyStore(itemStore: items, keyFactory: factory,
                                            lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        let bundle = try store.generateIdentity(name: "Alice", hardwareMode: mode)
        return (store, items, factory, bundle)
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("rotate — sobe o epoch, re-certifica pela MESMA raiz (cadeia .valid), preserva nome/raiz")
    func rotateRecertifies() throws {
        let (store, _, _, b1) = try make()
        let b2 = try store.rotate([.kemQuantum, .signClassic], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        #expect(b2.certEpoch == 2)
        #expect(b2.name == b1.name)
        #expect(CanonicalBundleSerializer().encodeIdentity(b2.identityRoot)
                == CanonicalBundleSerializer().encodeIdentity(b1.identityRoot))          // raiz INTACTA
        #expect(CertificateChain().validate(b2, fixedRoot: b1.identityRoot, now: now) == .valid)
        #expect(b2.kemQuantum.rawRepresentation != b1.kemQuantum.rawRepresentation)      // rotacionada
        #expect(b2.kemCompact.rawRepresentation == b1.kemCompact.rawRepresentation)      // não-selecionada intacta
    }

    @Test("a KEM antiga RETIDA decifra a mensagem do epoch antigo; a corrente, a do novo (§11)")
    func retainedKEMStillDecrypts() throws {
        let (store, _, _, b1) = try make()
        let aad = Data("epoch-test".utf8)
        let (enc1, ct1) = try HPKEKEMEncryption(publicKey: b1.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: Data("antiga".utf8),
            info: HPKEParameters.info, authenticating: aad)

        let b2 = try store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)

        let old = try store.hpkeOperations(forMode: .quantum, atEpoch: 1)   // a RETIDA
        #expect(try old.open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                             encapsulatedKey: enc1, ciphertext: ct1,
                             info: HPKEParameters.info, authenticating: aad) == Data("antiga".utf8))

        let (enc2, ct2) = try HPKEKEMEncryption(publicKey: b2.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: Data("nova".utf8),
            info: HPKEParameters.info, authenticating: aad)
        let current = try store.hpkeOperations(forMode: .quantum, atEpoch: 2)
        #expect(try current.open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                                 encapsulatedKey: enc2, ciphertext: ct2,
                                 info: HPKEParameters.info, authenticating: aad) == Data("nova".utf8))
    }

    @Test("assinatura rotacionada NÃO é retida (§11: só KEMs); o retained lista só KEMs com épocas certas")
    func signaturesNotRetained() throws {
        let (store, _, _, _) = try make()
        _ = try store.rotate([.kemQuantum, .kemCompact, .signClassic, .signQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        let retained = try store.retainedOldKEMKeys()
        #expect(retained.count == 2)
        #expect(Set(retained.map(\.key)) == [.kemQuantum, .kemCompact])
        #expect(retained.allSatisfy { $0.introducedAtEpoch == 1 && $0.retiredAtEpoch == 2 })
    }

    @Test("deleteOldKEMKey = o BURN (N24b, nível material): decifrar do epoch antigo passa a FALHAR")
    func deleteBurns() throws {
        let (store, _, _, b1) = try make()
        let aad = Data("burn".utf8)
        let (enc, ct) = try HPKEKEMEncryption(publicKey: b1.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: Data("x".utf8),
            info: HPKEParameters.info, authenticating: aad)
        _ = try store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        let retained = try store.retainedOldKEMKeys()
        try store.deleteOldKEMKey(retained[0].id)

        #expect(try store.retainedOldKEMKeys().isEmpty)
        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(1)) {
            _ = try store.hpkeOperations(forMode: .quantum, atEpoch: 1)
            .open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum), encapsulatedKey: Data(), ciphertext: Data(), info: Data(), authenticating: Data())
        }
        _ = (enc, ct)   // o material morreu — não há como abrir (o burn)
    }

    @Test("HW: kemQuantumHW rotaciona como as demais — o 0x04 do epoch ANTIGO ainda abre (retida)")
    func quantumHardwareRotation() throws {
        let (store, _, _, b1) = try make(mode: .hardware)
        let aad = SBX1Codec.aad(version: 0x04, flags: 0, recipientEpoch: 1)
        let pt = Data("0x04 antigo".utf8)
        let (encXW, ctHPKE) = try HPKEKEMEncryption(publicKey: b1.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: pt,
            info: HPKEParameters.info, authenticating: aad)
        let encap = try b1.kemQuantumHW!.encapsulate()
        let outer = try QuantumHardwareEnvelope().seal(ctHPKE, ss: encap.sharedSecret,
                                                       enc: encap.encapsulated, aad: aad)

        let b2 = try store.rotate([.kemQuantum, .kemQuantumHW], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)
        #expect(b2.kemQuantumHW!.rawRepresentation != b1.kemQuantumHW!.rawRepresentation)

        let opened = try store.openQuantumHardware(encXWing: encXW, encSEP: encap.encapsulated,
                                                   outerCT: outer, aad: aad, atEpoch: 1, context: .absent)
        #expect(opened == pt)
    }

    @Test("reissueCertificate — renova notAfter SEM mudar certEpoch (N23; anti-rollback intacto)")
    func reissue() throws {
        let (store, _, _, b1) = try make()
        let cert = try store.reissueCertificate(notAfter: 1_829_000_000, context: .absent, renewedAt: 1_800_000_000)
        #expect(cert != b1.certificate)                                  // re-assinado (notAfter novo)
        #expect(try store.operationCertificate() == cert)                // persistido
        #expect(try store.exportableForBackup(context: .absent).certEpoch == 1)          // o epoch NÃO subiu
        #expect(try store.renewedAt() == Date(timeIntervalSince1970: 1_800_000_000))   // §32.2 passo 3: o índice ganhou o instante
        // ...e o estado segue consistente: a próxima rotação re-certifica normalmente.
        let b2 = try store.rotate([.kemCompact], certEpoch: 2, notAfter: 1_830_000_000, context: .absent)
        #expect(CertificateChain().validate(b2, fixedRoot: b1.identityRoot, now: now) == .valid)
    }

    @Test("reissueCertificate — o renewedAt só entra com o notAfter MAIOR (o aheadOfClock não o grava)")
    func reissueRenewedAtOnlyWhenLater() throws {
        let (store, _, _, b1) = try make()
        #expect(try store.renewedAt() == nil)                            // índice sem o campo (instalação nova)
        _ = try store.reissueCertificate(notAfter: 1_819_000_000, context: .absent, renewedAt: 1_800_000_000)   // < 1_820_000_000
        #expect(try store.renewedAt() == nil)
        #expect(try store.operationCertificate() != b1.certificate)      // o bundle foi re-assinado mesmo assim
        _ = try store.reissueCertificate(notAfter: 1_829_000_000, context: .absent, renewedAt: 1_800_000_500)
        #expect(try store.renewedAt() == Date(timeIntervalSince1970: 1_800_000_500))
    }

    @Test("falha fechada — epoch não-monotônico no rotate; epoch desconhecido no hpkeOperations")
    func failsClosed() throws {
        let (store, _, _, _) = try make()
        #expect(throws: KeychainEnclaveKeyStoreError.self) {
            _ = try store.rotate([.kemQuantum], certEpoch: 1, notAfter: 1_825_000_000, context: .absent)   // == atual
        }
        #expect(throws: KeychainEnclaveKeyStoreError.epochUnavailable(9)) {
            _ = try store.hpkeOperations(forMode: .quantum, atEpoch: 9)
            .open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum), encapsulatedKey: Data(), ciphertext: Data(), info: Data(), authenticating: Data())
        }
        #expect(throws: KeychainEnclaveKeyStoreError.keyNotInBundle(.kemQuantumHW)) {
            _ = try store.rotate([.kemQuantumHW], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)   // bundle .software
        }
    }

    @Test("persistência — store rebootado mantém retidas/índice e segue decifrando o epoch antigo")
    func survivesReboot() throws {
        let (store, items, factory, b1) = try make()
        let aad = Data("reboot".utf8)
        let (enc, ct) = try HPKEKEMEncryption(publicKey: b1.kemQuantum).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: .quantum), plaintext: Data("x".utf8),
            info: HPKEParameters.info, authenticating: aad)
        _ = try store.rotate([.kemQuantum], certEpoch: 2, notAfter: 1_825_000_000, context: .absent)

        let rebooted = KeychainEnclaveKeyStore(itemStore: items, keyFactory: factory,
                                               lock: InMemoryAppGroupFileSystem(), certEpoch: 1, notAfter: 1_820_000_000)
        #expect(try rebooted.retainedOldKEMKeys().count == 1)
        let old = try rebooted.hpkeOperations(forMode: .quantum, atEpoch: 1)
        #expect(try old.open(ciphersuite: HPKEParameters.ciphersuite(for: .quantum),
                             encapsulatedKey: enc, ciphertext: ct,
                             info: HPKEParameters.info, authenticating: aad) == Data("x".utf8))
    }
}
