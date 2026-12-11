import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 6b.2 — cadeia raiz→operação (§5.5 cert / §5.7 verificação / §11 expiração).
/// Sem vetor externo (construção própria do Sealbox) → a fonte é a spec; testo a estrutura do
/// payload byte a byte + a lógica da chain (CompositeVerify + expiração stateless).
@Suite("OperationCertifier + CertificateChain (§5.5/§5.7/§11)")
struct CertificateChainTests {
    let serializer = CanonicalBundleSerializer()

    @Test("CertPayload — LP(compositeGen)||LP(certEpoch)||LP(notAfter)||LP(opKeys), tamanhos §5.5")
    func certPayloadStructure() throws {
        let sw = try TestFixtures.makeBundle(hardwareMode: .software, includeHW: false, certEpoch: 7)
        let hw = try TestFixtures.makeBundle(hardwareMode: .hardware, includeHW: true, certEpoch: 7)
        let opSW = serializer.operationKeys(sw), opHW = serializer.operationKeys(hw)
        let p = CertPayload.build(compositeGen: 0x01, certEpoch: 7, notAfter: 1_900_000_000, operationKeys: opSW)
        #expect(p.count == 5 + 8 + 12 + (4 + opSW.count))
        #expect(p.count == 3314)                                                         // SW (opKeys 3285)
        #expect(p.prefix(5) == Data([0x00, 0x00, 0x00, 0x01, 0x01]))                      // LP(compositeGen=0x01)
        #expect(p.subdata(in: 5..<13) == Data([0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x07]))  // LP(certEpoch=7)
        let pHW = CertPayload.build(compositeGen: 0x01, certEpoch: 7, notAfter: 1_900_000_000, operationKeys: opHW)
        #expect(pHW.count == 4502)                                                        // HW (opKeys 4473)
    }

    @Test("OperationCertifier — certify gera cert 3373 B que a chain valida (.valid)")
    func certifyVerifies() throws {
        let (bundle, fixedRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        #expect(bundle.certificate.count == 3373)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(CertificateChain().validate(bundle, fixedRoot: fixedRoot, now: now) == .valid)
        // Hardware também:
        let (hw, hwRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .hardware, includeHW: true)
        #expect(CertificateChain().validate(hw, fixedRoot: hwRoot, now: now) == .valid)
    }

    @Test("cadeia rejeita — raiz errada, cert adulterado, opKeys de outro bundle (todos .uncertified)")
    func chainRejects() throws {
        let (bundle, fixedRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let chain = CertificateChain()
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: now) == .valid)                          // sanidade
        // (a) raiz fixada errada (outra identidade) → cert não verifica sob ela:
        #expect(chain.validate(bundle, fixedRoot: try TestFixtures.makeRoot(), now: now) == .uncertified)
        // (b) cert adulterado:
        var bad = [UInt8](bundle.certificate); bad[100] ^= 0x01
        #expect(chain.validate(try TestFixtures.reCertify(bundle, certificate: Data(bad)), fixedRoot: fixedRoot, now: now) == .uncertified)
        // (c) cert válido, mas colado em chaves de operação DIFERENTES (opKeys recomputadas não batem):
        let (other, _, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        #expect(chain.validate(try TestFixtures.reCertify(other, certificate: bundle.certificate), fixedRoot: fixedRoot, now: now) == .uncertified)
    }

    @Test("expiração STATELESS — valid / expiringSoon / expired conforme now vs notAfter")
    func expirationStateless() throws {
        let na: UInt64 = 1_900_000_000
        let (bundle, fixedRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, notAfter: na)
        let chain = CertificateChain(), naS = TimeInterval(na)
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: Date(timeIntervalSince1970: naS - 60 * 24 * 3600)) == .valid)
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: Date(timeIntervalSince1970: naS - 15 * 24 * 3600)) == .expiringSoon)
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: Date(timeIntervalSince1970: naS + 1)) == .expired)
    }

    @Test("N23 + R9 (§32.6) — o teto de aceitação é a emissão (365 d) + 7 d = 372 d: 368 d vale, 373 d é .validityTooLong (recusa-duro anti-freeze)")
    func overlongValidityRejected() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let chain = CertificateChain()
        let day = 24 * 3600
        func status(days: Int, plusSeconds: Int = 0) throws -> CertificateChain.Status {
            let notAfter = UInt64(1_800_000_000 + days * day + plusSeconds)
            let (bundle, root, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, notAfter: notAfter)
            return chain.validate(bundle, fixedRoot: root, now: now)
        }
        // além do teto de ACEITAÇÃO (372 d = 365 d da emissão + 7 d de folga entre os relógios dos dois aparelhos):
        #expect(try status(days: 373) == .validityTooLong)
        #expect(try status(days: 372, plusSeconds: 1) == .validityTooLong)
        // dentro do teto: a emissão normal (365 d), o relógio do emissor 3 d adiantado (368 d: reprova o teto de 366 d) e o teto exato
        #expect(try status(days: 365) == .valid)
        #expect(try status(days: 368) == .valid)
        #expect(try status(days: 372) == .valid)
        // o teto mora numa constante só, ligada à validade de emissão
        #expect(CertificateChain.certMaxValidity == KeyRotation.issuedValidity + 7 * TimeInterval(day))
    }

    @Test("SignedRotation — reissueCertificate renova notAfter (mesmo epoch); a chain valida o novo")
    func reissueRenewsNotAfter() throws {
        let oldNA: UInt64 = 1_900_000_000
        let (bundle, fixedRoot, root) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false, certEpoch: 7, notAfter: oldNA)
        let chain = CertificateChain()
        let afterOld = Date(timeIntervalSince1970: TimeInterval(oldNA) + 1)
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: afterOld) == .expired)   // o antigo já expirou
        let newNA: UInt64 = 1_920_000_000
        let newCert = try SignedRotation().reissueCertificate(root: root, for: bundle, notAfter: newNA)
        let renewed = try TestFixtures.reCertify(bundle, certificate: newCert, notAfter: newNA)
        #expect(chain.validate(renewed, fixedRoot: fixedRoot, now: afterOld) == .valid)     // o novo vale (mesmo epoch)
        #expect(renewed.certEpoch == 7)
    }

    @Test("K1-1 (G4 r39) — o notAfter entra no payload (KAT dos bytes 13..<25, assimétrico) e na verificação: o mesmo cert com o notAfter + 1 → .uncertified")
    func notAfterIsBound() throws {
        let opKeys = Data(repeating: 0xAA, count: 5)
        let notAfter: UInt64 = 0x0102_0304_0506_0708   // assimétrico: o little-endian sairia 08 07 06 05 04 03 02 01
        let p = CertPayload.build(compositeGen: 0x01, certEpoch: 7, notAfter: notAfter, operationKeys: opKeys)
        #expect(p.subdata(in: 13..<25) == Data([0, 0, 0, 8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]))
        #expect(p.suffix(9) == Data([0, 0, 0, 5]) + opKeys)
        let (bundle, fixedRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let chain = CertificateChain()
        #expect(chain.validate(bundle, fixedRoot: fixedRoot, now: now) == .valid)
        let bumped = try TestFixtures.reCertify(bundle, certificate: bundle.certificate, notAfter: bundle.notAfter + 1)
        #expect(chain.validate(bumped, fixedRoot: fixedRoot, now: now) == .uncertified)
    }

    @Test("K1-1 (G4 r39) — o cert tem de ter EXATOS 3373 B: 3374 B com um byte de lixo no MEIO (mldsa 3309 ‖ lixo ‖ ed 64: os dois componentes seguem íntegros), 3374 B com o lixo no fim e 3372 B → .uncertified")
    func certificateLengthIsExact() throws {
        let (bundle, fixedRoot, _) = try TestFixtures.makeCertifiedBundle(hardwareMode: .software, includeHW: false)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let chain = CertificateChain(), cert = bundle.certificate
        try #require(cert.count == 3373)
        func status(_ c: Data) throws -> CertificateChain.Status {
            chain.validate(try TestFixtures.reCertify(bundle, certificate: c), fixedRoot: fixedRoot, now: now)
        }
        #expect(try status(cert) == .valid)                                                                   // controle
        #expect(try status(Data(cert.prefix(3309)) + Data([0x5A]) + Data(cert.suffix(64))) == .uncertified)   // 3374, lixo no meio
        #expect(try status(cert + Data([0x5A])) == .uncertified)                                              // 3374, lixo no fim
        #expect(try status(Data(cert.prefix(3308)) + Data(cert.suffix(64))) == .uncertified)                  // 3372
    }
}
