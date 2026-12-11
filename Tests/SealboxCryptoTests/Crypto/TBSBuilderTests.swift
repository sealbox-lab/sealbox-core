import Testing
import Foundation
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco 5 — TBSBuilder (§5.4): o conteúdo assinado da mensagem de época (`enclosedContent`, TASK-130) e o do início, domain separation **por algoritmo**
/// (Ed25519 `pad||DS||0x00` vs ML-DSA passthrough) e a constante do DS da mensagem.
@Suite("TBSBuilder — conteúdo assinado + domain separation por algoritmo (§5.4)")
struct TBSBuilderTests {
    let b = TBSBuilder()

    @Test("messageDomainSeparator = \"Sealbox v1 message signature\", 28 bytes UTF-8")
    func domainSeparator() {
        #expect(TBSBuilder.messageDomainSeparator == "Sealbox v1 message signature")
        #expect(Data(TBSBuilder.messageDomainSeparator.utf8).count == 28)
    }

    // ===== o conteúdo assinado da mensagem de época com a assinatura DENTRO do cifrado (TASK-130, spec §3.4) =====

    @Test("enclosedLiteral = \"Sealbox v1 enclosed message\", 27 bytes UTF-8 (§3.4)")
    func enclosedLiteral() {
        #expect(TBSBuilder.enclosedLiteral == "Sealbox v1 enclosed message")
        #expect(Data(TBSBuilder.enclosedLiteral.utf8).count == 27)
    }

    @Test("enclosedContent — byte a byte: LP(literal)||LP(aad)||LP(IK_s)||LP(IK_r)||LP(enc)||LP(senderEpoch||certLength||cert_object||corpo), com o u32 BE escrito à mão; sem enc_sep (0x01–0x03)")
    func enclosedContentLayout() {
        let c = b.enclosedContent(aad: Data([0xA1, 0xA2]), senderIdentity: Data([0xB1, 0xB2, 0xB3]),
                                  recipientIdentity: Data([0xC1]), enc: Data([0xD1, 0xD2, 0xD3, 0xD4]),
                                  senderEpoch: 0x0102_0304, certObject: Data([0x53, 0x42, 0x58]), body: Data([0x99, 0x98]))
        var expected = Data([0, 0, 0, 27]) + Data("Sealbox v1 enclosed message".utf8)
        expected += Data([0, 0, 0, 2, 0xA1, 0xA2])
        expected += Data([0, 0, 0, 3, 0xB1, 0xB2, 0xB3])
        expected += Data([0, 0, 0, 1, 0xC1])
        expected += Data([0, 0, 0, 4, 0xD1, 0xD2, 0xD3, 0xD4])
        // o interno sem a assinatura e sem o preenchimento: senderEpoch(4) || certLength(4) || cert_object(3) || corpo(2) = 13
        expected += Data([0, 0, 0, 13, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 3, 0x53, 0x42, 0x58, 0x99, 0x98])
        #expect(c == expected)
        let fieldLengths: [Int] = [27, 2, 3, 1, 4, 13]
        #expect(c.count == fieldLengths.reduce(0) { $0 + 4 + $1 })
    }

    @Test("enclosedContent — 0x04: LP(enc_sep) logo depois de LP(enc) e antes do interno; sem anexo, certLength = 0 e nenhum byte de cert_object")
    func enclosedContentWithEncSEPAndNoCert() {
        let c = b.enclosedContent(aad: Data([0xA1]), senderIdentity: Data([0xB1]), recipientIdentity: Data([0xC1]),
                                  enc: Data([0xD1, 0xD2]), encSEP: Data([0xE1, 0xE2, 0xE3]),
                                  senderEpoch: 7, certObject: Data(), body: Data([0x99]))
        var expected = Data([0, 0, 0, 27]) + Data("Sealbox v1 enclosed message".utf8)
        expected += Data([0, 0, 0, 1, 0xA1])
        expected += Data([0, 0, 0, 1, 0xB1])
        expected += Data([0, 0, 0, 1, 0xC1])
        expected += Data([0, 0, 0, 2, 0xD1, 0xD2])
        expected += Data([0, 0, 0, 3, 0xE1, 0xE2, 0xE3])
        expected += Data([0, 0, 0, 9, 0, 0, 0, 7, 0, 0, 0, 0, 0x99])   // senderEpoch(4) || certLength = 0 (4) || corpo(1)
        #expect(c == expected)
    }

    @Test("enclosedContent — cada campo conta: mudar a AAD, as duas identidades, o enc, o enc_sep (presente, ausente ou outro), a época do remetente, o anexo ou o corpo muda o conteúdo")
    func enclosedContentEveryFieldCounts() {
        func content(aad: UInt8 = 1, s: UInt8 = 2, r: UInt8 = 3, enc: UInt8 = 4, encSEP: UInt8? = nil, epoch: UInt32 = 5,
                     cert: [UInt8] = [6], body: UInt8 = 7) -> Data {
            b.enclosedContent(aad: Data([aad]), senderIdentity: Data([s]), recipientIdentity: Data([r]), enc: Data([enc]),
                              encSEP: encSEP.map { Data([$0]) }, senderEpoch: epoch, certObject: Data(cert), body: Data([body]))
        }
        let base = content()
        let variants = [content(aad: 9), content(s: 9), content(r: 9), content(enc: 9), content(encSEP: 8), content(epoch: 9),
                        content(cert: [9]), content(cert: []), content(body: 9)]
        for v in variants { #expect(v != base) }
        #expect(Set(variants).count == variants.count)
        #expect(content(encSEP: 8) != content(encSEP: 9))   // o enc_sep, uma vez presente, também conta pelo valor
    }

    @Test("enclosedContent — injetivo pelo length-prefix: a mesma concatenação crua com a fronteira em outro lugar dá outro conteúdo (AAD|IK_s, IK_s|IK_r, enc|enc_sep, anexo|corpo)")
    func enclosedContentInjective() {
        func content(aad: String = "a", s: String = "b", r: String = "c", enc: String = "d", encSEP: String? = nil,
                     cert: String = "", body: String = "e") -> Data {
            b.enclosedContent(aad: Data(aad.utf8), senderIdentity: Data(s.utf8), recipientIdentity: Data(r.utf8), enc: Data(enc.utf8),
                              encSEP: encSEP.map { Data($0.utf8) }, senderEpoch: 1, certObject: Data(cert.utf8), body: Data(body.utf8))
        }
        #expect(content(aad: "ab", s: "c") != content(aad: "a", s: "bc"))                   // AAD | IK_s
        #expect(content(s: "xy", r: "z") != content(s: "x", r: "yz"))                        // IK_s | IK_r
        #expect(content(r: "xy", enc: "z") != content(r: "x", enc: "yz"))                    // IK_r | enc
        #expect(content(enc: "xy", encSEP: "z") != content(enc: "x", encSEP: "yz"))          // enc | enc_sep
        #expect(content(enc: "x", encSEP: "") != content(enc: "x", encSEP: nil))             // enc_sep vazio ≠ sem enc_sep
        #expect(content(cert: "xy", body: "z") != content(cert: "x", body: "yz"))            // anexo | corpo: o certLength separa
    }

    @Test("enclosedContent — separação de domínio pelo 1º campo: começa por 00 00 00 1B (27 B), o início por 00 00 00 18 (24 B) e o de hoje por LP(aad) de 14 B (00 00 00 0E)")
    func enclosedContentDomainSeparated() {
        let enclosed = b.enclosedContent(aad: Data(repeating: 0xAB, count: 10), senderIdentity: Data([0x02]),
                                         recipientIdentity: Data([0x03]), enc: Data([0x04]),
                                         senderEpoch: 1, certObject: Data(), body: Data([0x06]))
        let start = b.sessionStartContent(initiatorIdentity: Data([0x02]), responderIdentity: Data([0x03]), mode: 0x01,
                                          openingPublic: Data([0x07]), enc: Data([0x04]), ekInitial: Data([0x05]), signedBodyHash: nil)
        #expect(enclosed.prefix(4) == Data([0x00, 0x00, 0x00, 0x1B]))
        #expect(start.prefix(4) == Data([0x00, 0x00, 0x00, 0x18]))
        #expect(enclosed.prefix(4) != start.prefix(4))
        #expect(enclosed.prefix(4) != Data([0x00, 0x00, 0x00, 0x0E]))
    }

    @Test("Ed25519: TBS = 0x20×64 || DS || 0x00 || content (idiom TLS 1.3)")
    func ed25519TBS() throws {
        let content = Data([0xDE, 0xAD, 0xBE, 0xEF])
        let tbs = b.constructTBS(algorithm: .ed25519, content: content)
        try #require(tbs.count == 64 + 28 + 1 + 4)
        #expect(tbs.prefix(64) == Data(repeating: 0x20, count: 64))
        #expect(tbs.subdata(in: 64..<92) == Data("Sealbox v1 message signature".utf8))
        #expect(tbs[92] == 0x00)
        #expect(tbs.suffix(4) == content)
    }

    @Test("ML-DSA-65: M = content (passthrough; o ctx vai no context: do signer, §5.4)")
    func mldsaTBS() {
        let content = Data([0xDE, 0xAD, 0xBE, 0xEF])
        #expect(b.constructTBS(algorithm: .mldsa65, content: content) == content)
    }

    @Test("domain separation distinto por algoritmo — mesmo content, TBS diferentes")
    func distinctPerAlgorithm() {
        let content = Data("msg".utf8)
        #expect(b.constructTBS(algorithm: .ed25519, content: content)
                != b.constructTBS(algorithm: .mldsa65, content: content))
    }

    // ===== o conteúdo assinado do início autossuficiente (§19.17.2) e o mapeamento modo → assinatura =====

    @Test("sessionStartLiteral = \"Sealbox v1 session start\", 24 bytes UTF-8 (§19.17.2)")
    func sessionStartLiteral() {
        #expect(TBSBuilder.sessionStartLiteral == "Sealbox v1 session start")
        #expect(Data(TBSBuilder.sessionStartLiteral.utf8).count == 24)
    }

    @Test("início: conteúdo = LP(literal)||LP(IK_A)||LP(IK_B)||LP(modo)||LP(abertura)||LP(enc)||LP(ek_inicial)||LP(h_corpo) — byte a byte, com o hash presente e ausente (§19.17.2)")
    func sessionStartLayout() {
        let hash = Data(repeating: 0x0B, count: 32)
        let c = b.sessionStartContent(initiatorIdentity: Data([0x02, 0x03]), responderIdentity: Data([0x04]), mode: 0x03,
                                      openingPublic: Data([0x0C, 0x0D]), enc: Data([0x05]), ekInitial: Data([0x06, 0x07, 0x08]),
                                      signedBodyHash: hash)
        var expected = Data([0x00, 0x00, 0x00, 0x18]) + Data("Sealbox v1 session start".utf8)
        expected += Data([0, 0, 0, 2, 0x02, 0x03]) + Data([0, 0, 0, 1, 0x04]) + Data([0, 0, 0, 1, 0x03])
        expected += Data([0, 0, 0, 2, 0x0C, 0x0D]) + Data([0, 0, 0, 1, 0x05]) + Data([0, 0, 0, 3, 0x06, 0x07, 0x08])
        #expect(c == expected + Data([0, 0, 0, 32]) + hash)
        let absent = b.sessionStartContent(initiatorIdentity: Data([0x02, 0x03]), responderIdentity: Data([0x04]), mode: 0x03,
                                           openingPublic: Data([0x0C, 0x0D]), enc: Data([0x05]), ekInitial: Data([0x06, 0x07, 0x08]),
                                           signedBodyHash: nil)
        #expect(absent == expected + Data([0, 0, 0, 0]))
    }

    @Test("início: cada campo do conteúdo assinado muda o conteúdo — as duas identidades, o modo, a abertura, o enc, a ek_inicial e o hash do corpo")
    func sessionStartEveryFieldCounts() {
        func content(a: UInt8 = 1, r: UInt8 = 2, mode: UInt8 = 0x01, opening: UInt8 = 3, enc: UInt8 = 4, ek: UInt8 = 5,
                     hash: Data? = nil) -> Data {
            b.sessionStartContent(initiatorIdentity: Data([a]), responderIdentity: Data([r]), mode: mode, openingPublic: Data([opening]),
                                  enc: Data([enc]), ekInitial: Data([ek]), signedBodyHash: hash)
        }
        let base = content()
        let variants = [content(a: 9), content(r: 9), content(mode: 0x02), content(opening: 9), content(enc: 9), content(ek: 9),
                        content(hash: Data(repeating: 0, count: 32))]
        for v in variants { #expect(v != base) }
        #expect(Set(variants).count == variants.count)
    }

    @Test("início × época — o conteúdo do início começa por 00 00 00 18 e o do regime de época (o enclosedContent, TASK-130) por 00 00 00 1B")
    func sessionStartDiffersFromMessage() {
        let aad = Data(repeating: 0xAB, count: 10)
        let start = b.sessionStartContent(initiatorIdentity: Data([0x02]), responderIdentity: Data([0x03]), mode: 0x01,
                                          openingPublic: Data([0x07]), enc: Data([0x04]), ekInitial: Data([0x05]), signedBodyHash: nil)
        let message = b.enclosedContent(aad: aad, senderIdentity: Data([0x02]), recipientIdentity: Data([0x03]), enc: Data([0x04]),
                                        senderEpoch: 1, certObject: Data(), body: Data([0x06]))
        #expect(start.prefix(4) == Data([0x00, 0x00, 0x00, 0x18]))
        #expect(message.prefix(4) == Data([0x00, 0x00, 0x00, 0x1B]))
    }

    @Test("OperationSignature — nos três modos, a assinatura de operação sobre o início verifica pelo algoritmo e pela chave do mapeamento, e não verifica sobre o conteúdo do regime de época")
    func operationSignatureMapping() throws {
        let store = InMemoryKeyStore()
        let bundle = try store.generateIdentity(name: "Ana", hardwareMode: .software)
        let aad = Data(repeating: 0xAB, count: 10)
        let opening = b.sessionStartContent(initiatorIdentity: Data([0x02]), responderIdentity: Data([0x03]), mode: 0x01,
                                            openingPublic: Data([0x07]), enc: Data([0x04]), ekInitial: Data([0x05]), signedBodyHash: nil)
        let message = b.enclosedContent(aad: aad, senderIdentity: Data([0x02]), recipientIdentity: Data([0x03]), enc: Data([0x04]),
                                        senderEpoch: 1, certObject: Data(), body: Data([0x06]))
        for mode in [CryptoMode.classic, .compact, .quantum] {
            let signOps = try store.messageSigningOperations(forMode: mode)
            #expect(OperationSignature.algorithm(for: mode) == signOps.algorithm, "\(mode): algoritmo")
            let sig = try signOps.sign(b.constructTBS(algorithm: signOps.algorithm, content: opening))
            let verifier = OperationSignature.verifier(for: bundle, mode: mode)
            let algorithm = OperationSignature.algorithm(for: mode)
            #expect(verifier.isValidSignature(sig, for: b.constructTBS(algorithm: algorithm, content: opening)), "\(mode): início")
            #expect(!verifier.isValidSignature(sig, for: b.constructTBS(algorithm: algorithm, content: message)), "\(mode): regime de época")
        }
    }
}

/// O KAT da mensagem de época na forma nova (TASK-130, spec §9.3): o JSON que o pacote Go `verify/internal/sbx1vector` gera com a
/// biblioteca padrão do Go (uma implementação independente), nunca editado à mão — o valor de referência sai de lá, não daqui. Os testes
/// do `TBSBuilder` (conteúdo assinado e TBS), do `EpochInnerCodec` (o interno) e do `SBX1Codec` (o fio e a AAD) o conferem byte a byte.
/// Prova que o layout da Swift é o da spec, calculado por outra implementação; NÃO prova que a spec esteja certa, nem a criptografia
/// (a assinatura, o `enc` e o `ct` do vetor são bytes fixos).
struct SBX1EnclosedVectors: Decodable {
    struct Case: Decodable {
        let name: String
        let version: UInt8
        let recipientEpoch: UInt32
        let senderEpoch: UInt32
        let ikSender, ikRecipient, enc, signature, cert, corpo, paddedCorpo, aad, enclosedContent, inner, ct, wire, interior: String
        let encSep: String?   // só 0x04
        let tbs: String?      // só Ed25519 (0x01/0x02); no ML-DSA o TBS é o próprio conteúdo
    }
    let cases: [Case]

    static func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    static let loaded: SBX1EnclosedVectors = {
        let url = Bundle.module.url(forResource: "sbx1_enclosed_message", withExtension: "json")!
        return try! JSONDecoder().decode(SBX1EnclosedVectors.self, from: Data(contentsOf: url))
    }()
}

extension TBSBuilderTests {
    @Test("KAT (TASK-130 §9.3) — o enclosedContent e o TBS que a Swift monta são os do vetor do Go, byte a byte, nas 4 versions, sem e com anexo")
    func enclosedContentMatchesTheGoVector() {
        let cases = SBX1EnclosedVectors.loaded.cases
        #expect(cases.count == 8 && Set(cases.map(\.version)) == [0x01, 0x02, 0x03, 0x04])
        #expect(cases.contains { $0.cert.isEmpty } && cases.contains { !$0.cert.isEmpty })
        for c in cases {
            let h = SBX1EnclosedVectors.hex
            let content = b.enclosedContent(aad: h(c.aad), senderIdentity: h(c.ikSender), recipientIdentity: h(c.ikRecipient),
                                            enc: h(c.enc), encSEP: c.encSep.map(h), senderEpoch: c.senderEpoch,
                                            certObject: h(c.cert), body: h(c.corpo))
            #expect(content == h(c.enclosedContent), "\(c.name): o conteúdo assinado")
            #expect(content.suffix(h(c.interior).count) == h(c.interior), "\(c.name): o último campo é o interior")
            let ed25519 = c.version == 0x01 || c.version == 0x02
            #expect((c.tbs != nil) == ed25519, "\(c.name): o vetor traz o TBS só no Ed25519")
            let tbs = b.constructTBS(algorithm: ed25519 ? .ed25519 : .mldsa65, content: content)
            #expect(tbs == (c.tbs.map(h) ?? h(c.enclosedContent)), "\(c.name): o TBS")
        }
    }
}
