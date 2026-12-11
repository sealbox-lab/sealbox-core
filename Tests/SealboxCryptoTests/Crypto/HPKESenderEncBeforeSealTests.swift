import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// TASK-130, U0 — CARACTERIZAÇÃO de API fechada (CryptoKit), não teste de código nosso: a spec da assinatura dentro do cifrado
/// depende de o `HPKE.Sender` já conhecer a chave encapsulada (`encapsulatedKey`, o `enc`) logo depois do `init`, ANTES de qualquer
/// `seal`; de o `seal` não a mudar; e de o destinatário abrir com ESSE `enc`. A Apple não documenta o momento em que o `enc` fica
/// disponível (só declara `let encapsulatedKey: Data`); este teste mede. Roda só onde há CryptoKit (Mac/simulador).
///
/// As três suítes são as do kit: `HPKEParameters.ciphersuite(for:)` por modo, e os tamanhos do `enc` são os do `SBX1Codec.sizes(version:)`
/// (0x01 P-256 = 65, 0x02 X25519 = 32, 0x03 X-Wing = 1120). Cada propriedade é um `@Test` por KEM, para o veredito sair por suíte.
@Suite("HPKE.Sender — o enc existe antes do seal (premissa da U0, TASK-130)")
struct HPKESenderEncBeforeSealTests {
    static let info = HPKEParameters.info
    static let aad = Data("header-aad".utf8)
    static let corpo = Data("conteudo do cifrado".utf8)

    /// Uma KEM do kit: como criar o `Sender` (a chave pública do destinatário), como criar o `Recipient` com um `enc` dado
    /// (a privada) e o tamanho esperado do `enc`.
    struct Caso {
        let version: UInt8
        let encSize: Int
        let ciphersuite: HPKE.Ciphersuite
        let novoSender: () throws -> HPKE.Sender
        let novoRecipient: (Data) throws -> HPKE.Recipient

        static func p256() -> Caso {
            let priv = P256.KeyAgreement.PrivateKey()
            let cs = HPKEParameters.ciphersuite(for: .classic)
            return Caso(version: 0x01, encSize: 65, ciphersuite: cs,
                        novoSender: { try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info) },
                        novoRecipient: { enc in try HPKE.Recipient(privateKey: priv, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info, encapsulatedKey: enc) })
        }
        static func x25519() -> Caso {
            let priv = Curve25519.KeyAgreement.PrivateKey()
            let cs = HPKEParameters.ciphersuite(for: .compact)
            return Caso(version: 0x02, encSize: 32, ciphersuite: cs,
                        novoSender: { try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info) },
                        novoRecipient: { enc in try HPKE.Recipient(privateKey: priv, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info, encapsulatedKey: enc) })
        }
        static func xwing() throws -> Caso {
            let priv = try XWingMLKEM768X25519.PrivateKey()
            let cs = HPKEParameters.ciphersuite(for: .quantum)
            return Caso(version: 0x03, encSize: 1120, ciphersuite: cs,
                        novoSender: { try HPKE.Sender(recipientKey: priv.publicKey, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info) },
                        novoRecipient: { enc in try HPKE.Recipient(privateKey: priv, ciphersuite: cs, info: HPKESenderEncBeforeSealTests.info, encapsulatedKey: enc) })
        }
    }

    // MARK: as propriedades (uma por @Test de cada KEM)

    /// (a) o `enc` lido antes de qualquer `seal` tem o tamanho da suíte e não muda com o `seal`.
    static func encAntesIgualDepois(_ c: Caso) throws {
        #expect(SBX1Codec.sizes(version: c.version)?.enc == c.encSize)   // o tamanho do teste é o do wire
        var sender = try c.novoSender()
        let encAntes = Data(sender.encapsulatedKey)                       // lido ANTES de qualquer seal (cópia)
        #expect(encAntes.count == c.encSize)
        _ = try sender.seal(corpo, authenticating: aad)
        let encDepois = Data(sender.encapsulatedKey)
        #expect(encDepois == encAntes)
    }

    /// (b) o destinatário abre com o `enc` lido ANTES do `seal`.
    static func abreComEncLidoAntes(_ c: Caso) throws {
        var sender = try c.novoSender()
        let encAntes = Data(sender.encapsulatedKey)
        let ct = try sender.seal(corpo, authenticating: aad)
        var recipient = try c.novoRecipient(encAntes)
        let aberto = try recipient.open(ct, authenticating: aad)
        #expect(aberto == corpo)
    }

    /// (c) o caso da spec: o que se cifra CONTÉM bytes derivados do `enc` lido antes (um hash do `enc` como prefixo) — dá para pôr
    /// dentro do cifrado algo que depende do `enc`, e o destinatário o confere com o `enc` que recebeu.
    static func conteudoDerivadoDoEncAbre(_ c: Caso) throws {
        var sender = try c.novoSender()
        let encAntes = Data(sender.encapsulatedKey)
        let derivado = Data(SHA256.hash(data: encAntes))
        let ct = try sender.seal(derivado + corpo, authenticating: aad)
        var recipient = try c.novoRecipient(encAntes)
        let aberto = try recipient.open(ct, authenticating: aad)
        #expect(aberto.prefix(derivado.count) == Data(SHA256.hash(data: encAntes)))
        #expect(aberto.dropFirst(derivado.count) == corpo)
        #expect(aberto.prefix(derivado.count) == Data(SHA256.hash(data: Data(sender.encapsulatedKey))))   // e é o enc do fio, lido depois
    }

    /// (d) dois `seal` seguidos no mesmo `Sender`: o `enc` continua o mesmo e o destinatário abre os dois, em ordem
    /// (documenta o comportamento; a spec usa um `seal` só).
    static func doisSealsMesmoEnc(_ c: Caso) throws {
        var sender = try c.novoSender()
        let encAntes = Data(sender.encapsulatedKey)
        let ct1 = try sender.seal(Data("um".utf8), authenticating: aad)
        let encEntre = Data(sender.encapsulatedKey)
        let ct2 = try sender.seal(Data("dois".utf8), authenticating: aad)
        #expect(encEntre == encAntes)
        #expect(Data(sender.encapsulatedKey) == encAntes)
        var recipient = try c.novoRecipient(encAntes)
        let aberto1 = try recipient.open(ct1, authenticating: aad)
        let aberto2 = try recipient.open(ct2, authenticating: aad)
        #expect(aberto1 == Data("um".utf8))
        #expect(aberto2 == Data("dois".utf8))
    }

    /// Negativo (o bug que a premissa exclui, e que o teste tem de pegar): o `enc` de OUTRO `Sender` (outro `init` encapsula de novo)
    /// não abre o `ct` do primeiro — ler o `enc` de um segundo `Sender` quebra o round-trip.
    static func encDeOutroSenderNaoAbre(_ c: Caso) throws {
        var sender = try c.novoSender()
        let outro = try c.novoSender()
        let encOutro = Data(outro.encapsulatedKey)
        #expect(encOutro != Data(sender.encapsulatedKey))                 // cada init encapsula de novo
        let ct = try sender.seal(corpo, authenticating: aad)
        #expect(throws: (any Error).self) {
            var recipient = try c.novoRecipient(encOutro)
            _ = try recipient.open(ct, authenticating: aad)
        }
    }

    // MARK: Clássico — P-256 (65 B)

    @Test("Clássico P-256 — o enc lido antes do seal tem 65 B e não muda com o seal")
    func p256EncAntesIgualDepois() throws { try Self.encAntesIgualDepois(.p256()) }
    @Test("Clássico P-256 — o Recipient com o enc lido antes do seal abre o ct")
    func p256AbreComEncLidoAntes() throws { try Self.abreComEncLidoAntes(.p256()) }
    @Test("Clássico P-256 — o conteúdo com um hash do enc lido antes abre e confere")
    func p256ConteudoDerivadoDoEncAbre() throws { try Self.conteudoDerivadoDoEncAbre(.p256()) }
    @Test("Clássico P-256 — dois seal no mesmo Sender: o enc é o mesmo e os dois abrem em ordem")
    func p256DoisSealsMesmoEnc() throws { try Self.doisSealsMesmoEnc(.p256()) }
    @Test("Clássico P-256 — o enc de OUTRO Sender não abre o ct")
    func p256EncDeOutroSenderNaoAbre() throws { try Self.encDeOutroSenderNaoAbre(.p256()) }

    // MARK: Compacto — X25519 (32 B)

    @Test("Compacto X25519 — o enc lido antes do seal tem 32 B e não muda com o seal")
    func x25519EncAntesIgualDepois() throws { try Self.encAntesIgualDepois(.x25519()) }
    @Test("Compacto X25519 — o Recipient com o enc lido antes do seal abre o ct")
    func x25519AbreComEncLidoAntes() throws { try Self.abreComEncLidoAntes(.x25519()) }
    @Test("Compacto X25519 — o conteúdo com um hash do enc lido antes abre e confere")
    func x25519ConteudoDerivadoDoEncAbre() throws { try Self.conteudoDerivadoDoEncAbre(.x25519()) }
    @Test("Compacto X25519 — dois seal no mesmo Sender: o enc é o mesmo e os dois abrem em ordem")
    func x25519DoisSealsMesmoEnc() throws { try Self.doisSealsMesmoEnc(.x25519()) }
    @Test("Compacto X25519 — o enc de OUTRO Sender não abre o ct")
    func x25519EncDeOutroSenderNaoAbre() throws { try Self.encDeOutroSenderNaoAbre(.x25519()) }

    // MARK: Quantum — X-Wing (1120 B)

    @Test("Quantum X-Wing — o enc lido antes do seal tem 1120 B e não muda com o seal")
    func xwingEncAntesIgualDepois() throws { try Self.encAntesIgualDepois(try .xwing()) }
    @Test("Quantum X-Wing — o Recipient com o enc lido antes do seal abre o ct")
    func xwingAbreComEncLidoAntes() throws { try Self.abreComEncLidoAntes(try .xwing()) }
    @Test("Quantum X-Wing — o conteúdo com um hash do enc lido antes abre e confere")
    func xwingConteudoDerivadoDoEncAbre() throws { try Self.conteudoDerivadoDoEncAbre(try .xwing()) }
    @Test("Quantum X-Wing — dois seal no mesmo Sender: o enc é o mesmo e os dois abrem em ordem")
    func xwingDoisSealsMesmoEnc() throws { try Self.doisSealsMesmoEnc(try .xwing()) }
    @Test("Quantum X-Wing — o enc de OUTRO Sender não abre o ct")
    func xwingEncDeOutroSenderNaoAbre() throws { try Self.encDeOutroSenderNaoAbre(try .xwing()) }
}
