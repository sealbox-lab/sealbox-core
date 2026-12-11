import CryptoKit
import Foundation

/// Erro de construção de um `KeyBundle`.
public enum KeyBundleError: Error, Equatable {
    /// A presença da `kemQuantumHW` não condiz com o `hardwareMode` — ela existe
    /// **sse** `.hardware` (criptografia.md §8). Inconsistência rejeitada na construção.
    case hardwareModeMismatch
    /// `name` excede 64 **bytes UTF-8** (`nameLength` é UInt8 no wire §8). Rejeitado na construção
    /// para o `canonicalData` (não-throws) só ver bundles válidos.
    case nameTooLong
    /// `name` que o decode do wire recusaria (o BOM inicial, que o Foundation descarta ao ler: o re-encode deixa de ser o wire lido).
    /// Rejeitado na construção: o bundle que o próprio decode recusaria não nasce.
    case invalidName
}

/// O teto do nome que o app guarda e mostra (TASK-116, 26/11): 64 BYTES UTF-8, o do `nameLength` do bundle (§8), que o `init` abaixo já
/// impunha ao nome que entra pela importação. Dono único: o nome da identidade (este `init`), o rótulo da compartilhada (`SharedKeyLabel`)
/// e as entradas da pessoa na fachada (renomear o contato, criar e renomear a chave pessoal, renomear o rascunho). O nome já gravado acima
/// do teto (de antes desta regra) não se apaga nem se corta: só a escrita nova passa por aqui.
@_spi(SealboxInternal) public enum NameLimit {
    public static let maxBytes = 64

    /// Fail-closed: acima do teto, `KeyBundleError.nameTooLong` (o erro que a importação já dava).
    public static func check(_ name: String) throws {
        guard name.utf8.count <= maxBytes else { throw KeyBundleError.nameTooLong }
    }

    /// O corte do campo de nome do app: o maior prefixo de CARACTERES inteiros (agrupamentos de grafemas) que cabe, nunca o meio de um
    /// caractere UTF-8 nem de um emoji com modificador.
    public static func truncated(_ name: String) -> String {
        var bytes = 0
        var end = name.startIndex
        for character in name {
            bytes += character.utf8.count
            guard bytes <= maxBytes else { break }
            end = name.index(after: end)
        }
        return String(name[..<end])
    }
}

/// A regra do nome que VIAJA (G4 r24, C2-4; AT6-02, 29/11) — dono único: o rótulo de uma chave compartilhada (o parse do share-object
/// que chega, o export e o criar/renomear, `SharedKeyService`) e o nome do convite que entra pelo import (`RemotePairing.importBundle`, a
/// porta do texto colado e do QR). Os dois vêm do outro lado e o app os mostra: sem teto e sem filtro, eles carregariam um texto
/// arbitrário (linhas, bidi que inverte o que se lê). No máximo 64 BYTES UTF-8 (nunca `label.count`: o wire é em bytes), sem
/// caractere de controle (Cc, que inclui `\n`), sem separador de linha e de parágrafo (U+2028/U+2029), sem os de override e isolamento
/// bidi (U+202A–U+202E, U+2066–U+2069) e sem os tags invisíveis (U+E0000–U+E007F). O ZWJ e o ZWNJ (Cf) PASSAM: o emoji de família e as
/// escritas como a persa precisam deles. Mora no SealboxCrypto porque o import do convite mora aqui; o decode do SBXB não a aplica, porque
/// também lê o que já está gravado (a identidade, os contatos), e o nome legado que ela recusaria trancaria o grafo inteiro.
@_spi(SealboxInternal) public enum SharedKeyLabel {
    public static let maxBytes = NameLimit.maxBytes   // TASK-116: o teto único do nome

    public static func isShareable(_ label: String) -> Bool {
        guard Data(label.utf8).count <= maxBytes else { return false }
        return label.unicodeScalars.allSatisfy { isAllowed($0) }
    }

    private static func isAllowed(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .lineSeparator, .paragraphSeparator: return false
        default: break
        }
        switch scalar.value {
        case 0x202A...0x202E, 0x2066...0x2069, 0xE0000...0xE007F: return false
        default: return true
        }
    }
}

/// Bundle de identidade: 6 chaves públicas (Software) / 7 (Hardware) + cert da raiz.
/// As pubkeys são tipos CryptoKit construídos (§9), nunca bytes crus. Construir não é validar por inteiro: o `init` do P-256 lança
/// fora da curva; o do X25519 aceita os pontos de ordem baixa e o do X-Wing aceita 1.216 B quaisquer (medido). Quem os recusa é o uso:
/// o selo HPKE do regime de época (medido em 09/10, Compacto e Quantum) e a operação de prova da sessão (`SessionKEMTests.swift`).
///
/// Invariante imposto no `init` (segurança por construção, §9): a `kemQuantumHW`
/// (ML-KEM768-SEP, tag 0x06) está presente **se e somente se** `hardwareMode == .hardware`.
public struct KeyBundle: Sendable {
    // --- Chaves de operação (certificadas pela raiz; ordem = type_tag §8) ---
    public let kemClassic: P256.KeyAgreement.PublicKey          // 0x01
    public let kemCompact: Curve25519.KeyAgreement.PublicKey    // 0x02
    public let kemQuantum: XWingMLKEM768X25519.PublicKey        // 0x03
    public let signClassic: Curve25519.Signing.PublicKey        // 0x04 (Ed25519)
    public let signQuantum: MLDSA65.PublicKey                   // 0x05
    public let kemQuantumHW: MLKEM768.PublicKey?               // 0x06 — só Hardware
    // --- Identidade-raiz (certifica as de operação) + certificado composite ---
    public let identityRoot: IdentityRootPublicKey              // 0x07
    public let certificate: Data                                // cert composite da raiz (3373B)
    // --- Metadados ---
    public let name: String
    public let hardwareMode: HardwareMode
    public let certEpoch: UInt32
    /// Validade do cert — **Unix-secs (`UInt64`)**, fiel ao que a raiz assina (`LP(notAfter)`, §5.5/§8).
    /// Deliberadamente NÃO é `Date`: `Date`/`TimeInterval` é `Double` (lossy ≥ 2^53, admite frações) e
    /// quebraria a canonicidade do wire — provado pelo fuzz N19. `notAfterDate` dá a conveniência de UI.
    public let notAfter: UInt64
    /// O convite de pareamento (§19.13) — presente no bundle que veio de um QR/texto (`kind 0x03`);
    /// `nil` na identidade própria persistida e no key-update. Decide o `kind` do wire.
    public let invite: Invite?

    public init(
        kemClassic: P256.KeyAgreement.PublicKey,
        kemCompact: Curve25519.KeyAgreement.PublicKey,
        kemQuantum: XWingMLKEM768X25519.PublicKey,
        signClassic: Curve25519.Signing.PublicKey,
        signQuantum: MLDSA65.PublicKey,
        kemQuantumHW: MLKEM768.PublicKey?,
        identityRoot: IdentityRootPublicKey,
        certificate: Data,
        name: String,
        hardwareMode: HardwareMode,
        certEpoch: UInt32,
        notAfter: UInt64,
        invite: Invite?
    ) throws {
        // Segurança por construção (§9): a presença da kemQuantumHW autentica o modo —
        // ela existe sse hardwareMode == .hardware (criptografia.md §8). Não há como
        // construir um bundle inconsistente.
        switch (hardwareMode, kemQuantumHW) {
        case (.hardware, .some), (.software, .none):
            break
        case (.hardware, .none), (.software, .some):
            throw KeyBundleError.hardwareModeMismatch
        }
        // §8: nameLength é UInt8 — o nome cabe em 64 bytes UTF-8 (não 64 caracteres).
        try NameLimit.check(name)
        // O nome tem de sobreviver ao decode do wire (K1-2, G4 r24): compara BYTES do re-decode, nunca `String ==`.
        let nameBytes = Data(name.utf8)
        guard let redecoded = String(data: nameBytes, encoding: .utf8), Data(redecoded.utf8) == nameBytes else {
            throw KeyBundleError.invalidName
        }
        self.kemClassic = kemClassic
        self.kemCompact = kemCompact
        self.kemQuantum = kemQuantum
        self.signClassic = signClassic
        self.signQuantum = signQuantum
        self.kemQuantumHW = kemQuantumHW
        self.identityRoot = identityRoot
        self.certificate = certificate
        self.name = name
        self.hardwareMode = hardwareMode
        self.certEpoch = certEpoch
        self.notAfter = notAfter
        self.invite = invite
    }

    /// Conveniência de UI: o `notAfter` como `Date`. O core (wire, cert, código de segurança) usa o `UInt64`.
    public var notAfterDate: Date { Date(timeIntervalSince1970: TimeInterval(notAfter)) }
}
