import CryptoKit
import Foundation

/// Erros de ESTRUTURA do convite (§19.13) — falha fechada, tipada. O serializer mapeia para
/// `BundleDecodeError.invalidInvite`; a assinatura é conferida à parte, pelo `InviteChain`.
enum InviteError: Error, Equatable {
    case badIDLength          // conviteID / usedConviteID ≠ 16 B
    case badOpeningCount      // ≠ 6 aberturas
    case badOpeningOrder      // ordem fixa: Clássico, Clássico, Compacto, Compacto, Quantum, Quantum
    case badSeries            // séries 1 e 2 em cada modo, nessa ordem
    case badSignatureLength   // ≠ 3373 B (composite da raiz)
    case badCommitmentLength  // commitment presente e ≠ 32 B (kind 0x04, TASK-76)
}

/// Chave pública de ABERTURA (§19.2): par KEM do modo, de uso único, só para iniciar sessão. Tipada pelo
/// CryptoKit — nunca bytes crus (§8). A P-256 vai COMPRIMIDA (33 B), como a `kemClassic` do bundle.
public enum InviteOpeningKey: Sendable {
    case classic(P256.KeyAgreement.PublicKey)        // modo 0x01, 33 B
    case compact(Curve25519.KeyAgreement.PublicKey)  // modo 0x02, 32 B
    case quantum(XWingMLKEM768X25519.PublicKey)      // modo 0x03, 1216 B

    public var modeTag: UInt8 {
        switch self {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
    }

    /// O modo da chave: o `CryptoMode` de quem encapsula e decapsula com ela (§19.16.1).
    var mode: CryptoMode {
        switch self {
        case .classic: .classic
        case .compact: .compact
        case .quantum: .quantum
        }
    }

    public var rawRepresentation: Data {
        switch self {
        case .classic(let k): k.compressedRepresentation
        case .compact(let k): k.rawRepresentation
        case .quantum(let k): k.rawRepresentation
        }
    }
}

extension InviteOpeningKey: Equatable {
    public static func == (a: InviteOpeningKey, b: InviteOpeningKey) -> Bool {
        a.modeTag == b.modeTag && a.rawRepresentation == b.rawRepresentation
    }
}

/// Uma abertura do convite: a chave do modo e a série (§19.13: 1 e 2 por modo).
public struct InviteOpening: Sendable, Equatable {
    public let key: InviteOpeningKey
    public let series: UInt32

    public init(key: InviteOpeningKey, series: UInt32) {
        self.key = key
        self.series = series
    }
}

extension InviteOpening {
    /// A `abertura_reposta` do corpo de sessão (§19.3, §19.15): `série(4 BE) ‖ pública do modo`, a pública no formato do convite (a
    /// P-256 comprimida). A chave é construída pelo CryptoKit e passa pela operação de prova da §19.16.11 antes de entrar no grafo;
    /// forma ou chave inválida ⇒ `nil`.
    @_spi(SealboxInternal) public init?(reposted: Data, mode: CryptoMode) {
        guard reposted.count > 4 else { return nil }
        let bytes = Data(reposted)
        let series = bytes.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let raw = Data(bytes.dropFirst(4))
        let key: InviteOpeningKey
        do {
            switch mode {
            case .classic: key = .classic(try P256.KeyAgreement.PublicKey(compressedRepresentation: raw))
            case .compact: key = .compact(try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw))
            case .quantum: key = .quantum(try XWingMLKEM768X25519.PublicKey(rawRepresentation: raw))
            }
            try SessionKEM.validate(key)
        } catch {
            return nil
        }
        self.init(key: key, series: series)
    }
}

/// O convite de pareamento (§19.2/§19.13): identificador, validade (emissão + 30 dias), o convite DO
/// OUTRO a que este bundle responde (16 × 0x00 = nenhum), o compromisso do código curto (`commitment`, 32 B, só no kind 0x04 do SBXB;
/// `nil` no 0x03 legado; TASK-76), as seis aberturas na ordem fixa, e a assinatura composite da raiz sobre o `InvitePayload`. O `init`
/// valida a ESTRUTURA (o que o decode estrito exige); a assinatura é conferida pelo `InviteChain`.
public struct Invite: Sendable, Equatable {
    public static let idLength = 16
    public static let signatureLength = 3373
    /// O compromisso do código curto (TASK-76, 76.3.2): o SHA3-256 de `PairingCommitment`, 32 B.
    public static let commitmentLength = 32
    public static let noUsedInviteID = Data(count: 16)
    /// A ordem fixa dos seis registros (§19.13): (modo, série).
    static let fixedOrder: [(mode: UInt8, series: UInt32)] = [(0x01, 1), (0x01, 2), (0x02, 1), (0x02, 2), (0x03, 1), (0x03, 2)]

    public let id: Data
    public let notAfter: UInt64
    public let usedInviteID: Data
    /// `nil` no convite legado (kind 0x03); 32 B no kind 0x04. Quem o assina é a raiz, no TBS do `InvitePayload` (domínio próprio).
    public let commitment: Data?
    public let openings: [InviteOpening]
    public let signature: Data

    public init(id: Data, notAfter: UInt64, usedInviteID: Data, commitment: Data? = nil, openings: [InviteOpening], signature: Data) throws {
        guard id.count == Self.idLength, usedInviteID.count == Self.idLength else { throw InviteError.badIDLength }
        guard commitment == nil || commitment?.count == Self.commitmentLength else { throw InviteError.badCommitmentLength }
        guard openings.count == Self.fixedOrder.count else { throw InviteError.badOpeningCount }
        for (opening, want) in zip(openings, Self.fixedOrder) {
            guard opening.key.modeTag == want.mode else { throw InviteError.badOpeningOrder }
            guard opening.series == want.series else { throw InviteError.badSeries }
        }
        guard signature.count == Self.signatureLength else { throw InviteError.badSignatureLength }
        self.id = id
        self.notAfter = notAfter
        self.usedInviteID = usedInviteID
        self.commitment = commitment
        self.openings = openings
        self.signature = signature
    }
}
