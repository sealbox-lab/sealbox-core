import CryptoKit
import Foundation

/// Erro do KEM da sessão (criptografia.md §19.16.11): a chave ou a encapsulação não é do modo. Um caso só; o cifrador traduz
/// pelo contexto.
enum SessionKEMError: Error, Equatable {
    case invalidKey
}

/// O KEM do modo na sessão 1:1 (§19.16.1, §19.16.11): DH efêmero cru no Clássico (P-256) e no Compacto (X25519), X-Wing no
/// Quantum. Puro, sem colaborador. A pública tipada é a `InviteOpeningKey`; no envelope a P-256 viaja na `x963Representation`
/// (65 B), e no convite, comprimida (33 B, §19.13). Todo segredo devolvido tem buffer próprio: quem chama zera.
enum SessionKEM {
    /// Encapsula contra uma pública do modo: a abertura do outro (início) ou a `ek_devida` (passo). `enc` é a pública efêmera no
    /// formato do envelope (Clássico e Compacto) ou a encapsulação do X-Wing (Quantum).
    static func encapsulate(to key: InviteOpeningKey) throws -> (enc: Data, ss: Data) {
        do {
            switch key {
            case .classic(let pub):
                let ephemeral = P256.KeyAgreement.PrivateKey()
                let ss = try ephemeral.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
                return (ephemeral.publicKey.x963Representation, ss)
            case .compact(let pub):
                let ephemeral = Curve25519.KeyAgreement.PrivateKey()
                let ss = try ephemeral.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
                return (ephemeral.publicKey.rawRepresentation, ss)
            case .quantum(let pub):
                let encapsulation = try pub.encapsulate()
                return (encapsulation.encapsulated, encapsulation.sharedSecret.withUnsafeBytes { Data($0) })
            }
        } catch {
            throw SessionKEMError.invalidKey
        }
    }

    /// Decapsula com a privada guardada: lança quando a encapsulação não é do modo (tamanho, ponto inválido, parte X25519 de
    /// ordem baixa — medido). Um `enc` X-Wing bem formado mas falso devolve outro segredo, e quem recusa é o AEAD.
    static func decapsulate(_ enc: Data, with dk: OpeningPrivateKey) throws -> Data {
        do {
            switch dk {
            case .classic(let k):
                let pub = try P256.KeyAgreement.PublicKey(x963Representation: enc)
                return try k.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
            case .compact(let k):
                let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: enc)
                return try k.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
            case .quantum(let k):
                return try k.decapsulate(enc).withUnsafeBytes { Data($0) }
            }
        } catch {
            throw SessionKEMError.invalidKey
        }
    }

    /// A pública de ratchet do envelope (`ek_inicial`, `ek_nova`, `ek_devida`) como chave tipada. O parse só confere a forma: o
    /// `init` do X25519 aceita os pontos de ordem baixa e o do X-Wing aceita 1.216 B quaisquer (medido) — quem recusa é o `validate`.
    static func ratchetPublicKey(_ ek: Data, mode: CryptoMode) throws -> InviteOpeningKey {
        do {
            switch mode {
            case .classic: return .classic(try P256.KeyAgreement.PublicKey(x963Representation: ek))
            case .compact: return .compact(try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ek))
            case .quantum: return .quantum(try XWingMLKEM768X25519.PublicKey(rawRepresentation: ek))
            }
        } catch {
            throw SessionKEMError.invalidKey
        }
    }

    /// A operação de prova descartada da §19.16.11, antes de a chave recebida entrar no estado: um DH com uma efêmera nova no
    /// Clássico e no Compacto, um `encapsulate()` no Quantum. O segredo de prova nunca vira `Data`.
    static func validate(_ key: InviteOpeningKey) throws {
        do {
            switch key {
            case .classic(let pub): _ = try P256.KeyAgreement.PrivateKey().sharedSecretFromKeyAgreement(with: pub)
            case .compact(let pub): _ = try Curve25519.KeyAgreement.PrivateKey().sharedSecretFromKeyAgreement(with: pub)
            case .quantum(let pub): _ = try pub.encapsulate()
            }
        } catch {
            throw SessionKEMError.invalidKey
        }
    }

    /// Um par de ratchet novo do modo: a privada no mesmo tipo da `dk` do estado (§19.14).
    static func generateRatchetKey(mode: CryptoMode) throws -> OpeningPrivateKey {
        switch mode {
        case .classic: return .classic(P256.KeyAgreement.PrivateKey())
        case .compact: return .compact(Curve25519.KeyAgreement.PrivateKey())
        case .quantum: return .quantum(try XWingMLKEM768X25519.PrivateKey())
        }
    }

    /// A pública de uma privada de ratchet no formato do envelope: 65 B na `x963Representation` (Clássico), 32 B (Compacto),
    /// 1.216 B (Quantum).
    static func envelopeBytes(of dk: OpeningPrivateKey) -> Data {
        switch dk {
        case .classic(let k): return k.publicKey.x963Representation
        case .compact(let k): return k.publicKey.rawRepresentation
        case .quantum(let k): return k.publicKey.rawRepresentation
        }
    }
}
