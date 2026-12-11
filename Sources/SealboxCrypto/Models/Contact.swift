import CryptoKit
import Foundation

/// Estado de confiança de um contato — TOFU sobre a identidade-raiz (criptografia.md §11).
public enum VerificationState: Sendable, Equatable, Hashable {
    case verified
    case unverified
}

/// COMO o pareamento aconteceu (WF 2.x/10.1 — "Adicionado em X · presencial"): presencial
/// (QR, 2.2A) ou à distância (2.2B). Opcional no modelo: grafos antigos não o têm.
public enum PairingOrigin: String, Sendable, Equatable, Codable, Hashable {
    case presential
    case remote
}

/// Visão pública de um contato pareado. O material de chave (o `KeyBundle` dele) vive
/// no kit; a view recebe só o que exibe. api-superficie-kit.md.
public struct Contact: Sendable, Equatable, Hashable {
    public let id: UUID
    public let name: String
    public let verificationState: VerificationState
    /// Modo do bundle pareado do contato.
    public let hardwareMode: HardwareMode

    // --- Sincronização (criptografia.md §11) ---
    // Os campos de epoch viajam no value type desde já (fiéis à api 06/06); a LÓGICA
    // que os atualiza (rotação/sincronização) é da Fase 4.

    /// `certEpoch` das chaves DELE que eu adotei.
    public let theirCertEpoch: UInt32
    /// `certEpoch` das MINHAS chaves que acredito que ele tem.
    public let myEpochKnownToThem: UInt32
    /// Ele está usando uma chave minha antiga → sugerir sincronização explícita.
    public let isStaleOnMyKeys: Bool
    /// §50: o aparelho não sabe se as chaves deste contato ainda valem — o contato veio de um restore (o pacote não traz prova de frescor) e
    /// ainda não respondeu a um convite meu novo. Enquanto ligada o app não abre mensagem assinada por ele (retida) nem envia a ele; só o
    /// `importPairing` que dá `.paired` a desliga. O valor aqui é um retrato: quem decide é a loja (`ContactStore.requireConfirmed`).
    public let awaitingConfirmation: Bool

    // --- Histórico (R2, WF 7.1/10.1) — local, NÃO viaja no backup (formato E intacto) ---
    /// Epoch-segundos do pareamento (nil em grafos pré-R2).
    public let addedAt: UInt64?
    /// Epoch-segundos da verificação humana (nil = nunca verificado neste aparelho).
    public let verifiedAt: UInt64?
    /// Como o pareamento aconteceu (nil em grafos pré-R2).
    public let origin: PairingOrigin?
    /// TASK-144: a digital da raiz fixada (o hex do SHA3-256 do `encodeIdentity`, a mesma do `contactFingerprint(id:)`), calculada no MESMO decode do
    /// grafo que deu este contato: a lista a desenha sem reler o grafo por linha. Retrato daquela leitura, como os outros campos (a raiz não gira, §11).
    /// nil = o contato não veio do grafo (montado à mão, ou o remetente do decifrar com o grafo ilegível).
    public let fingerprint: String?

    /// id DETERMINÍSTICO da identidade-raiz (SHA3-256 do `encodeIdentity`, prefixo 16B → UUID):
    /// 1 raiz = 1 contato — re-parear a mesma pessoa acha o registro existente. Dono único
    /// (DRY F4.3 — 2º consumidor: `AppGroupContactStore.insert`; o 1º, `MessageCipher`, delega).
    @_spi(SealboxInternal) public static func deterministicID(forEncodedRoot encoded: Data) -> UUID {
        let h = Data(SHA3_256.hash(data: encoded).prefix(16))
        return UUID(uuid: (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
                           h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]))
    }

    public init(
        id: UUID,
        name: String,
        verificationState: VerificationState,
        hardwareMode: HardwareMode,
        theirCertEpoch: UInt32,
        myEpochKnownToThem: UInt32,
        isStaleOnMyKeys: Bool,
        awaitingConfirmation: Bool = false,
        addedAt: UInt64? = nil,
        verifiedAt: UInt64? = nil,
        origin: PairingOrigin? = nil,
        fingerprint: String? = nil
    ) {
        self.id = id
        self.name = name
        self.verificationState = verificationState
        self.hardwareMode = hardwareMode
        self.theirCertEpoch = theirCertEpoch
        self.myEpochKnownToThem = myEpochKnownToThem
        self.isStaleOnMyKeys = isStaleOnMyKeys
        self.awaitingConfirmation = awaitingConfirmation
        self.addedAt = addedAt
        self.verifiedAt = verifiedAt
        self.origin = origin
        self.fingerprint = fingerprint
    }
}
