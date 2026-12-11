import Foundation

/// Chaves de operação rotacionáveis (§11; api-superficie). v1 é ROTATE-ONLY — `dropKey` ADIADO
/// (decisão 262b7fe: exigiria v2 do wire SBXB + regra de dropabilidade; o §8 atual crava keyCount
/// fixo por modo). String raw = a serialização do índice de rotação.
public enum RotatableKey: String, Sendable, Codable, CaseIterable, Equatable {
    case kemQuantum
    case kemClassic
    case kemCompact
    case signQuantum
    case signClassic
    case kemQuantumHW   // só existe no modo Hardware (§6/§7 0x04); rotaciona como as demais (§11)

    /// As chaves de operação que EXISTEM no modo (dono único): todas, menos a `kemQuantumHW` fora do `.hardware` —
    /// rotacioná-la num bundle software lança `keyNotInBundle`. O índice de rotação nasce daqui e a renovação do app pede isto.
    public static func operationKeys(for mode: HardwareMode) -> Set<RotatableKey> {
        Set(allCases.filter { $0 != .kemQuantumHW || mode == .hardware })
    }
}

public typealias OldKeyID = UUID

/// Key-update da sincronização EXPLÍCITA (§11): o cert-object (SBXB kind 0x02) em CLARO como
/// texto colável — chave pública não precisa de sigilo; quem autentica é a assinatura da raiz
/// (validada na ADOÇÃO contra a raiz fixada). base64url — o alfabeto da casa (F4.1).
public struct KeyUpdate: Equatable {
    public let text: String   // base64url do cert-object — pronto pro clipboard
    public init(text: String) { self.text = text }
}

/// O que o STORE sabe de uma KEM retida (material + épocas). A POLÍTICA (timer 30d, trava,
/// `rotatedAt` durável no grafo) é do `KeyRotation` (F4.4c), que enriquece isto em `OldKeyStatus`.
@_spi(SealboxInternal) public struct RetainedKEMKey: Equatable {
    // Campos públicos-SPI: a fachada (SealboxKitCore) os lê pelo `RotatableKeyStore`, de outro módulo (o portão da decifra, §22.14.2, lê o
    // `id`) — o construtor memberwise segue interno, só usado dentro do SealboxCrypto.
    @_spi(SealboxInternal) public let id: OldKeyID
    @_spi(SealboxInternal) public let key: RotatableKey
    let introducedAtEpoch: UInt32
    let retiredAtEpoch: UInt32
}

/// Status de uma KEM antiga retida, para a UI (api-superficie; exclusão com trava §11/§17).
public struct OldKeyStatus: Equatable {
    public let id: OldKeyID
    public let key: RotatableKey
    public let introducedAtEpoch: UInt32
    public let stillUsedByContacts: Int?  // N contatos abaixo do epoch introdutor OU com a flag `isStaleOnMyKeys`; nil = não lido (grafo ilegível, ou não contado — §57); 0 = lido, ninguém depende
    public let rotatedAt: Date            // instante LOCAL da rotação, ou o agora da purga que a grampeou (§41) (no GRAFO — durável a restore; a exceção é a retida que o pacote ainda publicava, cujo relógio começa no restore, §39.5)
    public let daysUntilExpiry: Int       // RETENTION_DAYS(30) − idade; ≤0 ⇒ apaga MESMO com contato preso
    /// §19.18.8: as sessões com posição viva registrada nesta KEM — as mensagens de sessão que ainda chegarem nela não abrem se ela sair
    /// antes. Quem preenche é a fachada, que lê o estado de sessão;
    /// a rotação sozinha não o conhece (nil = não lida, §51; 0 = lida, nenhuma).
    public internal(set) var sessoesVivasNaChave: Int? = nil
    /// §22.3 — o predicado "vencida", lido pela purga (`KeyRotation.purgeExpired`) e pela decifra, antes de rotear; chama o dono do limite, abaixo.
    @_spi(SealboxInternal) public var isExpired: Bool { Self.isExpired(daysUntilExpiry: daysUntilExpiry) }
    /// O `<= 0` (R13.2, §22.14.4): o dono único do limite, também para quem não tem o `OldKeyStatus` (o burn por nome com o índice ilegível).
    @_spi(SealboxInternal) public static func isExpired(daysUntilExpiry: Int) -> Bool { daysUntilExpiry <= 0 }

    /// A mesma, com a contagem das sessões vivas na chave (§19.18.8).
    @_spi(SealboxInternal) public func comSessoesVivas(_ n: Int?) -> OldKeyStatus {
        var copy = self
        copy.sessoesVivasNaChave = n
        return copy
    }
}

/// Uma chave KEM estática viva de um modo (§19.18.2): a pública nos bytes canônicos do §8 (a P-256 comprimida, 33 B), o
/// `idChave` dela e a época em que foi introduzida — por onde a privada se resolve (`hpkeOpen(forMode:atEpoch:_:context:)`). Só
/// públicas: nada aqui pede biometria.
@_spi(SealboxInternal) public struct ChaveViva: Equatable, Sendable {
    public let modo: CryptoMode
    public let publica: Data
    public let idChave: Data
    public let introduzidaEm: UInt32

    public init(modo: CryptoMode, publica: Data, idChave: Data, introduzidaEm: UInt32) {
        self.modo = modo
        self.publica = publica
        self.idChave = idChave
        self.introduzidaEm = introduzidaEm
    }
}
