import Foundation
import CryptoKit

/// Derivação da sessão 1:1 (criptografia.md §19.4/§19.5). As constantes de `info` (F4/F5) como
/// `static let` de `Data`, e as funções puras: `sessionID`, `root`, `messageKey`, `nextChainKey`, `label`,
/// `openingLabel`, e as do passo alternado (§19.16.1): `initialChainKey`, `step`, `roundLabelKey`, `roundLabel`.
/// HKDF-SHA3-256 (Keccak — `decisoes/agilidade-do-hash.md`, 21/09) (CryptoKit, sem salt — a
/// régua do `QuantumHardwareEnvelope`). `ss_abertura` e `ss_rodada` são ENTRADAS (`Data`) — quem
/// encapsula é o HPKE que já existe; este bloco não faz KEM.
enum SessionDerivation {
    // ===== infos (F4/F5) — distintos entre si; infoChain é prefixo dos de direção e infoRound é prefixo de infoRoundKey
    // (inofensivos: o IKM difere — `CK` × `RK ‖ ss` num caso, `LK` × `RK` no outro, §19.5 e §19.16.1) =====

    static let infoLookup = Data("Sealbox v1 session lookup".utf8)
    static let infoRound = Data("Sealbox v1 session round".utf8)
    static let infoRoundKey = Data("Sealbox v1 session round key".utf8)
    static let infoOpening = Data("Sealbox v1 opening".utf8)
    static let infoSessionID = Data("Sealbox v1 session id".utf8)
    static let infoRoot = Data("Sealbox v1 root".utf8)
    static let infoChain = Data("Sealbox v1 chain".utf8)
    static let infoMsg = Data("Sealbox v1 msg".utf8)
    static let infoChainAToB = Data("Sealbox v1 chain A→B".utf8)
    static let infoChainBToA = Data("Sealbox v1 chain B→A".utf8)
    /// §19.18.2: o domínio do `idChave` da chave KEM estática do destinatário.
    static let infoEnvelopeKey = Data("Sealbox v1 envelope key".utf8)

    // ===== funções puras =====

    /// `id_sessão = HKDF(ss_abertura, "Sealbox v1 session id", 16)` (§19.5).
    static func sessionID(ss: Data) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ss), info: infoSessionID, outputByteCount: 16).withUnsafeBytes { Data($0) }
    }

    /// `RK₀ = HKDF(ss_abertura, "Sealbox v1 root")` (§19.5).
    static func root(ss: Data) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ss), info: infoRoot, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    /// Cadeia A→B da rodada 0 (§19.16.1): `HKDF(ss₀, "Sealbox v1 chain A→B", 32)` — do `ss₀`, nunca do `RK₀`: o `RK₀` fica
    /// guardado até o primeiro passo, e uma cadeia tirada dele reabriria as mensagens já lidas da rodada (F5).
    static func initialChainKey(ss: Data) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ss), info: infoChainAToB, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    /// Passo da rodada `n ≥ 1` (§19.16.1): `RKₙ = HKDF(RKₙ₋₁ ‖ ss, "Sealbox v1 root", 32)` e a cadeia de quem dá o passo,
    /// `HKDF(RKₙ₋₁ ‖ ss, "Sealbox v1 chain A→B" ou "Sealbox v1 chain B→A", 32)` — as duas do MESMO material, nunca a
    /// cadeia tirada do `RKₙ`, que fica guardado até o próximo passo (F5).
    static func step(rk: Data, ss: Data, direction: Direction) -> (rk: Data, ck: Data) {
        var ikm = Data(concatenating: [rk, ss])   // um buffer só, no tamanho exato: a raiz e o segredo do passo
        defer { ikm.secureScrub() }
        let material = SymmetricKey(data: ikm)
        let newRK = HKDF<SHA3_256>.deriveKey(inputKeyMaterial: material, info: infoRoot, outputByteCount: 32).withUnsafeBytes { Data($0) }
        let chainInfo = direction == .aToB ? infoChainAToB : infoChainBToA
        let ck = HKDF<SHA3_256>.deriveKey(inputKeyMaterial: material, info: chainInfo, outputByteCount: 32).withUnsafeBytes { Data($0) }
        return (newRK, ck)
    }

    /// Chave de rótulo da rodada (§19.16.1): `LKₙ = HKDF(RKₙ₋₁, "Sealbox v1 session round key", 32)` — da raiz ANTERIOR ao
    /// passo, que os dois lados têm antes de o passo existir.
    static func roundLabelKey(rk: Data) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: rk), info: infoRoundKey, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    /// `MKₙ = HKDF(CKₙ, "Sealbox v1 msg" ‖ id_sessão(16) ‖ rodada(4 BE) ‖ contador(4 BE))` (§19.5/§19.5b-2).
    static func messageKey(ck: Data, sessionID: Data, round: UInt32, counter: UInt32) -> Data {
        var info = Data(capacity: infoMsg.count + 16 + 4 + 4)
        info.append(infoMsg)
        info.append(sessionID)
        info.append(BE.u32(round))
        info.append(BE.u32(counter))
        return HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ck), info: info, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    /// `CKₙ₊₁ = HKDF(CKₙ, "Sealbox v1 chain")` (§19.5).
    static func nextChainKey(ck: Data) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ck), info: infoChain, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    // ===== §19.18: a chave estática no rótulo =====

    /// `idChave(modo, pública) = SHA3-256("Sealbox v1 envelope key" ‖ modo(1) ‖ LP(pública))`, 32 B (§19.18.2). `publicKey` são os
    /// bytes canônicos do §8 (`rawRepresentation`: P-256 comprimida 33 B, X25519 32 B, X-Wing 1216 B), nunca a x963. Nunca viaja.
    static func keyID(mode: CryptoMode, publicKey: Data) -> Data {
        var input = Data(capacity: infoEnvelopeKey.count + 1 + 4 + publicKey.count)
        input.append(infoEnvelopeKey)
        input.append(mode.tag)
        input.append(LengthPrefix.lp(publicKey))
        return Data(SHA3_256.hash(data: input))
    }

    /// O `info` de um domínio de rótulo com a chave (§19.18.3): `domínio ‖ contador(4 BE) ‖ idChave(32)`.
    private static func labelInfo(_ domain: Data, counter: UInt32, keyID: Data) -> Data {
        var info = Data(capacity: domain.count + 4 + keyID.count)
        info.append(domain)
        info.append(BE.u32(counter))
        info.append(keyID)
        return info
    }

    /// Rótulo de CADEIA ou de RODADA com a chave (§19.18.3), o domínio pela forma como no `label(ck:counter:form:)`.
    static func label(ck: Data, counter: UInt32, form: SessionForm, keyID: Data) -> Data {
        let info = labelInfo(form == .round ? infoRound : infoLookup, counter: counter, keyID: keyID)
        return HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ck), info: info, outputByteCount: 8).withUnsafeBytes { Data($0) }
    }

    /// Rótulo de RODADA com a chave (§19.18.3): `HKDF(LKₙ, "Sealbox v1 session round" ‖ contador(4 BE) ‖ idChave(32), 8)`.
    static func roundLabel(lk: Data, counter: UInt32, keyID: Data) -> Data {
        let info = labelInfo(infoRound, counter: counter, keyID: keyID)
        return HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: lk), info: info, outputByteCount: 8).withUnsafeBytes { Data($0) }
    }

    /// Rótulo de INÍCIO com a chave (§19.18.3): `HKDF(abertura_pública, "Sealbox v1 opening" ‖ contador(4 BE) ‖ idChave(32), 8)`.
    static func openingLabel(publicKey: Data, counter: UInt32, keyID: Data) -> Data {
        let info = labelInfo(infoOpening, counter: counter, keyID: keyID)
        return HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: publicKey), info: info, outputByteCount: 8).withUnsafeBytes { Data($0) }
    }

    /// A janela que toda abertura viva registra (§19.17.3, §60): os rótulos de início das posições `0…openingWindow − 1`.
    static let openingWindow: UInt32 = 10

    /// A janela à frente (§19.5, §19.16.5, §60): quantas posições a tabela cobre à frente de cada cadeia e domínio, a partir do contador
    /// esperado, e o tamanho da janela de RODADA do passo esperado.
    static let receiveWindow: UInt32 = 10

    /// A janela de `count` contadores a partir de `from` (§60.2 item 3, M3-01): o intervalo fechado `from…from + count − 1`, montado
    /// depois da guarda e sem `&+`, ou `nil` quando ele não cabe num `UInt32` (o contador perto de 2³²), e aí a janela fica como está. É
    /// o ponto único das janelas que a sessão monta a partir de um contador gravado: um `from..<(from &+ n)` dá a volta e derruba o processo.
    static func window(from: UInt32, count: UInt32) -> ClosedRange<UInt32>? {
        guard count > 0, from <= UInt32.max - (count - 1) else { return nil }
        return from...(from + (count - 1))
    }
}
