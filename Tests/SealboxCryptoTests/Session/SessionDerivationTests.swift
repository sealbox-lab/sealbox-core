import Testing
import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport

/// Bloco D1 — derivação da sessão 1:1 (criptografia.md §19.4/§19.5). Cada função é determinística
/// e muda com cada entrada (ss, id, rodada, contador, forma). Rótulo de cadeia ≠ rótulo de rodada
/// para o mesmo (ck, contador). Rótulo do início depende da pública e do contador (§19.17.3). `info`s distintos entre si
/// (os prefixos que existem são inofensivos: o IKM difere, §19.5 e §19.16.1). As cadeias saem do material do passo e do
/// `ss₀`, nunca da raiz guardada (§19.16.1, F5).
@Suite("SessionDerivation (D1, §19.4/§19.5)")
struct SessionDerivationTests {
    private func rand(_ n: Int, using rng: inout SplitMix64) -> Data {
        Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }

    // ===== determinística =====

    @Test("sessionID — determinística (mesma ss → mesmo id)")
    func sessionIDDeterministic() {
        var rng = SplitMix64(state: 0xD101)
        let ss = rand(32, using: &rng)
        #expect(SessionDerivation.sessionID(ss: ss) == SessionDerivation.sessionID(ss: ss))
    }

    @Test("sessionID — muda com a ss")
    func sessionIDChangesWithSS() {
        var rng = SplitMix64(state: 0xD102)
        let ss1 = rand(32, using: &rng)
        let ss2 = rand(32, using: &rng)
        #expect(SessionDerivation.sessionID(ss: ss1) != SessionDerivation.sessionID(ss: ss2))
    }

    @Test("root — determinística e muda com a ss")
    func root() {
        var rng = SplitMix64(state: 0xD103)
        let ss = rand(32, using: &rng)
        #expect(SessionDerivation.root(ss: ss) == SessionDerivation.root(ss: ss))
        let ss2 = rand(32, using: &rng)
        #expect(SessionDerivation.root(ss: ss) != SessionDerivation.root(ss: ss2))
    }

    // ===== passo alternado (§19.16.1): as cadeias saem do material do passo e do ss₀, nunca da raiz guardada (F5) =====

    /// A fórmula da spec recalculada direto no CryptoKit: o veredito vem da §19.16.1, não da função testada.
    private func hkdf(_ key: Data, _ info: Data, _ n: Int) -> Data {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key), info: info, outputByteCount: n).withUnsafeBytes { Data($0) }
    }

    @Test("initialChainKey — é HKDF(ss₀, chain A→B), e NÃO a cadeia tirada do RK₀ guardado (F5)")
    func initialChainKeyComesFromSS() {
        var rng = SplitMix64(state: 0xD104)
        let ss = rand(32, using: &rng)
        let ck = SessionDerivation.initialChainKey(ss: ss)
        #expect(ck == hkdf(ss, SessionDerivation.infoChainAToB, 32))
        #expect(ck != hkdf(SessionDerivation.root(ss: ss), SessionDerivation.infoChainAToB, 32), "a cadeia saiu do RK₀")
    }

    @Test("step — RKₙ e CK saem de RKₙ₋₁ ‖ ss; o CK NÃO é o tirado do RKₙ (F5); a direção e o ss mudam o resultado")
    func stepChainComesFromStepMaterial() {
        var rng = SplitMix64(state: 0xD105)
        let rk = rand(32, using: &rng)
        let ss = rand(32, using: &rng)
        let (newRK, ck) = SessionDerivation.step(rk: rk, ss: ss, direction: .bToA)
        #expect(newRK == hkdf(rk + ss, SessionDerivation.infoRoot, 32))
        #expect(ck == hkdf(rk + ss, SessionDerivation.infoChainBToA, 32))
        #expect(ck != hkdf(newRK, SessionDerivation.infoChainBToA, 32), "a cadeia saiu do RK novo")
        #expect(SessionDerivation.step(rk: rk, ss: ss, direction: .aToB).ck != ck)
        #expect(SessionDerivation.step(rk: rk, ss: rand(32, using: &rng), direction: .bToA).rk != newRK)
    }

    @Test("roundLabelKey e roundLabel — LK = HKDF(rk, round key, 32); rótulo = HKDF(LK, round ‖ contador ‖ idChave, 8), que muda com o contador, a LK e a chave (§19.18.3)")
    func roundLabels() {
        var rng = SplitMix64(state: 0xD10B)
        let rk = rand(32, using: &rng)
        let lk = SessionDerivation.roundLabelKey(rk: rk)
        let k1 = rand(32, using: &rng), k2 = rand(32, using: &rng)
        #expect(lk == hkdf(rk, SessionDerivation.infoRoundKey, 32))
        let label0 = SessionDerivation.roundLabel(lk: lk, counter: 0, keyID: k1)
        #expect(label0 == hkdf(lk, SessionDerivation.infoRound + BE.u32(0) + k1, 8))
        #expect(label0 != SessionDerivation.roundLabel(lk: lk, counter: 1, keyID: k1))
        #expect(label0 != SessionDerivation.roundLabel(lk: rand(32, using: &rng), counter: 0, keyID: k1))
        #expect(label0 != SessionDerivation.roundLabel(lk: lk, counter: 0, keyID: k2))
    }

    @Test("messageKey — muda com cada entrada (ck, id, rodada, contador)")
    func messageKey() {
        var rng = SplitMix64(state: 0xD106)
        let ck = rand(32, using: &rng)
        let id = rand(16, using: &rng)
        let mk1 = SessionDerivation.messageKey(ck: ck, sessionID: id, round: 0, counter: 0)
        let mk2 = SessionDerivation.messageKey(ck: ck, sessionID: id, round: 0, counter: 1)
        let mk3 = SessionDerivation.messageKey(ck: ck, sessionID: id, round: 1, counter: 0)
        let ck2 = rand(32, using: &rng)
        let mk4 = SessionDerivation.messageKey(ck: ck2, sessionID: id, round: 0, counter: 0)
        let id2 = rand(16, using: &rng)
        let mk5 = SessionDerivation.messageKey(ck: ck, sessionID: id2, round: 0, counter: 0)
        #expect(mk1 != mk2)
        #expect(mk1 != mk3)
        #expect(mk1 != mk4)
        #expect(mk1 != mk5)
    }

    @Test("messageKey — o valor exato da entrada fixa é o do oráculo V8 (Go): o info é infoMsg ‖ id ‖ rodada ‖ contador (§19.5)")
    func messageKeyVectorV8() {
        let ck = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                       0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20])
        let id = Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        // Vetor do oráculo Go independente (V8 — `verify/internal/derivation`, o caso fixo do `casoDe("messageKey")`,
        // round 1, count 2), extraído por comando em 01/10/2026, na roda do item 25 do M1.
        let esperado = Data([0x25, 0x4e, 0xe5, 0x53, 0x41, 0x03, 0x1e, 0xf8, 0xcc, 0xd4, 0x68, 0x49, 0x6d, 0xef, 0x13, 0xe6,
                             0xa9, 0x95, 0x37, 0x95, 0x4b, 0x38, 0xf5, 0x57, 0x63, 0x9f, 0x0d, 0x90, 0xc9, 0x46, 0xbe, 0x50])
        #expect(SessionDerivation.messageKey(ck: ck, sessionID: id, round: 1, counter: 2) == esperado)
    }

    @Test("nextChainKey — muda com o ck")
    func nextChainKey() {
        var rng = SplitMix64(state: 0xD107)
        let ck1 = rand(32, using: &rng)
        let ck2 = rand(32, using: &rng)
        #expect(SessionDerivation.nextChainKey(ck: ck1) != SessionDerivation.nextChainKey(ck: ck2))
    }

    // ===== rótulos: domínio distinto (§19.4) e a chave estática (§19.18.3) =====

    @Test("label — cadeia ≠ rodada para o mesmo (ck, contador, chave); 8 B")
    func labelDistinctDomains() {
        var rng = SplitMix64(state: 0xD108)
        let ck = rand(32, using: &rng), k = rand(32, using: &rng)
        let l1 = SessionDerivation.label(ck: ck, counter: 0, form: .chain, keyID: k)
        let l2 = SessionDerivation.label(ck: ck, counter: 0, form: .round, keyID: k)
        #expect(l1 != l2)
        #expect(l1.count == 8)
        #expect(l2.count == 8)
        #expect(l1 == hkdf(ck, SessionDerivation.infoLookup + BE.u32(0) + k, 8))
    }

    @Test("label — muda com o contador e com a chave (§19.18.3: sem o idChave, as chaves vivas dariam o mesmo rótulo)")
    func labelChangesWithCounterAndKey() {
        var rng = SplitMix64(state: 0xD109)
        let ck = rand(32, using: &rng), k1 = rand(32, using: &rng), k2 = rand(32, using: &rng)
        let l1 = SessionDerivation.label(ck: ck, counter: 0, form: .chain, keyID: k1)
        #expect(l1 != SessionDerivation.label(ck: ck, counter: 1, form: .chain, keyID: k1))
        #expect(l1 != SessionDerivation.label(ck: ck, counter: 0, form: .chain, keyID: k2))
    }

    @Test("openingLabel — 8 B, função da pública, do contador e da chave: muda com cada um (§19.17.3, §19.18.3)")
    func openingLabel() {
        var rng = SplitMix64(state: 0xD10A)
        let pk1 = rand(32, using: &rng), pk2 = rand(32, using: &rng)
        let k1 = rand(32, using: &rng), k2 = rand(32, using: &rng)
        let base = SessionDerivation.openingLabel(publicKey: pk1, counter: 0, keyID: k1)
        #expect(base == SessionDerivation.openingLabel(publicKey: pk1, counter: 0, keyID: k1))
        #expect(base != SessionDerivation.openingLabel(publicKey: pk2, counter: 0, keyID: k1))
        #expect(base != SessionDerivation.openingLabel(publicKey: pk1, counter: 1, keyID: k1))
        #expect(base != SessionDerivation.openingLabel(publicKey: pk1, counter: 0, keyID: k2))
        #expect(base.count == 8)
        #expect(base == hkdf(pk1, SessionDerivation.infoOpening + BE.u32(0) + k1, 8))
    }

    @Test("idChave — SHA3-256(\"Sealbox v1 envelope key\" ‖ modo(1) ‖ LP(pública)), 32 B; muda com o modo e com a pública (§19.18.2)")
    func keyID() {
        var rng = SplitMix64(state: 0xD10C)
        let pk = rand(32, using: &rng)
        let id = SessionDerivation.keyID(mode: .compact, publicKey: pk)
        #expect(id.count == 32)
        #expect(id == Data(SHA3_256.hash(data: SessionDerivation.infoEnvelopeKey + Data([0x02]) + BE.u32(32) + pk)))
        #expect(id != SessionDerivation.keyID(mode: .classic, publicKey: pk))
        #expect(id != SessionDerivation.keyID(mode: .compact, publicKey: rand(32, using: &rng)))
    }

    // (O KAT de cinco vetores do rótulo de início sem chave saiu com a fórmula (§19.18.3): a conformidade das fórmulas com a chave é
    // a do oráculo — `DerivationOracleTests` confrontado com a implementação Go escrita da spec, `verify derivation`.)

    @Test("§60 (T1) — as três grandezas: a janela da abertura O = 10, a janela à frente W = 10, o orçamento B = 10 por rodada e 20 por sessão; e as relações que o código supõe: O ≤ W, O − 1 ≤ B, W − 1 ≤ B")
    func openingWindow() {
        let o = SessionDerivation.openingWindow, w = SessionDerivation.receiveWindow
        let b = StoredSession.maxSkippedPerRound
        #expect(o == 10 && w == 10 && b == 10)
        #expect(StoredSession.maxSkipped == 20)
        // O ≤ W: senão o intervalo fechado do `acceptStart` derruba o processo no aceite do contador 0 (§60.2 item 1)
        #expect(o <= w)
        // O − 1 ≤ B: as puladas do primeiro início cabem no orçamento que o `validate` impõe
        #expect(Int(o) - 1 <= b)
        // W − 1 ≤ B: a guarda da fundação da época segue só defesa em profundidade
        #expect(Int(w) - 1 <= b)
    }

    // ===== infos: distintos (os prefixos que existem são inofensivos: o comentário dos infos em `SessionDerivation`; G4 r33, K-diff-4) =====

    @Test("infos — distintos dois a dois")
    func infosDistinct() {
        let infos = [
            SessionDerivation.infoLookup,
            SessionDerivation.infoRound,
            SessionDerivation.infoRoundKey,
            SessionDerivation.infoOpening,
            SessionDerivation.infoSessionID,
            SessionDerivation.infoRoot,
            SessionDerivation.infoChain,
            SessionDerivation.infoMsg,
            SessionDerivation.infoChainAToB,
            SessionDerivation.infoChainBToA,
            SessionDerivation.infoEnvelopeKey,
        ]
        for i in 0..<infos.count {
            for j in 0..<infos.count where i != j {
                #expect(infos[i] != infos[j])
            }
        }
    }
}
