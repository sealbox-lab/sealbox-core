import CryptoKit
import Foundation

/// Erros do envelope SEP — falha FECHADA, tipada (o N36 afirma o tipo; o boundary não vaza erro cru).
enum QuantumHardwareEnvelopeError: Error, Equatable {
    case sealFailed   // inatingível por construção (nonce default 12B ⇒ combined existe); guard anti-regressão
    case openFailed   // tag/AAD/chave/formato inválido — QUALQUER falha de abertura colapsa aqui
}

/// A camada externa do version 0x04 (§7 "Camada de hardware"): cifra o `ct_hpke` do X-Wing sob uma
/// chave derivada do shared secret da `kemQuantumHW` (ML-KEM768-SEP). Composição de NATIVOS
/// (HKDF-SHA3-256 + AES-256-GCM) — zero primitiva nova; o que é nosso é a fiação + o N36.
///
///   K_env    = HKDF-SHA3-256(ikm: ss_sep, info: "Sealbox v1 SEP envelope" ‖ enc_sep, L = 32)
///   outer_ct = AES.GCM.seal(ct_hpke, using: K_env, authenticating: aad).combined
///              // combined = nonce(12) ‖ ct ‖ tag(16) — mesmo layout do backup §12
///
/// `enc_sep` no `info` = binding GHP (PKC 2018): o X-Wing pôde omitir o ct do KDF por prova FO
/// própria — sem essa prova publicada p/ o `SecureEnclave.MLKEM768`, incluir é o conservador (§7).
/// A AAD é o header de 10B do SBX1 (dono único: `SBX1Codec.aad`). O cross-binding das DUAS camadas: o fio pela AAD e pelo
/// HKDF do `enc_sep`; o `enc_xw` e o `enc_sep` pela assinatura de operação DENTRO do cifrado, conferida depois de abrir (TASK-130).
struct QuantumHardwareEnvelope: QuantumHardwareEnveloping {
    private static let info = Data("Sealbox v1 SEP envelope".utf8)

    private static func envelopeKey(ss: SymmetricKey, enc: Data) -> SymmetricKey {
        HKDF<SHA3_256>.deriveKey(inputKeyMaterial: ss, info: Self.info + enc, outputByteCount: 32)
    }

    /// Lado remetente. Nonce fresco do CryptoKit a cada chamada (nunca reutilizado, N4).
    func seal(_ ctHPKE: Data, ss: SymmetricKey, enc: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(ctHPKE, using: Self.envelopeKey(ss: ss, enc: enc), authenticating: aad)
        guard let combined = box.combined else { throw QuantumHardwareEnvelopeError.sealFailed }
        return combined
    }

    /// Lado destinatário. Falha FECHADA: formato, tag, AAD ou chave inválida ⇒ `.openFailed` —
    /// nada distingue os casos na fronteira (sem oráculo de qual camada/causa falhou).
    func open(_ outerCT: Data, ss: SymmetricKey, enc: Data, aad: Data) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: outerCT)
            return try AES.GCM.open(box, using: Self.envelopeKey(ss: ss, enc: enc), authenticating: aad)
        } catch {
            throw QuantumHardwareEnvelopeError.openFailed
        }
    }
}
