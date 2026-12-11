import CryptoKit
import Foundation

/// A camada de fora da mensagem de sessão (criptografia.md §19.18.1): o corpo interno selado por HPKE `mode_base` para a chave
/// KEM ESTÁTICA do destinatário no modo da sessão. Quem envia nunca teve a privada dela: pelo aparelho de quem enviou, o que ele
/// enviou não abre (G1). `info` próprio, distinto do regime de época (um cifrado de um regime nunca abre como o outro); AAD = os 14 B do
/// cabeçalho em claro. O segredo e o contexto de cada selagem vivem só dentro da chamada (§19.18.7 item 3).
enum SessionOuterLayer {
    static let info = Data("Sealbox v1 session envelope".utf8)

    /// O cabeçalho em claro, `magic ‖ rótulo ‖ enchimento` (14 B, §19.3): o que a camada de fora autentica como AAD.
    static func header(label: Data, filler: Data) -> Data {
        var h = Data(capacity: 14)
        h.append(SessionEnvelopeCodec.magic)
        h.append(label)
        h.append(filler)
        return h
    }

    /// Sela o corpo interno para a KEM estática do destinatário no modo; um HPKE novo a cada chamada.
    static func seal(body: Data, header: Data, recipient: KeyBundle, mode: CryptoMode) throws -> (encE: Data, ctE: Data) {
        let (encE, ctE) = try recipient.kemEncryptor(mode: mode).seal(
            ciphersuite: HPKEParameters.ciphersuite(for: mode), plaintext: body, info: info, authenticating: header)
        return (encE, ctE)
    }

    /// O pedido de abertura da camada de fora, para a privada estática da chave que o rótulo apontou (quem lê a chave abre com ela,
    /// TASK-134). O corpo aberto é segredo de quem chama: vai para um buffer zerável dele (§19.18.6, fase B).
    static func openRequest(encE: Data, ctE: Data, header: Data, mode: CryptoMode) -> HPKEOpenRequest {
        HPKEOpenRequest(ciphersuite: HPKEParameters.ciphersuite(for: mode), encapsulatedKey: encE, ciphertext: ctE, info: info, aad: header)
    }
}

/// O wire de fora (§19.18.1): `[magic:4][rótulo:8][enchimento:2][encE:NencE][ctELength:4 BE][ctE:ctELength]`.
struct SessionOuterWire: Sendable, Equatable {
    let label: Data   // 8 B
    let filler: Data  // 2 B
    let encE: Data    // NencE do modo
    let ctE: Data     // o único campo variável
}

/// Encode/decode do wire de fora — decode estrito e posicional; o modo vem de fora (da tabela, §19.18.6 fase A).
struct SessionOuterCodec {
    /// `NencE` por modo (§19.18.1): 65 (P-256), 32 (X25519), 1120 (X-Wing) — o `enc` do HPKE da KEM estática.
    static func encSize(mode: CryptoMode) -> Int {
        switch mode {
        case .classic: 65
        case .compact: 32
        case .quantum: 1120
        }
    }

    func encode(_ w: SessionOuterWire, mode: CryptoMode) throws -> Data {
        guard w.label.count == 8, w.filler.count == 2, w.encE.count == Self.encSize(mode: mode) else {
            throw SessionEnvelopeError.badLength
        }
        var out = SessionOuterLayer.header(label: w.label, filler: w.filler)
        out.append(w.encE)
        out.append(BE.u32(UInt32(w.ctE.count)))
        out.append(w.ctE)
        return out
    }

    func decode(_ wire: Data, mode: CryptoMode) throws -> SessionOuterWire {
        var r = ByteReader(wire, overread: SessionEnvelopeError.short)
        guard try r.readBytes(4) == SessionEnvelopeCodec.magic else { throw SessionEnvelopeError.badMagic }
        let label = try r.readBytes(8)
        let filler = try r.readBytes(2)
        let encE = try r.readBytes(Self.encSize(mode: mode))
        let ctE = try r.readBytes(Int(try r.readUInt32()))
        guard r.isAtEnd else { throw SessionEnvelopeError.trailingBytes }
        return SessionOuterWire(label: label, filler: filler, encE: encE, ctE: ctE)
    }
}
