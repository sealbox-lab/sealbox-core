import Foundation

/// Erros do codec do envelope de sessão (§19.3) — falha FECHADA, tipada. O decode é ESTRITO e
/// posicional: parse posicional, `ciphertext+tag` é o único campo variável, nada vem depois do
/// último campo da forma. A forma e o modo vêm de FORA (da tabela) — o codec nunca os infere.
enum SessionEnvelopeError: Error, Equatable {
    case badMagic       // magic ≠ `SBX1`
    case short          // wire curto: `ctLength` estourado ou buffer menor que o header
    case badLength      // campo de tamanho fixo com comprimento errado (ek/enc/sig)
    case trailingBytes  // byte depois do último campo da forma
    case formMismatch(SessionForm) // o wire não é da forma pedida (tamanhos não batem, §19.3)
}

/// Encode/decode binário do corpo interno da mensagem de sessão 1:1 (§19.3, §19.18.1) e a AAD da camada de dentro. O wire é a
/// camada de fora (`SessionOuterCodec`): o cabeçalho `magic ‖ rótulo ‖ enchimento` — o magic `SBX1` do regime de época, e os 10 B seguintes
/// no lugar dos que, no regime de época, são `version‖flags‖recipientEpoch` e o começo do `enc` (§7); o regime é visível a um observador
/// (§19.3, decisão de 15/10) — e o corpo selado. O `SessionRoot`/`SessionChain` produzem
/// `MK`/rótulos, o AEAD cifra, este faz o binário do corpo. Tamanhos fixos por modo (`sizes`); `ctLength` é o único campo variável.
/// **O encode é throwing** (forma inconsistente com os opcionais falha fechado).
struct SessionEnvelopeCodec {
    static let magic = Data("SBX1".utf8) // 4B ASCII — o MESMO do regime de época (§19.3)

    /// `(Nek, Nenc, Nsig)` por modo (§19.3): X-Wing 1216/1120/3309, P-256 65/65/64,
    /// X25519 32/32/64. `Nsig` é o tamanho da assinatura do início, que viaja DENTRO do cifrado (§19.17.1).
    static func sizes(mode: CryptoMode) -> (ek: Int, enc: Int, sig: Int) {
        switch mode {
        case .quantum: return (1216, 1120, 3309)
        case .classic: return (65, 65, 64)
        case .compact: return (32, 32, 64)
        }
    }

    /// AAD da mensagem de sessão = `magic ‖ rótulo ‖ enchimento` (14 B, literal on-the-wire) mais, na rodada, `‖ enc ‖ ek_nova`
    /// (§19.16.3) e, no início, `‖ enc ‖ ek_inicial` (§19.17.1: a assinatura deixou de cobrir os bytes do fio, e quem os amarra é o
    /// AEAD). Contador, rodada e id de sessão NÃO entram — entram no `info` da `MK`, que o receptor monta da tabela.
    static func aad(_ e: SessionEnvelope) -> Data {
        let ek = e.form == .round ? e.ekNew : e.form == .opening ? e.ekInitial : nil
        var h = Data(capacity: 14 + (e.enc?.count ?? 0) + (ek?.count ?? 0))
        h.append(Self.magic)
        h.append(e.label)
        h.append(e.filler)
        if e.form != .chain, let enc = e.enc, let ek {
            h.append(enc)
            h.append(ek)
        }
        return h
    }

    /// O corpo interno (§19.18.1): a mensagem sem os 14 B do cabeçalho — `[enc][ek][ctLength][ct]` pela forma. É o plaintext da
    /// camada de fora; a AAD da camada de dentro continua a de `aad(_:)`, com o cabeçalho.
    func encodeBody(_ e: SessionEnvelope, mode: CryptoMode) throws -> Data {
        let s = Self.sizes(mode: mode)
        // a presença de cada campo pela forma é do `init` do envelope; aqui, os tamanhos do modo
        switch e.form {
        case .chain:
            break
        case .round:
            guard e.enc?.count == s.enc, e.ekNew?.count == s.ek else { throw SessionEnvelopeError.formMismatch(.round) }
        case .opening:
            guard e.enc?.count == s.enc, e.ekInitial?.count == s.ek else { throw SessionEnvelopeError.formMismatch(.opening) }
        }
        // o corpo interno é segredo nosso (§19.18.6): um buffer só, no tamanho exato (`Data(concatenating:)`); quem o sela o zera
        // rodada: enc ‖ ek_nova (autenticadas pela AAD); início: enc ‖ ek_inicial. O ctLength delimita o único campo variável, e no
        // início a assinatura vai dentro do cifrado (§19.17.1)
        let fields = [e.enc, e.ekNew, e.ekInitial].compactMap { $0 }
        return Data(concatenating: fields + [BE.u32(UInt32(e.ciphertext.count)), e.ciphertext])
    }

    /// Decode ESTRITO do corpo interno pela forma que a tabela diz (§19.18.1), com o rótulo e o enchimento do cabeçalho. O corpo é
    /// segredo nosso (§19.18.6): lido no lugar pelo `PlaintextReader` (o `ByteReader` o copiaria para um array que morre sem
    /// zeragem), em duas passadas — a primeira só por índices, a segunda, que copia, só depois de o corpo inteiro valer (e, se ainda
    /// assim falhar, zera o que copiou): nenhum caminho de erro fica com um campo copiado. Cada campo sai numa cópia com buffer próprio, que quem recebe o
    /// envelope zera (`SessionEnvelope.scrub`).
    func decodeBody(_ body: Data, label: Data, filler: Data, as form: SessionForm, mode: CryptoMode,
                    buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> SessionEnvelope {
        let s = Self.sizes(mode: mode)
        let fixed = form == .chain ? [] : [s.enc, s.ek]   // rodada: enc ‖ ek_nova; início: enc ‖ ek_inicial; cadeia: nenhum
        var r = PlaintextReader(body, overread: SessionEnvelopeError.short, buffers: buffers)
        // 1ª passada. O over-read de um campo fixo ou do ctLength é a assinatura de um corpo CURTO demais para a forma pedida (o vazio; a cadeia de
        // cifrado pequeno lida como rodada ou início) — então ⇒ `formMismatch` com a forma pedida (a tabela já disse a forma; o wire não é dela). Um corpo que cobre os
        // campos fixos (a rodada lida como cadeia) não estoura aqui: o ctLength sai dos 4 primeiros bytes do enc, e a falha vem do cifrado — `short`
        // (estoura) ou `trailingBytes` (sobra) —, sempre fechada (G0138).
        var probe = r
        let ctLength: Int
        do {
            for n in fixed { try probe.skip(n) }
            ctLength = Int(try probe.readUInt32())
        } catch is SessionEnvelopeError {
            throw SessionEnvelopeError.formMismatch(form)
        }
        try probe.skip(ctLength)
        guard probe.isAtEnd else { throw SessionEnvelopeError.trailingBytes }
        // 2ª passada: as cópias. As leituras a 1ª já provou; o `init` do envelope confere a presença dos campos pela forma, uma
        // regra que a 1ª não vê (hoje batem, forma a forma) — então o que foi copiado se zera em qualquer falha daqui, sem
        // depender de as duas tabelas seguirem batendo (G4, área 1, rodada 11)
        var parts: [Data] = [], ct = Data()
        do {
            for n in fixed { parts.append(try r.readBytes(n)) }
            _ = try r.readUInt32()
            ct = try r.readBytes(ctLength)
            return try SessionEnvelope(form: form, label: label, filler: filler, ekNew: form == .round ? parts[1] : nil,
                                       enc: parts.first, ekInitial: form == .opening ? parts[1] : nil, ciphertext: ct)
        } catch {
            for i in parts.indices { parts[i].secureScrub() }
            ct.secureScrub()
            throw error
        }
    }
}
