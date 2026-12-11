import Foundation

/// Forma do envelope de sessão 1:1 (criptografia.md §19.3) — a TABELA local diz qual é; o codec
/// nunca a infere (busca exata → decode da forma, §19.3). Os três domínios de rótulo (§19.4)
/// fazem o rótulo informar a forma a quem recebe, sem byte de forma em claro.
enum SessionForm: Sendable, Equatable {
    case chain     // [magic][rótulo][ench][ctLength][ct] — sai só depois da janela de abertura da rodada 0 ainda não reconhecida (§19.17.1, 18/09)
    case round     // [magic][rótulo][ench][enc][ek_nova][ctLength][ct] — enc e ek_nova viajam em claro e são AAD (§19.16.3)
    case opening   // [magic][rótulo][ench][enc][ek_inicial][ctLength][ct] — a forma da RODADA; a assinatura vai DENTRO do ct (§19.17.1)
}

/// Estrutura em memória do envelope de sessão (§19.3). O `SessionEnvelopeCodec` faz o binário;
/// quem cifra/abre (AEAD com `MK`) consome esta forma. Os opcionais são **pela forma**:
/// `ekNew` só na rodada, `enc` na rodada e no início, `ekInitial` só no início — o encode é throwing e falha FECHADO se a
/// estrutura for inconsistente (mesma régua do `SBX1Codec` com o 0x04). A assinatura do início saiu do fio (§19.17.1): vai
/// dentro do `ciphertext`, no plaintext do início (`SessionStartPlaintext`). Fora o cabeçalho (rótulo e enchimento, em claro no fio),
/// os campos SÃO o corpo interno — segredo nosso na recepção (§19.18.6): quem decodifica o envelope o zera pelo `scrub`.
struct SessionEnvelope: Sendable, Equatable {
    let form: SessionForm
    let label: Data      // 8 B — rótulo de busca (§19.4), opaco
    let filler: Data     // 2 B — aleatórios, nunca lidos (§19.5b-12)
    private(set) var ekNew: Data?     // só na rodada (Nek) — a `ek_inicial` é a `ek_nova` da rodada 0 (§19.5b-3)
    private(set) var enc: Data?       // na rodada e no início (Nenc) — contra a `ek_devida` na rodada, contra a abertura no início (§19.16.3)
    private(set) var ekInitial: Data? // só no início (Nek) — entra no TBS da assinatura e na AAD
    private(set) var ciphertext: Data // ct+tag — o ÚNICO campo variável (ctLength o delimita)

    /// Só existe coerente com a forma (o molde do `Payload`): a CADEIA sem nenhum dos três, a RODADA com `enc` e `ekNew`, o INÍCIO
    /// com `enc` e `ekInitial` — qualquer outra combinação é `formMismatch` da forma. Os tamanhos dependem do modo, que o envelope
    /// não carrega: ficam no `encodeBody`.
    init(form: SessionForm, label: Data, filler: Data, ekNew: Data?,
         enc: Data?, ekInitial: Data?, ciphertext: Data) throws(SessionEnvelopeError) {
        let present = (ekNew: ekNew != nil, enc: enc != nil, ekInitial: ekInitial != nil)
        let coherent = switch form {
        case .chain: !present.ekNew && !present.enc && !present.ekInitial
        case .round: present.ekNew && present.enc && !present.ekInitial
        case .opening: !present.ekNew && present.enc && present.ekInitial
        }
        guard coherent else { throw .formMismatch(form) }
        self.form = form
        self.label = label
        self.filler = filler
        self.ekNew = ekNew
        self.enc = enc
        self.ekInitial = ekInitial
        self.ciphertext = ciphertext
    }

    /// Zera o que é corpo interno, no buffer em que cada campo mora; o que o estado guardou dele (a `ek` devida) é outra
    /// referência, que o `secureScrub` não toca (o COW) — o estado a mantém.
    mutating func scrub() {
        ekNew?.secureScrub()
        enc?.secureScrub()
        ekInitial?.secureScrub()
        ciphertext.secureScrub()
    }
}
