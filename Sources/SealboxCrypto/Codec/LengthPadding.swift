import Foundation

enum LengthPaddingError: Error, Equatable {
    case malformed   // sequência sem o delimitador 0x80 (corrompida/forjada) — fail-closed no unpad
}

/// Padding de comprimento (H10) — esconde o tamanho do texto quantizando o plaintext a **buckets**
/// ANTES do AEAD. O único metadado que o blob, sozinho, ainda revela é o `ctLength` do wire (§7):
/// sem padding, dois textos de mesmo tamanho produzem o mesmo `ctLength`, e o tamanho exato de uma
/// mensagem curta ("sim"/"não"/"ok") é discriminante. Aplicado **SÓ nos modos Quantum** (versões
/// 0x03/0x04): lá o overhead fixo (~4,5 KB de `enc`+`sig`, §7) torna o custo do padding desprezível;
/// os modos compactos (Clássico/Compacto) ficam pequenos de propósito, para caber em canais curtos
/// (SMS/posts) — decisão 27/07 (o padding tensiona com esse propósito; o default protege o comprimento,
/// o compacto protege o tamanho).
///
/// Método: **bit-padding ISO/IEC 7816-4** — anexa `0x80` e depois `0x00` até o tamanho-alvo. O
/// delimitador `0x80` é **sempre** adicionado (≥ 1 byte), então o decode é **injetivo por construção**:
/// remove os `0x00` do fim e o único `0x80`, recuperando o corpo original **mesmo que ele termine em
/// `0x80` ou `0x00`** (os zeros legítimos do fim do corpo ficam ANTES do delimitador). Vive DENTRO do
/// AEAD (cifrado, autenticado pela tag do AEAD; na mensagem de época o preenchimento fica fora da assinatura (TASK-130): o `unpad` aceita qualquer
/// alvo, e o mesmo conteúdo assinado pode chegar em outro balde, por escolha do remetente ou de quem tem a chave de quem recebe): invisível no wire e inforjável.
/// O `unpad` é **fail-closed** (sequência sem delimitador → `.malformed`), e é **agnóstico ao esquema de bucket** — a injetividade vem do
/// delimitador, não da tabela; a calibração dos buckets pode mudar sem tocar o `unpad`.
enum LengthPadding {
    /// Piso: toda mensagem curta (a vasta maioria) cai neste bucket → `ctLength` idêntico entre elas.
    static let floor = 256
    /// Fim do regime exponencial. Acima, blocos lineares deste tamanho — evita dobrar até estourar o
    /// teto E4 de decode (2 MB base64) em textos gigantes: o pior caso do encode (1,4 MB de texto,
    /// `PastedWireLimit`) vira ~1,44 MB de plaintext (< 1,5 MB → wire base64 < 2 MB, com folga).
    static let expCap = 65_536

    /// Menor tamanho-alvo `≥ n + 1` (o `+1` reserva o delimitador `0x80`, obrigatório para a
    /// injetividade). Exponencial (dobrando a partir do piso) até `expCap`; acima, múltiplos de `expCap`.
    static func targetSize(forCount n: Int) -> Int {
        let minimal = n + 1
        if minimal <= floor { return floor }
        if minimal <= expCap {
            var p = floor
            while p < minimal { p <<= 1 }
            return p
        }
        return ((minimal + expCap - 1) / expCap) * expCap   // regime linear (blocos de expCap)
    }

    /// Substitui `data` por `data ‖ 0x80 ‖ 0x00*` com `targetSize(forCount:)` bytes. **F-05 (auditoria
    /// 06/08, MEDIDO 11/09):** crescer o buffer que já contém o plaintext (`reserveCapacity`+`append`)
    /// faz o `Data` REALOCAR e liberar o buffer antigo **sem zerar** — cópia órfã do plaintext no heap
    /// (o teste `padScrubsOriginalBufferPhysically` a mediu: 300/300 bytes sobreviviam). Por construção,
    /// agora: o buffer final nasce **uma vez** no tamanho do bucket (`Data(count:)` — já zerado, os
    /// `0x00` do padding vêm de graça; nunca cresce, logo nunca realoca), o plaintext é copiado para ele,
    /// e o buffer ORIGINAL é zerado **explicitamente** (`secureScrub`, `memset_s`) antes de ser descartado.
    /// A zeragem deixa de depender do comportamento de realocação do `Data`.
    static func pad(_ data: inout Data) {
        let n = data.count
        let target = targetSize(forCount: n)
        var padded = Data(count: target)
        padded.withUnsafeMutableBytes { dst in
            if n > 0 {
                data.withUnsafeBytes { src in
                    dst.baseAddress!.copyMemory(from: src.baseAddress!, byteCount: n)
                }
            }
            dst[n] = 0x80                                   // delimitador; o resto já é 0x00
        }
        data.secureScrub()                                  // zera o ORIGINAL antes de perder a referência
        data = padded
    }

    /// Remove `0x00*` do fim e o único `0x80` delimitador. Fail-closed: sem delimitador → `.malformed`. O espelho do `pad` (MEDIDO
    /// 27/09): encolher o buffer no lugar (`removeLast`) fazia o `Data`, a partir de 14 bytes para baixo, passar a guardar o corpo
    /// inline e soltar o buffer do heap SEM zerar — com o texto decifrado dentro (`unpadScrubsPaddedBufferPhysically`: no de 1 byte o
    /// endereço ia para a pilha). Por construção, agora: o corpo é copiado para um buffer novo no tamanho exato, e o buffer com
    /// enchimento é zerado (`secureScrub`) antes de ser descartado — a zeragem deixa de depender da representação do `Data`.
    static func unpad(_ data: inout Data) throws {
        guard !data.isEmpty else { throw LengthPaddingError.malformed }
        var idx = data.index(before: data.endIndex)
        var remove = 0
        while data[idx] == 0x00 {
            remove += 1
            guard idx > data.startIndex else { throw LengthPaddingError.malformed }   // tudo zero, sem 0x80
            idx = data.index(before: idx)
        }
        guard data[idx] == 0x80 else { throw LengthPaddingError.malformed }            // delimitador ausente
        let body = Data(scrubbableCopyOf: data.prefix(data.count - remove - 1))        // sem os zeros e o 0x80
        data.secureScrub()                                                             // zera o buffer com enchimento
        data = body
    }
}
