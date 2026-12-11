import Foundation

/// E4 (modelo §porta, pendente (c); tratado 04/07): o TETO das bordas de texto COLADO, aplicado
/// ANTES do `Data(base64URLEncoded:)` — sem ele, a alocação do decode é proporcional ao input
/// hostil (um colar de GBs = jetsam/DoS local; nunca RCE — Swift memory-safe — mas a régua §porta
/// pede a guarda ANTES de alocar). DONO ÚNICO do número: toda borda colável consulta AQUI.
///
/// O valor (2 MB de UTF-8) fica ordens de grandeza acima do maior wire legítimo — bundle de
/// pareamento ≈ dezenas de KB (ML-DSA-65 públicas + certs, base64); mensagem/SBXV/SBXG = o texto
/// do compor, user-bounded (um SBX1 de 100k caracteres ≈ 140 KB de base64). Acima disto NÃO é
/// tráfego nosso — cada borda falha FECHADA no seu erro tipado (ou na rota negativa honesta).
/// O arquivo `.sealboxbackup` tem teto PRÓPRIO, `BackupPackage.maxBytes` (o backup carrega drafts).
public enum PastedWireLimit {
    public static let maxUTF8Bytes = 2_000_000

    public static func withinLimit(_ text: String) -> Bool {
        text.utf8.count <= maxUTF8Bytes
    }

    /// O teto SIMÉTRICO do plaintext no ENCODE (revisão 04/07): cifrar mais do que o decode aceita
    /// criaria conteúdo legítimo INDECIFRÁVEL na volta — no cofre, perda de acesso (fail-open na
    /// ida, fail-closed na volta). 1.4 MB de UTF-8 → wire base64 < 2 MB com folga (envelope +
    /// assinatura composite + o 4/3 do base64). Erro tipado ANTES de cifrar, nas 4 portas de encode (a 4ª, o selar do rascunho — G4 r23, W5).
    public static let maxPlaintextUTF8Bytes = 1_400_000

    public static func plaintextWithinLimit(utf8Count: Int) -> Bool {
        utf8Count <= maxPlaintextUTF8Bytes
    }
}
