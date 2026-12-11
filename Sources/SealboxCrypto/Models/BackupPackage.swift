import Foundation

/// Pacote de backup: OPACO para a view (só trafega/armazena) — o `ExportableKeyMaterial` inteiro
/// cifrado no container SBXK (§12). MESMO container pros dois gatilhos: manual (export/share) e
/// automático (re-cifrado a cada ponto-chave e subido ao iCloud do usuário, E2E por NÓS).
public struct BackupPackage: Sendable, Equatable {
    /// §53.4 (R14): o teto do pacote, DONO ÚNICO do número — o restore do app não carrega um arquivo maior (`BackupFileLoader`), e a
    /// fachada não entrega um export maior (`Sealbox.createBackup`). Comporta qualquer backup real (seeds e chaves são KBs; o volume é
    /// o dos rascunhos recuperáveis).
    public static let maxBytes = 64 * 1024 * 1024
    public let data: Data        // hdr(magic‖version‖aeadID‖params_KDF‖sal‖commitment) ‖ box.combined
    public let createdAt: Date

    public init(data: Data, createdAt: Date) {
        self.data = data
        self.createdAt = createdAt
    }

    /// §52b.1 item 4 — o desfecho da leitura limitada do arquivo de um pacote: os bytes, o arquivo acima do teto, ou o que não se leu.
    public enum BoundedRead: Equatable, Sendable {
        case data(Data)
        case tooLarge
        case unreadable
    }

    /// §52b.1 item 4 — a borda de LEITURA dos pacotes em arquivo (o `.sealboxbackup` do app e o asset que o CloudKit baixa): o teto é imposto NA
    /// LEITURA (`read(upToCount: teto + 1)` e recusa se veio além) — nunca check-then-read por tamanho, que um file provider mentiroso ou um
    /// arquivo trocado burlaria (revisão de 04/07). O `maxBytes` é injetável para os testes (o FIFO e o 1024/1025 não pedem 64 MiB); a produção usa o
    /// padrão. Regra do teto uma só, dos dois caminhos (DRY).
    public static func boundedData(contentsOf url: URL, maxBytes: Int = BackupPackage.maxBytes) -> BoundedRead {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return .unreadable }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes + 1) else { return .unreadable }
        return data.count <= maxBytes ? .data(data) : .tooLarge
    }
}
