import Foundation

/// TASK-113/TASK-110 (19/11) — a leitura TIPADA de um arquivo do App Group: ausente, lido, ou a falha com o tipo dela. O `read` antigo devolve
/// `nil` para o ausente e para o «não consegui ler» (`RealAppGroupFileSystem.read`, `try?`), e tudo acima dele adivinhava o que o `nil` queria dizer
/// (a regra «nil e listado», a releitura, a sentinela). Esta leitura DIZ: quem a usa não trata «não li agora» como «ilegível», nem «ausente» como
/// «não li». Convive com o `read` antigo; a migração dos outros leitores é de um card próprio.
@_spi(SealboxInternal) public enum StoredRead: Equatable {
    case absent
    case read(Data)
    case failed(StoredReadFailure)

    /// Os bytes, ou nil para o ausente; a falha LANÇA com o tipo dela. A forma de quem lê com `throws` (o `AppGroupStore`).
    @_spi(SealboxInternal) public func data() throws -> Data? {
        switch self {
        case .absent: return nil
        case .read(let bytes): return bytes
        case .failed(let failure): throw failure
        }
    }
}

/// A falha de uma leitura tipada: `transient` = o arquivo existe e uma nova tentativa pode ler (o aparelho trancado com o arquivo
/// `.completeFileProtection`, o disco cheio, o recurso ocupado, a chamada interrompida); `permanent` = qualquer outro erro do sistema. O domínio e o
/// código do erro original vão junto, para quem precisar distinguir mais (nada aqui os interpreta além da tabela do `classifying`).
@_spi(SealboxInternal) public struct StoredReadFailure: Error, Equatable, Sendable {
    @_spi(SealboxInternal) public enum Kind: Equatable, Sendable {
        case transient
        case permanent
    }

    @_spi(SealboxInternal) public let kind: Kind
    @_spi(SealboxInternal) public let domain: String
    @_spi(SealboxInternal) public let code: Int

    @_spi(SealboxInternal) public init(kind: Kind, domain: String, code: Int) {
        self.kind = kind
        self.domain = domain
        self.code = code
    }

    /// A tabela, pelo código do erro (os nomes simbólicos do Foundation, `CocoaError.Code`, e do POSIX, `errno.h`; nenhum número redigitado):
    /// - AUSENTE: `CocoaError.fileReadNoSuchFile`, `CocoaError.fileNoSuchFile`, `ENOENT`.
    /// - PASSAGEIRA: `CocoaError.fileReadNoPermission`, `EPERM` e `EACCES` (a proteção de dados: o App Group só tem arquivos que o próprio app grava,
    ///   todos `.completeFileProtection`, e o que recusa a leitura deles é o aparelho trancado — inferido: o código que a LEITURA trancada devolve
    ///   não foi medido no aparelho); `CocoaError.fileWriteOutOfSpace` e
    ///   `ENOSPC` (o disco cheio); `EBUSY`, `EAGAIN`, `EINTR` e `EDEADLK` (ocupado, tente de novo, interrompido, o lock de arquivo em conflito).
    /// - PERMANENTE: todo o resto (`EIO`, `CocoaError.fileReadCorruptFile`, o desconhecido).
    /// O código do Foundation decide quando está na tabela; senão, o POSIX (o próprio erro, ou o `NSUnderlyingErrorKey` dele).
    @_spi(SealboxInternal) public static func classifying(_ error: Error) -> StoredRead {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain {
            switch CocoaError.Code(rawValue: ns.code) {
            case .fileReadNoSuchFile, .fileNoSuchFile: return .absent
            case .fileReadNoPermission, .fileWriteOutOfSpace: return .failed(StoredReadFailure(kind: .transient, domain: ns.domain, code: ns.code))
            default: break
            }
        }
        if let posix = posixCode(of: ns) {
            if posix == ENOENT { return .absent }
            if transientPOSIX.contains(posix) { return .failed(StoredReadFailure(kind: .transient, domain: ns.domain, code: ns.code)) }
        }
        return .failed(StoredReadFailure(kind: .permanent, domain: ns.domain, code: ns.code))
    }

    private static let transientPOSIX: Set<Int32> = [EPERM, EACCES, ENOSPC, EBUSY, EAGAIN, EINTR, EDEADLK]

    private static func posixCode(of error: NSError) -> Int32? {
        if error.domain == NSPOSIXErrorDomain { return Int32(truncatingIfNeeded: error.code) }
        guard let underlying = error.userInfo[NSUnderlyingErrorKey] as? NSError, underlying.domain == NSPOSIXErrorDomain else { return nil }
        return Int32(truncatingIfNeeded: underlying.code)
    }
}
