import Foundation

/// Referência a uma abertura de um contato: a tag de modo do wire (0x01 P-256 / 0x02 X25519 / 0x03 X-Wing, como
/// em `InviteOpeningKey.modeTag`) e a série (§19.15).
public struct OpeningRef: Sendable, Hashable, Codable {
    public let mode: UInt8
    public let series: UInt32

    public init(mode: UInt8, series: UInt32) {
        self.mode = mode
        self.series = series
    }
}

/// O que eu guardo das aberturas de um CONTATO (§19.12/§19.15): material público — mora no grafo de contatos e
/// vai no backup. `used` = as que eu já gastei (quem inicia gasta em ordem: a de menor série não usada);
/// `reposted` = as que chegaram in-band (série sempre maior que a última conhecida daquele modo);
/// `issuedHighWater` = a maior série que EU emiti para ele, por modo (depois do restore as reposições continuam
/// acima dela, senão o contato as recusaria).
public struct ContactOpeningState: Sendable, Equatable {
    public var used: Set<OpeningRef>
    public var reposted: [InviteOpening]
    public var issuedHighWater: [UInt8: UInt32]

    public init(used: Set<OpeningRef>, reposted: [InviteOpening], issuedHighWater: [UInt8: UInt32]) {
        self.used = used
        self.reposted = reposted
        self.issuedHighWater = issuedHighWater
    }

    public static let empty = ContactOpeningState(used: [], reposted: [], issuedHighWater: [:])
}
