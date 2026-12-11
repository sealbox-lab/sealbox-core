import Foundation

/// Por que um `Payload` não nasce: as mesmas regras que o `SBX1Codec.decode` confere no fio (§7), no tipo — um `Payload`
/// inválido não existe, e o encode não tem como falhar (auditoria G4, área 1).
public enum PayloadError: Error, Equatable {
    case unsupportedVersion(UInt8)     // version sem tamanhos no §7
    case reservedFlagsSet              // `flags` ≠ 0: todos os bits são reservados (TASK-130)
    case badEncapsulatedLength         // `enc`/`enc_xw` fora do tamanho do version
    case missingHardwareEnvelope       // 0x04 sem `enc_sep`
    case unexpectedHardwareEnvelope    // 0x01–0x03 com `enc_sep`
    case invalidHardwareEnvelope       // `enc_sep` fora do tamanho
    case ciphertextTooLong             // não cabe no `ctLength` (u32)
}

/// Estrutura em memória do payload SBX1 (wire em criptografia.md §7): o cabeçalho de 10 B, o(s) `enc` e o cifrado — nada mais.
/// A assinatura, a época do remetente e o anexo (cert-object) vão DENTRO do cifrado (`EpochInnerCodec`, TASK-130). O `SBX1Codec`
/// (bloco 9) faz o encode/decode binário; o `MessageCipher` (bloco 7) produz/consome esta forma. Existe cedo (bloco 2) porque o
/// `MessageCipher` a referencia antes do codec.
public struct Payload: Sendable, Equatable {
    public let version: UInt8
    /// Sempre 0: todos os bits são reservados (o `init` recusa o resto); o byte fica no fio e na AAD.
    public let flags: UInt8
    public let recipientEpoch: UInt32
    /// `enc` (versions 0x01/0x02/0x03) ou `enc_xw` (0x04).
    public let encapsulated: Data
    /// `ctTag` (camada única) ou `outer_ct` (0x04, envelope ML-KEM768-SEP).
    public let ciphertext: Data
    /// `enc_sep` — presente **só** no `version 0x04` (Quantum-Hardware); `nil` caso contrário.
    public let hardwareEnvelope: Data?

    public init(
        version: UInt8,
        flags: UInt8,
        recipientEpoch: UInt32,
        encapsulated: Data,
        ciphertext: Data,
        hardwareEnvelope: Data?
    ) throws(PayloadError) {
        guard let s = SBX1Codec.sizes(version: version) else { throw .unsupportedVersion(version) }
        guard flags == 0 else { throw .reservedFlagsSet }
        guard encapsulated.count == s.enc else { throw .badEncapsulatedLength }
        switch (s.encSEP, hardwareEnvelope) {
        case (nil, nil): break
        case (nil, .some): throw .unexpectedHardwareEnvelope
        case (.some, nil): throw .missingHardwareEnvelope
        case (let n?, let env?): guard env.count == n else { throw .invalidHardwareEnvelope }
        }
        guard ciphertext.count <= Int(UInt32.max) else { throw .ciphertextTooLong }
        self.version = version
        self.flags = flags
        self.recipientEpoch = recipientEpoch
        self.encapsulated = encapsulated
        self.ciphertext = ciphertext
        self.hardwareEnvelope = hardwareEnvelope
    }
}
