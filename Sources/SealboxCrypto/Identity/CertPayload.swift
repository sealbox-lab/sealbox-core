import Foundation

/// Payload que a identidade-raiz assina no `cert` (§5.5): `LP(compositeGen) || LP(certEpoch) ||
/// LP(notAfter) || LP(opKeys)` — length-prefix POR CAMPO, inclusive os fixos (injetivo, §0.8).
///
/// **Dono ÚNICO:** quem assina (`OperationCertifier`) e quem verifica (`CertificateChain`) montam o
/// MESMO payload byte a byte. Helper único = impossível divergir — não é só DRY, é a garantia de que
/// signatário e verificador concordam no que foi assinado (mesma disciplina do `TBSBuilder`, bloco 5).
enum CertPayload {
    static func build(compositeGen: UInt8, certEpoch: UInt32, notAfter: UInt64, operationKeys: Data) -> Data {
        LengthPrefix.lp(Data([compositeGen]))     // LP(0x01)         → 4+1  = 5 B
            + LengthPrefix.lp(BE.u32(certEpoch))  // LP(u32 BE)       → 4+4  = 8 B
            + LengthPrefix.lp(BE.u64(notAfter))   // LP(u64 BE)       → 4+8  = 12 B
            + LengthPrefix.lp(operationKeys)       // LP(opKeys 5/6)   → 4 + |opKeys|
    }
}
