import Foundation

/// Encoders big-endian — convenção de todo campo de tamanho/contador/epoch do projeto (§8/§0.8).
@_spi(SealboxInternal) public enum BE {
    static func u16(_ v: UInt16) -> Data { var b = v.bigEndian; return withUnsafeBytes(of: &b) { Data($0) } }
    static func u32(_ v: UInt32) -> Data { var b = v.bigEndian; return withUnsafeBytes(of: &b) { Data($0) } }
    @_spi(SealboxInternal) public static func u64(_ v: UInt64) -> Data { var b = v.bigEndian; return withUnsafeBytes(of: &b) { Data($0) } }
}

/// Length-prefix por campo (§0.8): `LP(x) = len(x) UInt32 BE || x`. A convenção ÚNICA dos blobs
/// **assinados/hasheados** internos — TBS (§5.4), `opKeys` do cert (§5.5), código de segurança (§10)
/// — injetiva por construção (TupleHash/TLV, NIST SP 800-185): duas tuplas distintas nunca colidem
/// no mesmo blob (vetor de forja de fronteira eliminado). **Dono único** da regra: o
/// `CanonicalBundleSerializer` e o `TBSBuilder` a REUSAM, não reimplementam.
@_spi(SealboxInternal) public enum LengthPrefix {
    @_spi(SealboxInternal) public static func lp(_ data: Data) -> Data {
        var out = Data(capacity: 4 + data.count)
        out.append(BE.u32(UInt32(data.count)))
        out.append(data)
        return out
    }
}
