import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// Construtor programático do wire SBXB **kind 0x01** para testes de decode hostil. Monta um wire
/// VÁLIDO a partir de um `KeyBundle` (campos semânticos editáveis) e re-serializa — assim as
/// corrupções de teste são por **campo**, não por offset hard-coded (robusto a mudança de layout).
/// A fidelidade (`build() == canonicalData(b)`) é testada, garantindo que as corrupções partem do
/// wire real, não de uma estrutura divergente.
@_spi(TestSupport) public struct TestWireBuilder {
    @_spi(TestSupport) public var magic: Data
    @_spi(TestSupport) public var version: UInt8
    @_spi(TestSupport) public var kind: UInt8
    @_spi(TestSupport) public var certEpoch: UInt32
    @_spi(TestSupport) public var notAfter: UInt64
    @_spi(TestSupport) public var keyCount: UInt8
    @_spi(TestSupport) public var fields: [(tag: UInt8, bytes: Data)]   // chaves de operação em ordem + IdentityRoot (0x07)
    @_spi(TestSupport) public var certificate: Data
    @_spi(TestSupport) public var nameBytes: Data
    @_spi(TestSupport) public var hardwareMode: UInt8

    @_spi(TestSupport) public static func validKind01(from b: KeyBundle) -> TestWireBuilder {
        var fields: [(tag: UInt8, bytes: Data)] = [
            (0x01, b.kemClassic.compressedRepresentation),
            (0x02, b.kemCompact.rawRepresentation),
            (0x03, b.kemQuantum.rawRepresentation),
            (0x04, b.signClassic.rawRepresentation),
            (0x05, b.signQuantum.rawRepresentation),
        ]
        if let hw = b.kemQuantumHW { fields.append((0x06, hw.rawRepresentation)) }
        fields.append((0x07, b.identityRoot.mldsa.rawRepresentation + b.identityRoot.ed25519.rawRepresentation))
        return TestWireBuilder(
            magic: Data("SBXB".utf8), version: 0x03, kind: 0x01,
            certEpoch: b.certEpoch, notAfter: b.notAfter,
            keyCount: UInt8(fields.count), fields: fields,
            certificate: b.certificate, nameBytes: Data(b.name.utf8),
            hardwareMode: b.hardwareMode == .hardware ? 0x01 : 0x02
        )
    }

    @_spi(TestSupport) public func build() -> Data {
        var out = Data()
        out.append(magic)
        out.append(version)
        out.append(kind)
        out.append(be(UInt64(certEpoch), 4))
        out.append(be(notAfter, 8))
        out.append(keyCount)
        for f in fields {
            out.append(f.tag)
            out.append(be(UInt64(f.bytes.count), 2))
            out.append(f.bytes)
        }
        out.append(be(UInt64(certificate.count), 2))
        out.append(certificate)
        out.append(UInt8(nameBytes.count))
        out.append(nameBytes)
        out.append(hardwareMode)
        return out
    }

    private func be(_ value: UInt64, _ byteCount: Int) -> Data {
        var out = [UInt8](repeating: 0, count: byteCount)
        for i in 0..<byteCount { out[byteCount - 1 - i] = UInt8((value >> (8 * i)) & 0xFF) }
        return Data(out)
    }
}
