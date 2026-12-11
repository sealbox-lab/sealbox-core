import CryptoKit
import Foundation

/// Loader de wordlist VENDORIZADA com SHA3-256 verificado — falha FECHADA (`nil`) contra
/// tampering do bundle (§10/§12: o artefato é imutável e auditável; o hash do canônico é
/// pinado no consumidor). Dono único extraído no 2º consumidor (DRY F4.6): SecurityCode
/// (EN-1024, §10 e §80.7.6) + BIP39Codec (EN-2048, §12).
enum VendoredWordlist {
    static func load(resource: String, digest expected: String, count: Int) -> [String]? {
        guard let url = Bundle.module.url(forResource: resource, withExtension: "txt"),
              let data = try? Data(contentsOf: url) else { return nil }
        let digest = Data(SHA3_256.hash(data: data)).hexEncodedString()
        guard digest == expected else { return nil }
        let words = String(decoding: data, as: UTF8.self)
            .split(separator: "\n").map(String.init).filter { !$0.isEmpty }
        return words.count == count ? words : nil
    }
}
