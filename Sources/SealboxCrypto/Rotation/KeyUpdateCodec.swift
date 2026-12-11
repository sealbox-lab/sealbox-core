import Foundation

/// Erros do decode de key-update — falha FECHADA, distinguindo "nem é base64" de "não é um
/// cert-object válido" (a UI orienta diferente: colou errado vs objeto corrompido/forjado).
@_spi(SealboxInternal) public enum KeyUpdateError: Error, Equatable {
    case malformedText   // não é base64url
    case invalidObject   // não decodifica como cert-object kind 0x02 ESTRITO (§8)
}

/// Wire do key-update (§11, sincronização explícita; planta L201): cert-object SBXB kind 0x02 ↔
/// texto colável em base64url — o alfabeto da casa (F4.1: sem `+`/`/` que apps reescrevem; tudo
/// que cola no Sealbox compartilha). STATELESS, wire puro: o anti-rollback e a raiz-fixada são da
/// ADOÇÃO (`KeyRotation`), que tem o estado por contato — o codec não conhece contatos.
struct KeyUpdateCodec {
    private let serializer = CanonicalBundleSerializer()

    /// O MEU conjunto corrente como key-update (cert-object em claro — chave pública não precisa
    /// de sigilo; a raiz AUTENTICA, não cifra — §11 "ovo-e-galinha não trava").
    func exportKeyUpdate(_ token: ChavesEmitiveis) -> KeyUpdate {
        KeyUpdate(text: serializer.certObjectParaEmissao(token).base64URLEncodedString())
    }

    func decode(_ update: KeyUpdate) throws -> CertObject {
        // E4: teto antes de alocar (o cert-object chega in-band — input externo mesmo assim).
        guard PastedWireLimit.withinLimit(update.text),
              let wire = Data(base64URLEncoded: update.text) else { throw KeyUpdateError.malformedText }
        do { return try serializer.decodeCertObject(wire) } catch { throw KeyUpdateError.invalidObject }
    }
}
