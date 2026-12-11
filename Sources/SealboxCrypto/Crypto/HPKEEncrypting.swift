import CryptoKit
import Foundation

/// O remetente HPKE de UMA mensagem, depois da encapsulação e antes de cifrar (TASK-130, spec §3.4.1 — a assinatura de dentro cobre o
/// `enc`, então ele tem de existir antes do `seal`). Não-copiável: um valor sela UMA vez (o `seal` o consome); a cópia que selaria de novo
/// com o mesmo `Sender` não compila. O `enc` NÃO mora aqui (TASK-109, 29/11): quando morava (`let encapsulatedKey: Data`), o AddressSanitizer
/// do pacote 1129-124209 acusou `heap-use-after-free` na leitura dele no `SBX1Codec.encode`, num bloco solto na destruição do valor consumido;
/// o mecanismo não foi isolado (retenção omitida no `~Copyable` + `consuming`, ou soltura a mais no `Sender`). Com ele por fora, no `init`, com
/// buffer próprio, o pacote 1129-133925 passou o teste que abortava 3 de 3 em Release, e o AddressSanitizer não acusou.
struct HPKESealing: ~Copyable {
    private var sender: HPKE.Sender

    /// `encapsulatedKey` recebe o `enc` do MESMO `Sender` que vai selar, copiado para um buffer próprio ANTES de o `Sender` entrar aqui.
    init(sender: HPKE.Sender, encapsulatedKey: inout Data) {
        encapsulatedKey = Data(scrubbableCopyOf: sender.encapsulatedKey)
        self.sender = sender
    }

    /// `ctTag` de `HPKE.Sender.seal(plaintext, authenticating: aad)`, com o `Sender` do `begin`.
    consuming func seal(_ plaintext: Data, authenticating aad: Data) throws -> Data {
        try sender.seal(plaintext, authenticating: aad)
    }
}

/// Orquestra o lado REMETENTE do HPKE (`HPKE.Sender.seal`) — o par do `HPKEDecrypting` (8b, recipient).
/// É **fiação do HPKE nativo** (não cripto nova): o combinador híbrido, o KEM e o AEAD vivem no
/// CryptoKit. Duas variantes pelo constraint de chave pública (igual ao 8b): DH (P-256/X25519, §0.3)
/// e KEM (X-Wing nativo, §0.4).
protocol HPKEEncrypting {
    /// O `HPKE.Sender(recipientKey:, ciphersuite:, info:)` dentro de um `HPKESealing`; o `enc` em `encapsulatedKey`, antes de cifrar.
    func begin(ciphersuite: HPKE.Ciphersuite, info: Data, encapsulatedKey: inout Data) throws -> HPKESealing
}

extension HPKEEncrypting {
    /// O de uma fase: `(enc, ctTag)` de `begin` + `seal`. O ÚNICO caminho de uma fase (as structs não têm `seal` próprio, spec §3.4.1).
    func seal(ciphersuite: HPKE.Ciphersuite, plaintext: Data, info: Data, authenticating aad: Data) throws -> (encapsulatedKey: Data, ciphertext: Data) {
        var enc = Data()
        let sealing = try begin(ciphersuite: ciphersuite, info: info, encapsulatedKey: &enc)
        return (enc, try sealing.seal(plaintext, authenticating: aad))
    }
}
