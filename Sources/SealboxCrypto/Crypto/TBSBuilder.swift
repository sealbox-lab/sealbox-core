import Foundation

/// Constrói o **to-be-signed** da mensagem (criptografia.md §5.4). Dono do conteúdo assinado injetivo (o da época e o do início) + do
/// domain separation **por algoritmo** — simétrico ao `CanonicalBundleSerializer` (dono do bundle).
/// O conteúdo amarra as **identidades estáveis** (`Encode(IK)`, não o bundle mutável): a mensagem
/// continua verificável após rotação/troca de aparelho (modelo X3DH §3.3, `AD = Encode(IK_A)||Encode(IK_B)`).
@_spi(SealboxInternal) public struct TBSBuilder {

    /// Domain separator da **mensagem** (camada de operação), 28 B UTF-8. Reusado em DOIS mecanismos
    /// nativos distintos: o `pad` do Ed25519 (aqui) e o `context:` do signer ML-DSA (bloco 6). NÃO
    /// confundir com o `Label` "COMPSIG-MLDSA65-Ed25519-SHA512" da composite de IDENTIDADE (§5.4 L267/§5.6).
    @_spi(SealboxInternal) public static let messageDomainSeparator = "Sealbox v1 message signature"

    /// Literal do conteúdo assinado da mensagem de época com a assinatura DENTRO do cifrado (TASK-130, spec §3.4), 27 B UTF-8 —
    /// o 1º campo separa os domínios: o `content` de antes (sai na TASK-130) começava por `LP(aad)` de 14 B e o do início por um literal de 24 B.
    static let enclosedLiteral = "Sealbox v1 enclosed message"

    /// `conteúdo = LP("Sealbox v1 enclosed message") || LP(aad) || LP(Encode(IK_sender)) || LP(Encode(IK_recipient)) ||
    /// LP(enc) [|| LP(enc_sep), só 0x04] || LP(senderEpoch(4 BE) || certLength(4 BE) || cert_object || corpo)` (spec §3.4).
    /// A assinatura cobre a AAD (versão e época do destinatário), as duas identidades estáveis, o `enc` (e o `enc_sep`), a época
    /// do remetente, o anexo e o corpo; NÃO cobre o `ct` (que a contém) nem o preenchimento. `aad` são os 10 B do fio novo.
    /// `certObject` vazio ⇔ sem anexo (`certLength = 0`); `body` é o `corpo` (`kind ‖ body`) do `MessageBodyCodec`, sem o preenchimento.
    /// Injetivo: todo campo de tamanho livre leva `LP`; dentro do último, `senderEpoch` e `certLength` têm largura fixa e o
    /// `certLength` separa o anexo do corpo.
    func enclosedContent(aad: Data, senderIdentity: Data, recipientIdentity: Data, enc: Data, encSEP: Data? = nil,
                         senderEpoch: UInt32, certObject: Data, body: Data) -> Data {
        var c = LengthPrefix.lp(Data(Self.enclosedLiteral.utf8))
        c += LengthPrefix.lp(aad)
        c += LengthPrefix.lp(senderIdentity)
        c += LengthPrefix.lp(recipientIdentity)
        c += LengthPrefix.lp(enc)
        if let encSEP { c += LengthPrefix.lp(encSEP) }
        // O corpo é segredo (o texto e o áudio): só os campos públicos passam por `c`; o retorno nasce UMA vez, no tamanho exato
        // (`Data(concatenating:)`), com o `LP` do último campo escrito à mão — nenhum intermediário com o corpo (o `LP` dele, um `append`
        // que realoque) é solto sem zerar. Quem chama zera o retorno.
        let enclosedCount = 4 + 4 + certObject.count + body.count   // senderEpoch(4) ‖ certLength(4) ‖ cert_object ‖ corpo
        return Data(concatenating: [c, BE.u32(UInt32(enclosedCount)), BE.u32(senderEpoch), BE.u32(UInt32(certObject.count)), certObject,
                                    body])
    }

    /// Literal do conteúdo assinado do INÍCIO autossuficiente (§19.17.2), 24 B UTF-8 — não colide com o `session opening` do TBS
    /// anterior, com o do convite (§19.13) nem com o do regime de época (§5.4).
    static let sessionStartLiteral = "Sealbox v1 session start"

    /// `conteúdo = LP("Sealbox v1 session start") || LP(Encode(IK_A)) || LP(Encode(IK_B)) || LP(modo) || LP(abertura_pública) ||
    /// LP(enc) || LP(ek_inicial) || LP(h_corpo_assinado)` (§19.17.2). Assina-se UMA vez por começo, antes de cifrar qualquer conteúdo:
    /// o que a assinatura prova é "A abriu esta sessão com B, contra esta abertura" — o texto das mensagens NÃO entra, e fica
    /// autenticado só pela sessão. `h_corpo_assinado` é o SHA3-256 do corpo quando o começo nasce com `SBXS` (a autoria da chave
    /// compartilhada só vale assinada, §19.7), e ausente (`LP` de comprimento zero) nos demais. `modo` é o byte do modo
    /// (0x01/0x02/0x03); `abertura_pública`, os bytes do registro do convite (§19.13).
    func sessionStartContent(initiatorIdentity: Data, responderIdentity: Data, mode: UInt8, openingPublic: Data, enc: Data,
                             ekInitial: Data, signedBodyHash: Data?) -> Data {
        var c = LengthPrefix.lp(Data(Self.sessionStartLiteral.utf8))
        c += LengthPrefix.lp(initiatorIdentity)
        c += LengthPrefix.lp(responderIdentity)
        c += LengthPrefix.lp(Data([mode]))
        c += LengthPrefix.lp(openingPublic)
        c += LengthPrefix.lp(enc)
        c += LengthPrefix.lp(ekInitial)
        c += LengthPrefix.lp(signedBodyHash ?? Data())
        return c
    }

    /// Aplica o domain separation **nativo de cada algoritmo** sobre o `content` (§5.4):
    /// - **Ed25519** (PureEdDSA, sem ctx nativo): `0x20×64 || DS || 0x00 || content` — emula
    ///   Ed25519ctx pelo prefixo (idiom TLS 1.3 §4.4.3). O signer assina isto direto.
    /// - **ML-DSA-65** (ctx nativo, FIPS 204 §5.2): `M = content` — o `DS` vai no `context:` do
    ///   signer (bloco 6), NÃO no TBS. Passthrough aqui de propósito (cada API tem o seu ctx).
    func constructTBS(algorithm: SignatureAlgorithm, content: Data) -> Data {
        switch algorithm {
        case .ed25519:
            var tbs = Data(repeating: 0x20, count: 64)
            tbs.append(contentsOf: Self.messageDomainSeparator.utf8)
            tbs.append(0x00)
            tbs.append(content)
            return tbs
        case .mldsa65:
            return content
        }
    }
}
