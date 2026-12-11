import Foundation

/// Erros da política de rotação/sincronização — falha FECHADA, tipados p/ a UI distinguir.
@_spi(SealboxInternal) public enum KeyRotationError: Error, Equatable {
    case rootMismatch                                      // cert-object que a raiz FIXADA não assina (N21/N22)
    case conflictingCertObject                             // N20c (§11 L656): MESMO epoch, opKeys DIFERENTES — ou o modo de hardware trocado (§6, G4 r23) —, raiz assinando — sinal de identidade comprometida; NUNCA silencioso (UI 7.x alerta)
    case expiredUpdate                                     // cert-object com notAfter no passado
    case overlongUpdate                                    // validade prometida > 12mo (N23, anti-freeze)
    case unknownSigner                                     // import explícito: NENHUMA raiz fixada assina
    case retentionActive(daysLeft: Int, dependents: Int)   // N24a: a trava — antes dos 30d COM dependentes
    case corruptedState                                    // blob rotation.state presente mas não decodifica
    case staleCertObject                                   // §40: o re-pareamento traz representação MAIS VELHA que a gravada (época menor; ou a mesma com o notAfter do cert, ou do convite, menor) — nada muda
    case conflictingUpdate(contactID: UUID)                // §32.3 (R6): o conflito N20c de uma atualização IMPORTADA, com o contato que o sofreu
    case ownUpdate                                         // §32.3 (R6): a atualização é MINHA (a minha raiz assina) — não é de contato nenhum
}

/// O desfecho de uma atualização de chaves importada (§32.3, R6): o contato que ela atingiu, relido do grafo, e o que a adoção fez.
@_spi(SealboxInternal) public struct KeyUpdateAdoption: Equatable {
    public let contact: Contact
    public let outcome: KeyRotation.AdoptOutcome
}

/// O orquestrador da rotação + sincronização (§11; planta L200 — "dono dos testes N20–N24").
/// POLÍTICA, não material: o material/épocas vivem no `RotatableKeyStore`; aqui vivem as regras —
/// validade de emissão (365d), o `rotatedAt` no GRAFO ("zero log": só estado pontual, durável a
/// restore via SBXK — modelo-de-seguranca "Cobertura do endpoint"), a adoção de cert-objects
/// (N20 anti-rollback / N21-core / N22 explícito / N23 teto) e a exclusão por TIMER FIXO + trava
/// (N24: a trava-por-pares só ENCURTA — X3D H/Sesame: deleção desacoplada do avanço dos contatos).
/// Relógio SEMPRE por parâmetro (`now:`) — nada de `Date()` na lógica.
@_spi(SealboxInternal) public struct KeyRotation {
    /// Prazo de retenção da KEM antiga (§11): contado do INSTANTE LOCAL da rotação. Vencido,
    /// apaga-se INCONDICIONALMENTE (contato preso não segura a chave — anti-freeze da exclusão).
    @_spi(SealboxInternal) public static let retentionDays = 30
    /// Validade de EMISSÃO do cert (§11 "~12 meses"): 365d — folgada sob o teto de ACEITAÇÃO da
    /// `CertificateChain` (372d = esta + 7d, §32.6), p/ skew de relógio entre devices nunca derrubar emissão honesta.
    @_spi(SealboxInternal) public static let issuedValidity: TimeInterval = 365 * 24 * 3600

    @_spi(SealboxInternal) public enum AdoptOutcome: Equatable {
        case adopted(UInt32)   // chaves novas adotadas SEM alerta (raiz intacta, §11) — epoch novo
        case ignoredStale      // epoch ≤ o armazenado — ignorado (N20/N22; nem valida: gate barato anti-DoS, padrão TUF)
    }

    /// O desfecho do anexo que a mensagem trouxe (AD1, §32.4): adotado, já era o do grafo, ou descartado com o motivo.
    @_spi(SealboxInternal) public enum AttachedAdoption: Equatable {
        case adopted(UInt32)
        case alreadyCurrent
        case discarded(DiscardReason)
    }

    /// Por que o anexo não foi adotado: a raiz gravada não o assina (`notTheirs`), não decodifica (`malformed`), ou o relógio o recusa (`clock`).
    @_spi(SealboxInternal) public enum DiscardReason: Equatable {
        case notTheirs
        case malformed
        case clock
    }

    /// O que o anexo da mensagem de época significa para um candidato, SEM gravar (TASK-130, spec §5.5/§7.1): o bundle que a cadeia
    /// fecha contra a raiz guardada (época nova ou reissue), o que o grafo já tem (o rollback, a reapresentação), ou o descarte com o
    /// motivo. A mensagem sem anexo não tem desfecho: o `evaluateAttached` devolve `nil` (nada a avaliar).
    @_spi(SealboxInternal) public enum AttachedEvaluation {
        case adoptable(KeyBundle, UInt32)
        case alreadyCurrent
        case discarded(DiscardReason)
    }

    /// A regra única antes de gravar: o grafo já tem o anexo (`stale`), ou o bundle que ele significa é adotável (`adopt`).
    private enum Decision {
        case stale
        case adopt(KeyBundle)
    }

    private let keyStore: any RotatableKeyStore
    private let contactStore: any ContactStore
    private let stateStore: AppGroupStore
    private let codec = KeyUpdateCodec()
    private let chain = CertificateChain()
    /// A janela de retenção (§21.5), em dias: nil = desligada (os 30 dias de sempre). As fábricas a ligam à config
    /// `retention.window`; o valor-padrão é o comportamento de hoje.
    private let retentionWindowDays: () -> Int?
    private let serializer = CanonicalBundleSerializer()

    @_spi(SealboxInternal) public init(keyStore: any RotatableKeyStore, contactStore: any ContactStore, stateStore: AppGroupStore,
                                       retentionWindowDays: @escaping () -> Int? = { nil }) {
        self.keyStore = keyStore
        self.contactStore = contactStore
        self.stateStore = stateStore
        self.retentionWindowDays = retentionWindowDays
    }

    // MARK: - A janela de retenção (§21.5)

    /// A config da janela no App Group: um byte, 1 (24 horas) ou 7 (7 dias). Ausente ou qualquer outro valor = desligada — só a
    /// escolha explícita encurta.
    @_spi(SealboxInternal) public static let retentionWindowConfig = "retention.window"

    @_spi(SealboxInternal) public static func retentionWindow(from data: Data?) -> Int? {
        guard let data, data.count == 1, data.first == 1 || data.first == 7 else { return nil }
        return Int(data[data.startIndex])
    }

    /// A conta do prazo restante (dono único): `min(janela ?? 30, 30) − (now − rotatedAt)`.
    /// A `expiryStatus` e o filtro `unexpiredRetained` usam a MESMA conta — mudam juntas (DRY).
    static internal func daysUntilExpiry(rotatedAt: Date, now: Date, windowDays: Int?) -> Int {
        let ageDays = Int(now.timeIntervalSince(rotatedAt) / 86_400)
        return min(windowDays ?? Self.retentionDays, Self.retentionDays) - ageDays
    }

    // MARK: - Rotação (o MEU lado)

    /// Rotaciona as chaves selecionadas: epoch +1, `notAfter = now + 365d`, e ANCORA o `rotatedAt`
    /// das retidas novas no grafo (a base do timer fixo N24 — durável a restore; a exceção é a retida que o pacote ainda publicava, §39.5).
    /// `context` = o passe ÚNICO do ato (atenção-1): raiz + retidas numa biometria só.
    ///
    /// A âncora nasce DENTRO da seção crítica da rotação, antes de o índice registrar a retida (§20.13b item 1): o keystore chama
    /// o fechamento com o lock na mão, e o `updateBlob` reentra no mesmo lock (§20.2). Todo id que um leitor sem lock vê no índice
    /// já tem âncora. A chave de metadados é aquecida antes, fora do lock (a Face ID nunca com ele na mão).
    /// O modo cuja KEM roda e que já tem `SessionState.maxKeysPerMode` chaves vivas ⇒ `keySetRule` (AT6-08), antes da Face ID e de qualquer
    /// gravação, e nada muda. A chave nova seria a que a tabela de sessão não registra. A época se lê ANTES da conta: a rotação que entrar
    /// depois dessa leitura ou aparece na conta, ou sobe a época, e o keystore recusa esta (`epochNotMonotonic`), sem lock novo. A conta é de
    /// chaves DISTINTAS, pelo `idChave`, como a do registro (AT17-02): a queda entre (c) e (e) deixa a mesma chave duas vezes no `chavesVivas`
    /// (§39.6), e a repetida recusaria aqui a rotação que a tira.
    @_spi(SealboxInternal) public func rotate(_ keys: Set<RotatableKey>, now: Date,
                                              context: borrowing AuthGrant) throws -> KeyBundle {
        let (nextEpoch, overflowed) = try keyStore.currentCertEpoch().addingReportingOverflow(1)
        guard !overflowed else { throw KeychainEnclaveKeyStoreError.epochExhausted }   // §38.2: o teto é erro tipado, nunca trap
        for mode in Self.kemModes(keys) {
            let vivas: Set<Data> = try Set(keyStore.chavesVivas(modo: mode).map(\.idChave))
            guard vivas.count < SessionState.maxKeysPerMode else { throw SessionStateError.keySetRule }
        }
        try stateStore.prepareKey()
        return try keyStore.rotate(keys, certEpoch: nextEpoch,
                                   notAfter: UInt64(max(0, now.timeIntervalSince1970 + Self.issuedValidity)),
                                   context: context) { ids in
            try mutateState { state in
                for id in ids { state.rotatedAt[id.uuidString] = now }
                // §21.5: há quanto tempo a KEM corrente de cada modo vive — só as KEMs contam
                for mode in Self.kemModes(keys) { state.currentSince[Self.modeKey(mode)] = now }
            }
        }
    }

    /// Re-assina o cert vigente com validade renovada, MESMO epoch (§11 "grátis pra quem usa").
    @_spi(SealboxInternal) public func reissue(now: Date, context: borrowing AuthGrant,
                                               validity: TimeInterval = KeyRotation.issuedValidity) throws -> Data {
        try keyStore.reissueCertificate(notAfter: UInt64(max(0, now.timeIntervalSince1970 + validity)),
                                        context: context, renewedAt: UInt64(max(0, now.timeIntervalSince1970)))
    }

    /// §32.3 (R6) — o meu conjunto corrente como atualização de chaves: o formato é do `KeyUpdateCodec`, que este só delega.
    @_spi(SealboxInternal) public func exportKeyUpdate(_ token: ChavesEmitiveis) -> KeyUpdate {
        codec.exportKeyUpdate(token)
    }

    // MARK: - Adoção (o lado DELES → meu grafo) — N20/N21-core/N22/N23

    /// A regra ÚNICA de adoção (implícita F4.4d e explícita compartilham): gates baratos primeiro
    /// (N20 — rollback e reapresentação são IGNORADOS sem custo de verify, padrão TUF), depois a
    /// cadeia contra a raiz FIXADA (≠ a do objeto: o update nem carrega raiz — §11 a raiz que
    /// valida é a do TOFU), teto de validade (N23) e só então o grafo avança.
    ///
    /// MESMO epoch (regra completa, §11/d0cc0f2 — N20c/N23): mesmas opKeys + `notAfter` maior =
    /// REISSUE legítimo → adota (o veículo do cert re-assinado; sem isso o contato ficaria preso
    /// ao cert vencido até a próxima rotação real). Mesmas opKeys + `notAfter` ≤ = reapresentação
    /// → ignora. opKeys DIFERENTES = o sinal de identidade comprometida da §11 L656 → erro tipado,
    /// nunca silencioso — mas SÓ com a cadeia fechando: lixo não-assinado não fabrica alarme
    /// (seria DoS de alarme); sem assinatura é `rootMismatch` como qualquer forge.
    @_spi(SealboxInternal) public func adopt(_ co: CertObject, for contactID: UUID, now: Date) throws -> AdoptOutcome {
        guard case .adopt(let rebuilt) = try decide(co, for: contactID, now: now) else { return .ignoredStale }
        // a conferência que vale é a de dentro do grafo, sob o lock (§20.5): outra operação pode ter adotado depois do gate
        guard try contactStore.adoptRotation(for: contactID, newBundle: rebuilt, certEpoch: co.certEpoch) else { return .ignoredStale }
        return .adopted(co.certEpoch)   // rotação (epoch novo) OU reissue (mesmo epoch, notAfter maior)
    }

    /// A regra única do `adopt` até ANTES de gravar (TASK-130: a avaliação do anexo a usa sem gravar nada). Só lê o grafo.
    private func decide(_ co: CertObject, for contactID: UUID, now: Date) throws -> Decision {
        let fixed = try contactStore.bundle(for: contactID)
        if co.certEpoch < fixed.certEpoch { return .stale }   // N20a: rollback — gate barato

        let rebuilt = try rebuild(co, identityRoot: fixed.identityRoot, name: fixed.name, invite: fixed.invite)
        let sameEpoch = co.certEpoch == fixed.certEpoch
        // opKeys pelo dono único (serializer.operationKeys) — NÃO o cert inteiro: o reissue troca
        // o cert por construção; o que define "mesmo conjunto" são as chaves certificadas.
        let sameOps = sameEpoch && serializer.operationKeys(rebuilt) == serializer.operationKeys(fixed)
        // AT114-01: permite sair de cópia `stored` acima do teto N23 (`validityTooLong`) quando `co` traz `notAfter` menor válido (validado abaixo).
        let fixedOverlong = TimeInterval(fixed.notAfter) - now.timeIntervalSince1970 > CertificateChain.certMaxValidity
        if sameOps && (co.notAfter == fixed.notAfter || (co.notAfter < fixed.notAfter && !fixedOverlong)) {
            return .stale   // reapresentação ou rollback sobre cert dentro do teto — gate barato
        }

        // Daqui, todo desfecho exige a cadeia fechando: adoção vai ao grafo, e o ALARME de
        // conflito só é real ASSINADO (a raiz emitiu 2 conjuntos no mesmo epoch).
        let verdict = chain.validate(rebuilt, fixedRoot: fixed.identityRoot, now: now)
        if verdict == .uncertified { throw KeyRotationError.rootMismatch }
        // AD1 (§32.4): o conflito vem ANTES do vencido e do longo demais — um conflito assinado também fora do teto é o alarme.
        if sameEpoch && !sameOps { throw KeyRotationError.conflictingCertObject }   // N20c
        // §6: o modo é irreversível — o cert-object assinado que o troca (o auto-downgrade que tira a KEM do chip) é o mesmo sinal do
        // conflito: a raiz assinou o que o app nunca emite (G4 r23, I12)
        if rebuilt.hardwareMode != fixed.hardwareMode { throw KeyRotationError.conflictingCertObject }
        switch verdict {
        case .valid, .expiringSoon, .uncertified: break   // o não certificado saiu acima
        case .expired: throw KeyRotationError.expiredUpdate
        case .validityTooLong: throw KeyRotationError.overlongUpdate
        }
        return .adopt(rebuilt)
    }

    /// Sincronização IMPLÍCITA (N21): o cert-object que viaja com a mensagem — decode estrito e a MESMA regra única de adoção. O
    /// remetente é CONHECIDO (a mensagem veio dele), então valida direto contra a raiz fixada DELE.
    @_spi(SealboxInternal) public func adoptInBand(_ certObjectWire: Data, from contactID: UUID, now: Date) throws -> AdoptOutcome {
        try adopt(try decodeAttached(certObjectWire), for: contactID, now: now)
    }

    /// O decode estrito do anexo; o que não decodifica é `invalidObject` (o descarte `.malformed`).
    private func decodeAttached(_ wire: Data) throws -> CertObject {
        do { return try serializer.decodeCertObject(wire) }
        catch { throw KeyUpdateError.invalidObject }
    }

    /// O anexo que a mensagem trouxe (AD1, §32.4): o `adoptInBand` com um dono só do desfecho. Adota, ou devolve o motivo do descarte
    /// (a raiz não assina, não decodifica, o relógio recusa). O conflito e o ocupado sobem como antes. É o caminho do view once
    /// (`SessionService`); o anexo da mensagem de época só se grava pelo `adoptAttached(from:now:)`.
    @_spi(SealboxInternal) public func adoptAttached(_ wire: Data, from contactID: UUID, now: Date) throws -> AttachedAdoption {
        try Self.discarding({
            switch try adoptInBand(wire, from: contactID, now: now) {
            case .adopted(let epoch): return .adopted(epoch)
            case .ignoredStale: return .alreadyCurrent
            }
        }, as: { .discarded($0) })
    }

    /// Avalia um cert-object anexo em bytes para um candidato, SEM gravar (TASK-130 / F2-01): o decode estrito, o
    /// rollback, o `rebuild`, a cadeia contra a raiz guardada, o conflito e o relógio — o `adopt` partido antes do `adoptRotation`. Lança
    /// só o `conflictingCertObject` (com a cadeia fechando), a leitura do grafo (`contactStore.bundle(for:)`) e o `KeyBundleError` do
    /// `rebuild`; nunca o `AppGroupLockBusy` (não toma o lock da gravação).
    @_spi(SealboxInternal) public func evaluateAttached(_ wire: Data, for contactID: UUID,
                                                        now: Date) throws -> AttachedEvaluation {
        try Self.discarding({
            switch try decide(try decodeAttached(wire), for: contactID, now: now) {
            case .stale: return .alreadyCurrent
            case .adopt(let bundle): return .adoptable(bundle, bundle.certEpoch)
            }
        }, as: { .discarded($0) })
    }

    /// Avalia o anexo da mensagem de época aberta para um candidato, SEM gravar (TASK-130, spec §5.5/§7.1). Sem anexo, `nil`: nada a avaliar (não é um desfecho).
    @_spi(SealboxInternal) public func evaluateAttached(in opened: OpenedEpochMessage, for contactID: UUID,
                                                        now: Date) throws -> AttachedEvaluation? {
        guard let wire = opened.inner.certObject else { return nil }
        return try evaluateAttached(wire, for: contactID, now: now)
    }

    /// Grava a adoção do anexo do remetente PROVADO (TASK-130, spec §7.1): o `ProvenEpochSender` só sai do `authenticate`, e o ID é o
    /// da raiz fixada. Reavalia sob o lock, como o `adopt` de hoje, com o mesmo desfecho do `adoptAttached` de bytes. Sem anexo,
    /// `nil`: nada a gravar (não é um desfecho).
    @_spi(SealboxInternal) public func adoptAttached(from proven: ProvenEpochSender, now: Date) throws -> AttachedAdoption? {
        guard let wire = proven.attached else { return nil }
        return try adoptAttached(wire, from: proven.contactID, now: now)
    }

    /// O dono único do descarte do anexo (AD1, §32.4): a raiz que não assina, o que não decodifica e o relógio viram o motivo; o
    /// resto (o conflito, a leitura do grafo, o ocupado) sobe.
    private static func discarding<T>(_ body: () throws -> T, as discarded: (DiscardReason) -> T) throws -> T {
        do {
            return try body()
        } catch KeyRotationError.rootMismatch {
            return discarded(.notTheirs)
        } catch KeyUpdateError.invalidObject {
            return discarded(.malformed)
        } catch KeyRotationError.expiredUpdate, KeyRotationError.overlongUpdate {
            return discarded(.clock)
        }
    }

    /// §32.2 passo 4 — o contato PRÓPRIO adota o certificado vigente do meu bundle (o reissue legítimo: mesmo epoch, `notAfter` maior).
    /// O cert-object sai LOCAL, do bundle vigente (não o de emissão, que abre o estado de sessão), e não sai do aparelho. `nil` = o contato
    /// de id `id` não está no grafo: nada foi gravado. A guarda da SUK (o cache) e a do grafo ficam na fachada, antes desta chamada.
    @_spi(SealboxInternal) public func adoptOwnBundle(intoContact id: UUID, now: Date) throws -> AdoptOutcome? {
        guard BiometryRefusal.readDiscardingRefusal(.warmedJustBefore, { try contactStore.all() })?.contains(where: { $0.id == id }) == true else { return nil }   // `nil` = nada foi gravado; o descarte não decide escrita
        let co = try serializer.decodeCertObject(serializer.certObject(try keyStore.currentBundle()))
        return try adopt(co, for: id, now: now)
    }

    /// Sincronização EXPLÍCITA (N22): acha o contato cuja raiz FIXADA assina o cert-object (o
    /// update não carrega raiz — quem identifica é a assinatura) e delega à adoção. O contato PRÓPRIO
    /// (`ownID`) fica fora da busca (D-32-6). Nenhuma raiz de contato assina → `ownUpdate` se a MINHA
    /// assina, senão `unknownSigner` (erro tipado, não vira TOFU silencioso).
    @_spi(SealboxInternal) public func importKeyUpdate(_ update: KeyUpdate, now: Date, excluding ownID: UUID?) throws -> KeyUpdateAdoption {
        let co = try codec.decode(update)
        for contact in try contactStore.allStrict() where contact.id != ownID {
            guard let fixed = try BiometryRefusal.readOrNil({ try contactStore.bundle(for: contact.id) }),   // TASK-146: o trancar pode esfriar a SUK no meio do laço; a recusa sobe na 1.ª volta
                  let rebuilt = try? rebuild(co, identityRoot: fixed.identityRoot, name: fixed.name, invite: fixed.invite) else { continue }
            if case .uncertified = chain.validate(rebuilt, fixedRoot: fixed.identityRoot, now: now) { continue }
            // É DELE (a raiz fixada assina) — a adoção decide o resto (no-op N22 / erro N23 / adota).
            let outcome: AdoptOutcome
            do { outcome = try adopt(co, for: contact.id, now: now) }
            catch KeyRotationError.conflictingCertObject { throw KeyRotationError.conflictingUpdate(contactID: contact.id) }
            // TASK-146: o contato sai da leitura estrita de antes do laço, nunca relido depois de gravar (um trancar ali faria a recusa
            // apagar a adoção feita); o `adoptRotation` só muda a época entre os campos do `Contact`
            return KeyUpdateAdoption(contact: Self.adopted(contact, outcome), outcome: outcome)
        }
        // Nenhum contato assina: se a MINHA raiz assina, é a minha própria atualização (não é de contato nenhum).
        let mine = try keyStore.currentBundle()
        if let own = try? rebuild(co, identityRoot: mine.identityRoot, name: mine.name, invite: mine.invite),
           chain.validate(own, fixedRoot: mine.identityRoot, now: now) != .uncertified {
            throw KeyRotationError.ownUpdate
        }
        throw KeyRotationError.unknownSigner
    }

    /// O contato como a adoção o deixou: a época gravada pelo `adoptRotation`; o resto, como a leitura estrita o trouxe.
    private static func adopted(_ c: Contact, _ outcome: AdoptOutcome) -> Contact {
        guard case .adopted(let epoch) = outcome else { return c }
        return Contact(id: c.id, name: c.name, verificationState: c.verificationState, hardwareMode: c.hardwareMode,
                       theirCertEpoch: epoch, myEpochKnownToThem: c.myEpochKnownToThem, isStaleOnMyKeys: c.isStaleOnMyKeys,
                       awaitingConfirmation: c.awaitingConfirmation, addedAt: c.addedAt, verifiedAt: c.verifiedAt,
                       origin: c.origin, fingerprint: c.fingerprint)
    }

    /// O `KeyBundle` que o update significa: campos do CERT-OBJECT + raiz/nome FIXADOS do contato
    /// (§11 — o ensaio do `chainClosesFromDecoded`, F4.4a). O modo vem da presença da kemQuantumHW
    /// (o decode estrito já validou keyCount ⇔ presença).
    private func rebuild(_ co: CertObject, identityRoot: IdentityRootPublicKey, name: String, invite: Invite?) throws -> KeyBundle {
        try KeyBundle(kemClassic: co.kemClassic, kemCompact: co.kemCompact, kemQuantum: co.kemQuantum,
                      signClassic: co.signClassic, signQuantum: co.signQuantum, kemQuantumHW: co.kemQuantumHW,
                      identityRoot: identityRoot, certificate: co.certificate, name: name,
                      hardwareMode: co.kemQuantumHW != nil ? .hardware : .software,
                      certEpoch: co.certEpoch, notAfter: co.notAfter, invite: invite)
    }

    // MARK: - Exclusão das KEM antigas (N24 — timer fixo + trava-que-só-encurta)

    /// Status p/ a UI (§17 "chave antiga ainda usada por N contatos"): junta o índice do store
    /// (key/épocas), o `rotatedAt` do grafo e os contatos abaixo do epoch que aposentou a chave OU com a flag `isStaleOnMyKeys`
    /// (o que a última mensagem que gravou a marca mostrou, §32 V8-4; um contato conta uma vez só).
    @_spi(SealboxInternal) public func retainedOldKeys(now: Date) throws -> [OldKeyStatus] {
        let ts = try loadTimestamps()
        let retained = try keyStore.retainedOldKEMKeys()
        // §57: o N só sai lido. O grafo ilegível (o AEAD ou o JSON) NÃO é zero: toda retida sai com o N `nil`, e a listagem não lança
        // por isso — ela é também o filtro da purga, que apaga a vencida sem depender do grafo. QUALQUER erro vira `nil` (o
        // `ContactStore` é protocolo do SealboxCrypto: a causa é do SealboxKitCore, e "não lido" vale para todas).
        let contacts: [Contact]?
        do { contacts = try contactStore.allStrict() } catch { contacts = nil }
        let ownID = contacts != nil && !retained.isEmpty ? ownContactID() : nil
        return retained.map { r in
            expiryStatus(of: r, timestamps: ts, now: now, dependents: contacts.map { dependents(of: r, in: $0, excluding: ownID) })
        }
    }

    /// O ID determinístico da minha própria raiz, para excluir o contato próprio da contagem de dependentes (AT84-01).
    /// Se o bundle não puder ser lido, devolve `nil` (fail-safe: não exclui ninguém às cegas).
    private func ownContactID() -> UUID? {
        guard let mine = try? keyStore.currentBundle() else { return nil }
        return Contact.deterministicID(forEncodedRoot: serializer.encodeIdentity(mine.identityRoot))
    }

    /// Os contatos que ainda dependem da retida: abaixo do epoch que a aposentou OU com a flag `isStaleOnMyKeys`,
    /// excluído o contato próprio (`ownID`). Dono único da conta — a listagem e a trava mudam juntas.
    private func dependents(of r: RetainedKEMKey, in contacts: [Contact], excluding ownID: UUID?) -> Int {
        contacts.filter { $0.id != ownID && ($0.myEpochKnownToThem < r.retiredAtEpoch || $0.isStaleOnMyKeys) }.count
    }

    /// §22.3 — como `retainedOldKeys`, mas SEM o `contactStore.all()`: a decifra só precisa saber se alguma retida venceu
    /// (`.isExpired`), nunca quantos contatos dependem dela — `stillUsedByContacts` sai `nil`, não lido. Achado na
    /// implementação: chamar `retainedOldKeys` aqui lia `contacts.graph` de brinde, adiantando o instante em que um teste de
    /// lock ocupado (§20.6, o registro do recebimento) via o lock tomado — mudava A HORA da contenção, não só o custo.
    @_spi(SealboxInternal) public func retainedKeyExpiry(now: Date) throws -> [OldKeyStatus] {
        let ts = try loadTimestamps()
        return try keyStore.retainedOldKEMKeys().map { expiryStatus(of: $0, timestamps: ts, now: now, dependents: nil) }
    }

    /// O vencimento de uma retida, dono único da regra: as duas leituras acima mudam juntas se ela mudar.
    private func expiryStatus(of r: RetainedKEMKey, timestamps ts: [String: Date], now: Date,
                              dependents: Int?) -> OldKeyStatus {
        // Âncora perdido (não deveria; restore pré-F4.6) = tratar como VENCIDO — a direção
        // fail-safe que o §11 exige: um restore NUNCA pode re-estender a janela. A exceção (§39.5): a retida que o pacote ainda publicava começa no restore.
        let rotatedAt = ts[r.id.uuidString] ?? .distantPast
        return OldKeyStatus(id: r.id, key: r.key, introducedAtEpoch: r.introducedAtEpoch,
                            stillUsedByContacts: dependents, rotatedAt: rotatedAt,
                            daysUntilExpiry: Self.daysUntilExpiry(rotatedAt: rotatedAt, now: now,
                                                                  windowDays: retentionWindowDays()))
    }

    /// N24a/b: ANTES dos 30d a trava segura SE ainda há dependente LIDO (e só então — sem dependente,
    /// apagar cedo é a otimização que ENCURTA); sem ler os contatos, ela lança o erro da leitura e não apaga (§57); vencido o
    /// prazo, apaga incondicionalmente (o burn).
    @_spi(SealboxInternal) public func deleteOldKey(_ id: OldKeyID, now: Date, afterBurn: () -> Void = {}) throws {
        try underStateLock { try deleteOldKeyLocked(id, now: now, afterBurn: afterBurn) }
    }

    /// A decisão e o apagamento, já com o lock na mão (§20.13b item 2).
    private func deleteOldKeyLocked(_ id: OldKeyID, now: Date, afterBurn: () -> Void = {}) throws {
        // §57: o prazo primeiro, das fontes do `retainedKeyExpiry` (sem o grafo): a vencida apaga sem ler contato. Só a não vencida
        // conta os dependentes, pelo `allStrict` ESTRITO — o erro de leitura sobe como veio, nunca vira um `retentionActive` não contado.
        let ts = try loadTimestamps()
        if let r = try keyStore.retainedOldKEMKeys().first(where: { $0.id == id }) {
            let status = expiryStatus(of: r, timestamps: ts, now: now, dependents: nil)
            if !status.isExpired {
                let n = dependents(of: r, in: try contactStore.allStrict(), excluding: ownContactID())
                if n > 0 { throw KeyRotationError.retentionActive(daysLeft: status.daysUntilExpiry, dependents: n) }
            }
        }
        try performDelete(id, afterBurn: afterBurn)
    }

    /// §11 "Excluir agora" (N24d; implementado 04/07, auditoria K3) — o GATILHO DO USUÁRIO, não
    /// condição: força o apagamento da KEM antiga ANTES do prazo MESMO com dependentes (FS por
    /// época sob demanda — o caso do modelo severo). Como a trava-por-pares, SÓ ENCURTA a
    /// retenção, nunca a estende — não conflita com a anti-freeze (adiar continua impossível).
    /// A confirmação explícita e a LISTA de dependentes ("quem cifrar à chave velha fica
    /// ilegível") são da UI (§11) — `OldKeyStatus.stillUsedByContacts` carrega o número.
    @_spi(SealboxInternal) public func deleteOldKeyNow(_ id: OldKeyID, afterBurn: () -> Void = {}) throws {
        try underStateLock { try performDelete(id, afterBurn: afterBurn) }
    }

    /// O apagamento em si (comum ao timer/trava e ao "Excluir agora"): a chave morre no store e o
    /// âncora do timer sai do estado — juntos SEMPRE (âncora órfão re-apareceria como retida fantasma).
    private func performDelete(_ id: OldKeyID, afterBurn: () -> Void = {}) throws {
        try keyStore.deleteOldKEMKey(id, afterBurn: afterBurn)   // id desconhecido → o erro tipado do store
        try mutateState { _ = $0.rotatedAt.removeValue(forKey: id.uuidString) }
    }

    /// O timer AUTOMÁTICO (§11 "vencido o prazo, apaga incondicionalmente"): varre as vencidas.
    /// O app chama ao abrir (Fase 5/6) — a FS por época não depende de gesto do usuário.
    @_spi(SealboxInternal) public func purgeExpired(now: Date, afterBurn: () -> Void = {}) throws -> [OldKeyID] {
        // Sem identidade não há retidas — NO-OP honesto (F6.6: o boot em app virgem;
        // "nada a purgar" é estado, não erro — vale igual pro app pré-onboarding).
        // As sobras de uma rotação que caiu no meio (§20.14): melhor esforço, sem travar o boot (a próxima purga tenta de novo).
        try? keyStore.sweepOrphans()
        let retained: [RetainedKEMKey]
        do {
            retained = try keyStore.retainedOldKEMKeys()   // o índice é público: sem Face ID
        } catch KeychainEnclaveKeyStoreError.noIdentity {
            return []
        } catch KeychainEnclaveKeyStoreError.corruptedStore {
            try burnExpiredWhileIndexUnreadable(now: now, afterBurn: afterBurn)
        }
        // Sem retida não há o que purgar: nem o lock nem a chave de metadados são tocados (a parede do boot, 12/07). Uma retida
        // que nasça depois desta leitura ainda não venceu; a próxima purga a vê.
        guard !retained.isEmpty else { return [] }
        return try underStateLock {
            let expired = try retainedOldKeys(now: now).filter(\.isExpired)
            // ≤0: a trava nunca segura. Cada apagar é isolado (G4 r25, K1-2, o molde K3-4): a recusa de uma
            // não deixa as outras vencidas para trás nem pula o grampo abaixo; a primeira sobe no fim, e o chamador avisa o backup pelo que saiu.
            var purged: [OldKeyID] = []
            var refused: Error?
            for status in expired {
                do { try deleteOldKeyLocked(status.id, now: now, afterBurn: afterBurn); purged.append(status.id) }
                catch { refused = refused ?? error }
            }
            // O grampo da §41: a âncora no futuro (o relógio adiantado na rotação, ou no backup) baixa para o agora, UMA vez e
            // GRAVADA (em memória só, a idade seria sempre 0). Depois da varredura: a âncora futura nunca está vencida, e a
            // falha do grampo não pode impedir o apagado, que volta ao chamador. Sem âncora futura o `updateBlob` não grava.
            try? stateStore.updateBlob(named: Self.stateBlobName) { blob in
                var state = try Self.decodeState(blob)
                let future = state.rotatedAt.filter { $0.value > now }.keys
                guard !future.isEmpty else { return nil }
                for id in future { state.rotatedAt[id] = now }
                return try JSONEncoder().encode(state)
            }
            if let refused { throw refused }
            return purged
        }
    }

    /// §22.14.4 (o lance 4): o índice das retidas que não decodifica. Sem ele não há lista; as âncoras do `rotation.state` dizem quem venceu,
    /// pelo mesmo dono do limite e pela janela da instância, e o keystore apaga por nome. Sobe a recusa, senão o `corruptedStore`: a identidade
    /// segue sem leitura do keystore, e o `startSession` o descarta como hoje. A falha do lock, da chave de metadados ou da gravação do estado
    /// sobe no lugar: o que já saiu fica queimado, a âncora dele fica, e a próxima partida a tira (a conta ausente é sucesso).
    private func burnExpiredWhileIndexUnreadable(now: Date, afterBurn: () -> Void = {}) throws -> Never {
        // A parede do boot (N2): sem `rotation.state` não há âncora nem o que queimar, e nem o lock nem a chave de metadados são tocados.
        guard hasPersistedState() else { throw KeychainEnclaveKeyStoreError.corruptedStore }
        let refusal: Error? = try underStateLock {
            let windowDays = retentionWindowDays()
            let expired = try loadTimestamps().compactMap { anchor -> OldKeyID? in
                OldKeyStatus.isExpired(daysUntilExpiry: Self.daysUntilExpiry(rotatedAt: anchor.value, now: now, windowDays: windowDays))
                    ? OldKeyID(uuidString: anchor.key) : nil
            }
            let (burned, refused) = keyStore.burnRetainedWhileIndexUnreadable(expired)
            // Só a âncora do que saiu (a recusada fica, e a próxima partida tenta de novo); sem nada que saiu, o estado não se regrava (N4).
            if !burned.isEmpty {
                afterBurn()   // AT93-01: o material já morreu no Keychain — avisa antes de mutateState/throw mesmo com índice ilegível
                try mutateState { state in for id in burned { state.rotatedAt.removeValue(forKey: id.uuidString) } }
            }
            return refused
        }
        throw refusal ?? KeychainEnclaveKeyStoreError.corruptedStore
    }

    /// R26-K1 (C2c-2) — tira do `rotation.state` a âncora de todo id que o índice CRU das retidas (as escondidas da §39 inclusive) não lista:
    /// o passo do prazo apaga a KEM pelo `deleteOldKEMKey`, que não toca o estado, e o `performDelete` só vê ids do índice. Devolve os ids
    /// podados. O índice e o estado são lidos na MESMA seção crítica (uma rotação de outra operação, âncora e índice, não cai no meio). Nunca
    /// pede Face ID: o `updateBlob` aquece a chave por dentro do lock, e com a SUK fria o `beforeFetch` das fábricas recusa (§36) — a poda
    /// não roda e a próxima abertura a refaz. Falha fechada: qualquer erro (lock ocupado, índice ilegível, estado ilegível, gravação) não
    /// poda e não lança — o estado é metadado cifrado de uma chave já apagada. Sem estado, ou sem órfã, o `updateBlob` não grava.
    @_spi(SealboxInternal) @discardableResult public func pruneOrphanAnchors() -> [OldKeyID] {
        var pruned: [OldKeyID] = []
        try? stateStore.withExclusiveLock {
            let listed = Set(try keyStore.allRetainedKEMKeyIDs().map(\.uuidString))
            var orphans: [String] = []
            try stateStore.updateBlob(named: Self.stateBlobName) { blob in
                guard let blob else { return nil }
                var state = try Self.decodeState(blob)
                orphans = state.rotatedAt.keys.filter { !listed.contains($0) }
                guard !orphans.isEmpty else { return nil }
                for id in orphans { state.rotatedAt.removeValue(forKey: id) }
                return try JSONEncoder().encode(state)
            }
            pruned = orphans.compactMap { UUID(uuidString: $0) }
        }
        return pruned
    }

    /// A seção crítica da purga e do apagamento (§20.13b item 2): calcular as retidas e as âncoras, decidir e apagar sem que uma
    /// rotação de outra operação mude o estado no meio. O lock é o do `AppGroupStore`, a mesma instância reentrante do keystore
    /// (§20.2). A chave de metadados é aquecida ANTES (a Face ID nunca com o lock na mão); ocupado segue a §20.6.
    private func underStateLock<T>(_ body: () throws -> T) throws -> T {
        try stateStore.prepareKey()
        return try stateStore.withExclusiveLock(body)
    }

    // MARK: - rotation.state (o âncora do timer, DENTRO do grafo biométrico)

    /// `OldKeyID → rotatedAt` como blob cifrado pela metadataKey (AAD = nome) — a MESMA proteção
    /// do grafo de contatos ("dentro do grafo biométrico", modelo-de-seguranca). Chave do dict em
    /// `uuidString` (Dictionary<UUID,_> codifica como ARRAY em JSON — pegadinha evitada).
    /// §21.5: `currentSince` (modo → desde quando a KEM corrente vive) mora aqui, cifrado, ao lado do `rotatedAt` — nunca no
    /// índice público. Estado gravado antes da mudança decodifica sem ele (vazio).
    private struct RotationState: Codable {
        var rotatedAt: [String: Date] = [:]
        var currentSince: [String: Date] = [:]

        init() {}

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            rotatedAt = try c.decode([String: Date].self, forKey: .rotatedAt)
            currentSince = try c.decodeIfPresent([String: Date].self, forKey: .currentSince) ?? [:]
        }
    }
    private static let stateBlobName = "rotation.state"

    /// Há estado de rotação PERSISTIDO? Existência sem decifrar (parede do boot, 12/07): o
    /// `purgeExpired` do startSession DECIFRA este blob — se ele existe, o boot vai promptar,
    /// então a parede precisa contar com ele. A falha passageira do arquivo vale ausente, como no `mutateState` (TASK-140; G-D7, §22.9).
    @_spi(SealboxInternal) public func hasPersistedState() -> Bool {
        stateStore.blobExists(named: Self.stateBlobName, transientAsAbsent: true)
    }

    private func loadTimestamps() throws -> [String: Date] {
        try Self.decodeState(try readState()).rotatedAt
    }

    /// O blob do estado (§22.14.1): o que não abre (o AEAD que não confere, `corruptedBlob`) vale ausente, logo o estado vazio; a chave de
    /// metadados que falha (`SessionKeyProvider.Failure`) segue subindo — falha fechada para o Keychain.
    private func readState() throws -> Data? {
        do { return try stateStore.readBlob(named: Self.stateBlobName) } catch AppGroupStore.Failure.corruptedBlob { return nil }
    }

    /// O estado INTEIRO (§21.5): decodificar só o `rotatedAt` perderia o `currentSince` a cada gravação. O que não decodifica vale o estado
    /// vazio (§22.14.1): toda retida vence pela regra da âncora ausente, e a primeira gravação o regrava por cima — só encurta (PR1).
    private static func decodeState(_ blob: Data?) throws -> RotationState {
        guard let blob, let state = try? JSONDecoder().decode(RotationState.self, from: blob) else { return RotationState() }
        return state
    }

    /// Toda alteração do estado (§20.3): ler, alterar e gravar numa seção crítica do lock do App Group, pelo `updateBlob`. Devolve
    /// o que o bloco calcular (o lembrete devolve os modos vencidos de dentro da mesma seção).
    private func mutateState<T>(_ change: (inout RotationState) throws -> T) throws -> T {
        var result: T?
        try stateStore.updateBlob(named: Self.stateBlobName, overwritingUnreadable: true) { blob in
            var state = try Self.decodeState(blob)
            result = try change(&state)
            return try JSONEncoder().encode(state)
        }
        guard let result else { throw KeyRotationError.corruptedState }
        return result
    }

    /// O lembrete de girar (§21.5): os modos cuja KEM corrente passou da janela. Chamado só pela home do APP, com a sessão aberta
    /// (nunca no `startSession`). Sem janela, sai ANTES de tocar a chave (achado na
    /// implementação: a home não pode pedir Face ID por um lembrete desligado). Com janela, completa com `now` os modos sem entrada
    /// (identidade nova, estado de antes, restore, a janela recém-ligada) — o relógio conta dali. Só avisa: quem apaga é a purga (PR1).
    @_spi(SealboxInternal) public func retentionReminder(now: Date) throws -> Set<CryptoMode> {
        guard let window = retentionWindowDays().map({ min($0, Self.retentionDays) }) else { return [] }
        return try underStateLock {
            try mutateState { state in
                for mode in Self.allModes where state.currentSince[Self.modeKey(mode)] == nil {
                    state.currentSince[Self.modeKey(mode)] = now
                }
                return Set(Self.allModes.filter { mode in
                    guard let since = state.currentSince[Self.modeKey(mode)] else { return false }
                    return now.timeIntervalSince(since) > TimeInterval(window) * 86_400
                })
            }
        }
    }

    private static let allModes: [CryptoMode] = [.quantum, .classic, .compact]

    private static func modeKey(_ mode: CryptoMode) -> String {
        switch mode {
        case .quantum: "quantum"
        case .classic: "classic"
        case .compact: "compact"
        }
    }

    /// As KEMs do conjunto e os seus modos; as chaves de assinatura não contam (achado 8 da 2ª revisão da §21).
    private static func kemModes(_ keys: Set<RotatableKey>) -> Set<CryptoMode> {
        Set(keys.compactMap { key in
            switch key {
            case .kemClassic: .classic
            case .kemCompact: .compact
            case .kemQuantum, .kemQuantumHW: .quantum
            case .signQuantum, .signClassic: nil
            }
        })
    }

    /// Âncora da retida no restore (§39.5): a retida que o pacote AINDA publica
    /// (o índice à frente — `isHidden`) tem âncora = `now`, porque o relógio só
    /// começa quando o restore publica o bundle; as demais mantêm a âncora original.
    private static func restoredAnchor(of r: ExportableRetainedKEMKey,
                                       unpublished: Set<String>,
                                       certEpoch: UInt32,
                                       now: Date) -> Date {
        let hidden = RotationPublication.isHidden(key: r.key, retiredAtEpoch: r.retiredAtEpoch,
                                                  unpublished: unpublished, certEpoch: certEpoch)
        return hidden ? now : Date(timeIntervalSince1970: TimeInterval(r.rotatedAt))
    }

    /// O filtro da G4, etapa 3: a retida entra na nova geração só se, na âncora
    /// restaurada, ela ainda tem vida (janela padrão). As que já venciam no pacote
    /// somem para sempre — nunca mais reentram em `unexpiredRetained`.
    @_spi(SealboxInternal) public func unexpiredRetained(
        _ retained: [ExportableRetainedKEMKey],
        packageCertEpoch: UInt32,
        packageKeyEpochs: [String: UInt32],
        now: Date) -> [ExportableRetainedKEMKey] {
        let unpublished = RotationPublication.unpublishedKeys(
            currentIntroducedAt: packageKeyEpochs, certEpoch: packageCertEpoch)
        return retained.filter { r in
            let anchor = Self.restoredAnchor(of: r, unpublished: unpublished,
                                             certEpoch: packageCertEpoch, now: now)
            return Self.daysUntilExpiry(rotatedAt: anchor, now: now, windowDays: nil) > 0
        }
    }

    /// RESTORE (§12/N29): re-grava os ÂNCORAS vindos do backup (formato B, 2fa84ff: o blob não
    /// viaja — as entradas retidas carregam o `rotatedAt`; este é o dono do formato que o remonta).
    /// Um restore NUNCA re-ancora (§11) — o instante restaurado é o instante original. A exceção (§39.5): a retida que o pacote ainda
    /// publicava (`RotationPublication.isHidden`, pelos campos do pacote — a rotação parada entre o índice e o bundle) vem com 0, porque
    /// o relógio dela nunca começou; ele começa em `now`, quando o restore publica o bundle novo.
    @_spi(SealboxInternal) public func restoreAnchors(_ retained: [ExportableRetainedKEMKey], packageCertEpoch: UInt32,
                                                      packageKeyEpochs: [String: UInt32], now: Date) throws {
        let unpublished = RotationPublication.unpublishedKeys(currentIntroducedAt: packageKeyEpochs, certEpoch: packageCertEpoch)
        try mutateState { state in
            for r in retained {
                state.rotatedAt[r.id.uuidString] = Self.restoredAnchor(of: r, unpublished: unpublished,
                                                                       certEpoch: packageCertEpoch, now: now)
            }
        }
    }
}
