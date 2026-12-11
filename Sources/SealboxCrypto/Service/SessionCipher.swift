import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Recusas do cifrador de sessão (criptografia.md §19.16.11), um caso por copy decidida (`decisoes/forward-secrecy.md` §4.3,
/// §12.1 e §12.7; §19.5, §19.5b, §19.15, §19.16.5 e §19.16.6). Não ser sessão não é erro: é o `SessionOpenResult.notSession`.
@_spi(SealboxInternal) public enum SessionCipherError: Error, Equatable {
    case alreadyRead               // "mensagem já lida" (§19.5b-4)
    case earlierSession            // "de uma sessão anterior" (§19.15)
    case oldRound                  // "de uma parte antiga desta conversa; peça reenvio" (§19.16.5)
    case outOfOrder                // "chegou antes das anteriores: abra primeiro as mensagens anteriores desta conversa" (§19.16.6)
    case outOfWindow               // "fora da janela, peça reenvio" (§19.5)
    case tampered                  // "alterada no caminho" (§19.5b-8)
    case cannotOpenSession         // "não foi possível abrir a sessão; peça reenvio" (§19.5b-5)
    case uncertifiedKey            // no início, as copies do regime de época (§5.7, §11)
    case expiredSenderCertificate
    case invalidSignature
    case malformedBody             // corpo que não decodifica: a copy genérica do regime de época
    case keyShareOutsideOpening    // SBXS recebido fora do início (§19.7)
    case sessionClosed             // "sessão encerrada" — passou do prazo da janela de retenção (§26.1)
    case keyShareNeedsOpening      // SBXS pedido fora do início: a fachada abre sessão nova (§19.7)
    case noSession                 // envio numa sessão que o estado não tem
    case plaintextTooLarge         // teto E4
}

/// O remetente de um início, que a fachada resolve pelo contato do acerto (§19.16.11): o bundle e a raiz fixada.
@_spi(SealboxInternal) public struct SessionSender {
    let bundle: KeyBundle
    let fixedRoot: IdentityRootPublicKey

    @_spi(SealboxInternal) public init(bundle: KeyBundle, fixedRoot: IdentityRootPublicKey) {
        self.bundle = bundle
        self.fixedRoot = fixedRoot
    }
}

/// Uma mensagem de sessão aberta. `signed` quando foi ela que ABRIU a sessão: o primeiro início aceito de uma abertura, em que a
/// assinatura do início foi conferida (§19.17.4). A assinatura prova quem abriu a sessão, não o texto (§19.17.2); os INÍCIO
/// repetidos abrem pela cadeia, sem reconferir, e saem com `signed` falso.
@_spi(SealboxInternal) public struct SessionMessage {
    @_spi(SealboxInternal) public let text: SecureText
    /// O áudio do corpo 0x0E/0x0F (spec-audio-compor §16.3.1): `.absent`, `.kept` ou `.audioDiscarded` (o `parse` recusou; K9b, §16.4.1).
    @_spi(SealboxInternal) public let audio: MessageAudio
    @_spi(SealboxInternal) public let kind: SessionBodyKind
    /// A política de cópia do texto que quem enviou escolheu (§61), tirada do corpo decifrado; o key-share é `.blocked`.
    @_spi(SealboxInternal) public let copy: CopyPolicy
    @_spi(SealboxInternal) public let repostedOpening: Data?
    @_spi(SealboxInternal) public let certObject: Data?
    @_spi(SealboxInternal) public let contact: UUID
    @_spi(SealboxInternal) public let mode: CryptoMode
    @_spi(SealboxInternal) public let sessionID: Data
    @_spi(SealboxInternal) public let signed: Bool
    /// A chave que abriu a camada de fora — o `idChave` do rótulo (a `idChave` que a fase A achou).
    @_spi(SealboxInternal) public let outerKeyID: Data
}

/// O resultado de abrir: uma mensagem de sessão, ou não é sessão (rótulo fora da tabela, forma que não decodifica, §19.3) e a
/// fachada segue para o regime de época.
@_spi(SealboxInternal) public enum SessionOpenResult {
    case notSession
    case message(SessionMessage)
}

/// O cifrador da sessão 1:1 (§19.16). Fiação, no molde do `MessageCipher`: o KEM do modo (`SessionKEM`), a derivação e a tabela do
/// estado, o conteúdo assinado do início (`TBSBuilder`) e a assinatura de operação (`OperationSignature`). Regra de compromisso:
/// toda operação muda uma cópia do estado; no aceite a cópia vira o estado e a versão velha é zerada, e na recusa o estado não muda
/// e só a cópia é zerada — a escrita num `inout` que lança volta ao chamador (medido), por isso o estado nunca é mutado direto. A
/// exceção é a colisão num registro (§19.5b-5): a sessão é descartada, e o descarte é comprometido.
@_spi(SealboxInternal) public struct SessionCipher {
    let keyStore: KeyStore
    let myBundle: KeyBundle
    /// Relógio injetável: a lógica usa `clock()`; o `Date()` real fica na borda.
    private let clock: @Sendable () -> Date

    /// De onde saem as cópias dos decodes do corpo interno e do corpo (`PlaintextReader.Buffers`): o heap, na produção; a memória
    /// do teste, onde se mede que cada cópia foi zerada (G4, área 1, rodada 12).
    private let buffers: PlaintextReader.Buffers

    /// O CSPRNG do enchimento (§19.5b-12), injetável só para o teste do caminho de falha (G4 r23, KC1).
    private let random: SecureRandom

    @_spi(SealboxInternal) public init(keyStore: KeyStore, myBundle: KeyBundle, clock: @escaping @Sendable () -> Date = { Date() },
                                       random: SecureRandom = .system) {
        self.init(keyStore: keyStore, myBundle: myBundle, clock: clock, buffers: PlaintextReader.heap, random: random)
    }

    init(keyStore: KeyStore, myBundle: KeyBundle, clock: @escaping @Sendable () -> Date, buffers: @escaping PlaintextReader.Buffers,
         random: SecureRandom = .system) {
        self.keyStore = keyStore
        self.myBundle = myBundle
        self.clock = clock
        self.buffers = buffers
        self.random = random
    }

    private let codec = SessionEnvelopeCodec()
    private let tbs = TBSBuilder()
    private let serializer = CanonicalBundleSerializer()
    private let certificateChain = CertificateChain()

    /// Um INÍCIO preparado (§19.16.1, §19.17): a cripto e a assinatura ÚNICA do começo já feitas, nada gravado. Guarda a raiz, a
    /// cadeia A→B, a `dk` da sessão nova e o início pendente — o `enc`, a `ek_inicial` e a assinatura que toda mensagem da rodada 0
    /// vai repetir — até o `commitStart`; quem não o compromete chama `scrub()`. A fachada prepara fora do lock, porque a assinatura
    /// pede biometria, e compromete dentro dele (§19.11).
    @_spi(SealboxInternal) public struct PreparedStart {
        let payload: EncryptedPayload
        let contact: UUID
        let mode: CryptoMode
        let series: UInt32
        var root: SessionRoot
        var aToB: SessionChain
        let dk: OpeningPrivateKey
        var start: StoredSession.StartPending
        let openingPublic: Data

        @_spi(SealboxInternal) public mutating func scrub() {
            root.scrub()
            aToB.scrub()
            start.signature.secureScrub()
        }
    }

    /// Prepara um INÍCIO (§19.6, §19.16.1, §19.17): encapsula contra a abertura do destinatário, deriva a raiz e a cadeia A→B, publica
    /// a `ek_inicial`, **assina UMA vez o material do início** (as duas identidades, o modo, a abertura, o `enc` e a `ek_inicial` — o
    /// texto não entra; com `SBXS`, entra o hash do corpo, §19.17.2) e cifra o corpo na posição 0 com a assinatura DENTRO do
    /// plaintext. Não toca o estado. O modo é o da abertura.
    @_spi(SealboxInternal) public func prepareStart(_ body: SessionBody, to recipient: KeyBundle, contact: UUID,
                                                     opening: InviteOpening) throws -> PreparedStart {
        guard Self.withinLimit(body) else { throw SessionCipherError.plaintextTooLarge }
        let mode = opening.key.mode
        var kem = try SessionKEM.encapsulate(to: opening.key)
        defer { kem.ss.secureScrub() }
        var begun = SessionRoot.begin(sharedSecret: kem.ss)
        defer { begun.root.scrub(); begun.aToB.scrub() }
        let dk = try SessionKEM.generateRatchetKey(mode: mode)
        let ekInitial = SessionKEM.envelopeBytes(of: dk)
        let openingPublic = opening.key.rawRepresentation
        var encoded = SessionBodyCodec.encode(body)
        defer { encoded.secureScrub() }
        let signedBodyHash: Data? = body.kind == .keyShare ? Data(SHA3_256.hash(data: encoded)) : nil
        let content = tbs.sessionStartContent(initiatorIdentity: serializer.encodeIdentity(myBundle.identityRoot),
                                              responderIdentity: serializer.encodeIdentity(recipient.identityRoot),
                                              mode: opening.key.modeTag, openingPublic: openingPublic, enc: kem.enc,
                                              ekInitial: ekInitial, signedBodyHash: signedBodyHash)
        let signOps = try keyStore.messageSigningOperations(forMode: mode)
        let signature = try signOps.sign(tbs.constructTBS(algorithm: signOps.algorithm, content: content))
        let start = StoredSession.StartPending(enc: kem.enc, ekInitial: ekInitial, signature: signature, signedBodyHash: signedBodyHash)
        let label = SessionDerivation.openingLabel(publicKey: openingPublic, counter: 0, keyID: Self.keyID(of: recipient, mode: mode))
        let filler = try self.filler()
        let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: kem.enc,
                                                           ekInitial: ekInitial, ciphertext: Data()))
        let sessionID = begun.root.sessionID
        var mk = begun.aToB.advance(sessionID: sessionID)
        defer { mk.secureScrub() }
        var ct = try Self.sealStart(encodedBody: encoded, start: start, mode: mode, mk: mk, aad: aad)
        defer { ct.secureScrub() }   // a caixa de dentro é parte do corpo interno (§19.18.6): zerada depois de selada por fora
        let wire = try wrap(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: kem.enc,
                                            ekInitial: ekInitial, ciphertext: ct), mode: mode, recipient: recipient)
        return PreparedStart(payload: EncryptedPayload(text: wire.base64URLEncodedString()), contact: contact, mode: mode,
                             series: opening.series, root: begun.root, aToB: begun.aToB, dk: dk, start: start,
                             openingPublic: openingPublic)
    }

    /// Compromete um INÍCIO preparado (§19.16.5, §19.15): registra a janela do passo que espero do outro e grava a sessão, que substitui
    /// a anterior do mesmo lado naquele modo. Colisão no registro (§19.5b-5) ⇒ `cannotOpenSession`, e o estado não muda.
    @_spi(SealboxInternal) public func commitStart(_ prepared: inout PreparedStart, state: inout SessionState) throws -> EncryptedPayload {
        let (now, seconds) = instant()
        var work = state
        defer { work.scrub() }
        var labelKey = prepared.root.nextRoundLabelKey()
        defer { labelKey.secureScrub() }
        do {
            try work.table.registerRoundWindow(labelKey: labelKey, round: 1, session: prepared.root.sessionID, contact: prepared.contact,
                                               mode: prepared.mode, series: prepared.series, now: now)
        } catch {
            throw SessionCipherError.cannotOpenSession   // colisão (§19.5b-5): a sessão nova nunca entrou no estado
        }
        let session: StoredSession
        do {
            session = try StoredSession(contact: prepared.contact, series: prepared.series, mode: prepared.mode, initiatedByMe: true,
                                        sessionID: prepared.root.sessionID, root: prepared.root,
                                        send: .init(chain: prepared.aToB, acknowledged: false), recv: nil,
                                        previousReceiveRound: nil, dk: prepared.dk, ekOwed: nil, pending: nil,
                                        startPending: prepared.start, startOpening: prepared.openingPublic,
                                        lastAccepted: seconds, lastSent: seconds, skipped: [])
        } catch {
            throw SessionCipherError.cannotOpenSession
        }
        work.upsertSession(session, now: now)
        swap(&state, &work)
        return prepared.payload
    }

    /// Envia numa sessão do estado (§19.16.2, §19.16.4, §19.16.5, §19.17.1); a escolha da sessão é da fachada. Com `ek_devida`, o
    /// passo: encapsula contra ela, renasce a minha cadeia do material do passo, gera a `dk` nova, guarda o `enc`, a `ek_nova` e a
    /// `LK` do passo para repetir e registra a janela do passo seguinte, que espero do outro — a mensagem é RODADA. Sem `ek_devida` e
    /// com o passo pendente, RODADA de novo, com o mesmo `enc` e a mesma `ek_nova` (E2). **Na rodada 0, enquanto o meu início não é
    /// reconhecido, toda mensagem é INÍCIO** — o mesmo `enc`, a mesma `ek_inicial` e a mesma assinatura do início pendente, cada uma
    /// no seu contador; do 8 em diante só o cifrado, a CADEIA (§19.17.1). Reconhecido o início, devo o passo, e o passo é RODADA.
    @_spi(SealboxInternal) public func send(_ body: SessionBody, session: Data, recipient: KeyBundle,
                                             state: inout SessionState) throws -> EncryptedPayload {
        guard let index = state.sessions.firstIndex(where: { $0.sessionID == session }) else { throw SessionCipherError.noSession }
        guard body.kind != .keyShare else { throw SessionCipherError.keyShareNeedsOpening }   // o SBXS só sai no início (§19.7)
        guard Self.withinLimit(body) else { throw SessionCipherError.plaintextTooLarge }
        let (now, seconds) = instant()
        var next = state.sessions[index]
        defer { next.scrub() }
        var work = state
        defer { work.scrub() }
        if let ekOwed = next.ekOwed {
            var kem: (enc: Data, ss: Data)
            do { kem = try SessionKEM.encapsulate(to: try SessionKEM.ratchetPublicKey(ekOwed, mode: next.mode)) } catch {
                throw SessionCipherError.cannotOpenSession   // a `ek_devida` passou pela operação de prova ao chegar
            }
            defer { kem.ss.secureScrub() }
            var step = next.root.step(sharedSecret: kem.ss)
            defer { step.chain.scrub(); step.labelKey.secureScrub() }
            let dk = try SessionKEM.generateRatchetKey(mode: next.mode)
            next.send = .init(chain: step.chain, acknowledged: false)
            next.dk = dk
            next.ekOwed = nil
            next.pending = .init(enc: kem.enc, ekNew: SessionKEM.envelopeBytes(of: dk), labelKey: step.labelKey)
            var windowKey = next.root.nextRoundLabelKey()
            defer { windowKey.secureScrub() }
            do {
                try work.table.registerRoundWindow(labelKey: windowKey, round: next.root.round &+ 1, session: session,
                                                   contact: next.contact, mode: next.mode, series: next.series, now: now)
            } catch {
                throw discard(session, at: index, now: now, work: &work, state: &state)   // colisão (§19.5b-5)
            }
        }
        guard var chain = next.send?.chain else { throw SessionCipherError.cannotOpenSession }
        defer { chain.scrub() }
        let filler = try self.filler()
        // §19.18.7: a chave estática do destinatário no modo, do bundle gravado dele lido AGORA — o rótulo leva o idChave dela
        let keyID = Self.keyID(of: recipient, mode: next.mode)
        let wire: Data
        if let start = next.startPending, let openingPublic = next.startOpening {
            // rodada 0 ainda não reconhecida (§19.17.1): o rótulo é o de início, no contador da cadeia, e a FORMA do fio é do contador
            let counter = chain.counter
            let label = SessionDerivation.openingLabel(publicKey: openingPublic, counter: counter, keyID: keyID)
            var mk = chain.advance(sessionID: session)
            defer { mk.secureScrub() }
            if counter < SessionDerivation.openingWindow {
                // INÍCIO repetido: o material do início pendente na AAD e a assinatura dentro — qualquer uma da janela pode ser a primeira aberta
                let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil,
                                                                   enc: start.enc, ekInitial: start.ekInitial, ciphertext: Data()))
                var encoded = SessionBodyCodec.encode(body)
                defer { encoded.secureScrub() }
                var ct = try Self.sealStart(encodedBody: encoded, start: start, mode: next.mode, mk: mk, aad: aad)
                defer { ct.secureScrub() }   // a caixa de dentro é parte do corpo interno (§19.18.6): zerada depois de selada por fora
                wire = try wrap(try SessionEnvelope(form: .opening, label: label, filler: filler, ekNew: nil, enc: start.enc,
                                                ekInitial: start.ekInitial, ciphertext: ct), mode: next.mode, recipient: recipient)
            } else {
                // depois da janela de abertura (`openingWindow`) nenhuma pode ser a primeira aberta: só o cifrado, a forma CADEIA (18/09)
                let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                                                   ekInitial: nil, ciphertext: Data()))
                var ct = try Self.seal(body, mode: next.mode, mk: mk, aad: aad)
                defer { ct.secureScrub() }   // a caixa de dentro é parte do corpo interno (§19.18.6): zerada depois de selada por fora
                wire = try wrap(try SessionEnvelope(form: .chain, label: label, filler: filler, ekNew: nil, enc: nil,
                                                ekInitial: nil, ciphertext: ct), mode: next.mode, recipient: recipient)
            }
        } else {
            // sem início pendente só há RODADA (§19.17.1): as invariantes do estado não deixam outro caso; a CADEIA só sai acima
            guard let pending = next.pending else { throw SessionCipherError.cannotOpenSession }
            let label = SessionDerivation.roundLabel(lk: pending.labelKey, counter: chain.counter, keyID: keyID)
            let aad = SessionEnvelopeCodec.aad(try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: pending.ekNew,
                                                               enc: pending.enc, ekInitial: nil, ciphertext: Data()))
            var mk = chain.advance(sessionID: session)
            defer { mk.secureScrub() }
            var ct = try Self.seal(body, mode: next.mode, mk: mk, aad: aad)
            defer { ct.secureScrub() }   // a caixa de dentro é parte do corpo interno (§19.18.6): zerada depois de selada por fora
            wire = try wrap(try SessionEnvelope(form: .round, label: label, filler: filler, ekNew: pending.ekNew,
                                            enc: pending.enc, ekInitial: nil, ciphertext: ct), mode: next.mode, recipient: recipient)
        }
        next.send?.chain = chain
        next.lastSent = seconds
        work.sessions[index] = try Self.checked(next)
        let payload = EncryptedPayload(text: wire.base64URLEncodedString())
        swap(&state, &work)
        return payload
    }

    /// A chave do rótulo aberta sobre a camada de fora, pelo chaveiro do cifrador: com o chaveiro rotacionável, a chave viva daquele
    /// `idChave` pela faixa dela (§19.18.2); sem ele (os dublês dos testes), a corrente do modo. LANÇA o que a leitura lança (o Face ID
    /// cancelado, a chave que saiu do chaveiro); o que o `open` do HPKE lança volta em `.failure` (TASK-134).
    /// TASK-136: `context` = o passe do ATO (o que já abriu a SUK); o ausente = o de sempre.
    @_spi(SealboxInternal) public func openStatic(_ found: SessionFound, context: borrowing AuthGrant) throws -> Result<Data, any Error> {
        let request = Self.outerRequest(found)
        guard let rotatable = keyStore as? RotatableKeyStore else { return try keyStore.hpkeOpen(forMode: found.mode, request, context: context) }
        guard let viva = try rotatable.chavesVivas(modo: found.mode).first(where: { $0.idChave == found.keyID }) else {
            throw KeychainEnclaveKeyStoreError.epochUnavailable(0)
        }
        return try rotatable.hpkeOpen(forMode: found.mode, atEpoch: viva.introduzidaEm, request, context: context)
    }

    // MARK: - §19.18.6: a recepção em três fases

    /// O que a busca achou na fase A: o rótulo, o enchimento, o modo e o `idChave` da posição, o acerto, e o wire de fora já
    /// decodificado pelo modo. Nada aqui é segredo.
    @_spi(SealboxInternal) public struct SessionFound: Sendable {
        let label: Data
        let filler: Data
        let mode: CryptoMode
        let keyID: Data
        /// Registro do achado da fase A: a fase C decide pelo estado de AGORA (a rebusca) e não o compara (não pareada → pareada entre as fases é legítimo); fica para a régua plantar o mutante que pula a rebusca.
        let lookup: SessionLookupTable.Lookup
        let outer: SessionOuterWire
    }

    /// O resultado da fase A (§19.18.6): não é sessão (a fachada segue para o regime de época), danificada (o rótulo acertou e a camada de
    /// fora não decodifica), já lida, de uma sessão anterior — sem Face ID —, ou achada.
    @_spi(SealboxInternal) public enum SessionLocation: Sendable {
        case notSession
        /// O rótulo acertou a tabela (uma posição viva ou uma abertura) e a camada de fora não passa no decode estrito (o fio
        /// truncado, o comprimento ou o magic adulterado): a fachada tenta o regime de época e, falhando, recusa com `sessionTampered`, sem varredura.
        case damaged
        case alreadyRead
        case earlierSession
        /// §26.1: a sessão passou do prazo da janela de retenção — sem valor associado, nenhum consumidor usa mais que o caso.
        case closedSession
        case found(SessionFound)
    }

    /// O corpo interno aberto na fase B: segredo nosso, num buffer zerável, zerado por quem o recebe em todo caminho.
    @_spi(SealboxInternal) public struct SessionInner {
        var body: Data
        let found: SessionFound
        @_spi(SealboxInternal) public mutating func scrub() { body.secureScrub() }
    }

    /// Fase A (§19.18.6), SÓ de leitura (a fachada a chama num `withSessionState` que não muda o estado): os 12 B, a busca exata e o
    /// decode estrito da camada de fora pelo modo da posição. Rótulo fora da tabela ⇒ `notSession`; rótulo achado e wire de fora que
    /// não decodifica ⇒ `damaged` (a ordem da §19.3: busca → forma → fallback posicional; uma mensagem de época cujo cabeçalho colida com um
    /// rótulo continua abrindo). Posição consumida, substituída ou encerrada pelo prazo (§26.1) ⇒ a resposta do estado, sem Face ID nem fase B.
    @_spi(SealboxInternal) public static func locate(_ payload: EncryptedPayload, state: SessionState) -> SessionLocation {
        guard PastedWireLimit.withinLimit(payload.text), let wire = Data(base64URLEncoded: payload.text), wire.count >= 12 else {
            return .notSession
        }
        let label = Data(wire.dropFirst(4).prefix(8))
        let lookup = state.lookup(label)
        let mode: CryptoMode, keyID: Data
        switch lookup {
        case .miss: return .notSession
        case .alreadyRead: return .alreadyRead
        case .earlierSession: return .earlierSession
        case .closedSession: return .closedSession
        case .unpairedOpening(let m, _, _, let k): (mode, keyID) = (m, k)
        case .hit(let hit): (mode, keyID) = (hit.mode, hit.keyID)
        }
        guard let outer = try? SessionOuterCodec().decode(wire, mode: mode) else { return .damaged }
        return .found(SessionFound(label: label, filler: outer.filler, mode: mode, keyID: keyID, lookup: lookup, outer: outer))
    }

    /// Fase B (§19.18.6), SEM lock e sem estado: abre a camada de fora com a privada estática da chave do rótulo. Falha na ABERTURA
    /// ⇒ `nil`, e a fachada segue para o regime de época, como o rótulo não achado; a biometria cancelada (o `LAError`) sobe como hoje, sem
    /// cair no regime de época. A LEITURA da chave fica fora de qualquer «→ nil» (TASK-134): o que ela lança sobe.
    @_spi(SealboxInternal) public func openOuter(_ found: SessionFound, context: borrowing AuthGrant) throws -> SessionInner? {
        try Self.inner(found, from: try openStatic(found, context: context))
    }

    /// Só a etapa de ABERTURA decide entre «não abriu» e «sobe».
    @_spi(SealboxInternal) public static func inner(_ found: SessionFound, from outcome: Result<Data, any Error>) throws -> SessionInner? {
        switch outcome {
        case .success(let body): return SessionInner(body: body, found: found)
        case .failure(let biometric as LAError): throw biometric
        case .failure: return nil
        }
    }

    /// O pedido da camada de fora: o `enc`, o cifrado e o cabeçalho em claro (a AAD) da posição achada, no modo dela.
    @_spi(SealboxInternal) public static func outerRequest(_ found: SessionFound) -> HPKEOpenRequest {
        SessionOuterLayer.openRequest(encE: found.outer.encE, ctE: found.outer.ctE,
                                      header: SessionOuterLayer.header(label: found.label, filler: found.filler), mode: found.mode)
    }

    /// Fase C (§19.18.6), SOB o lock: refaz a busca do MESMO rótulo no estado de agora. Consumida, substituída ou encerrada pelo
    /// prazo entre A e C (outra operação leu a mesma mensagem; a sessão foi substituída; o `expire` desta fase encerrou, §26.1) ⇒ a
    /// resposta do estado novo, sem consumir nada; o rótulo sumiu (purga, pânico, restore) ⇒ o regime de época. Ainda viva ⇒ a recepção de
    /// hoje sobre o corpo interno, pelo acerto de agora: decode da forma,
    /// camada de dentro, ratchet, consumo só depois de a de dentro autenticar (§19.5b-8). Aberta a camada de fora com a minha chave
    /// estática de sessão, a de dentro que falha é a recusa de sessão, sem cair no regime de época.
    @_spi(SealboxInternal) public func receive(_ inner: inout SessionInner, state: inout SessionState,
                                                sender: (UUID) throws -> SessionSender?,
                                                candidates: () throws -> [(contact: UUID, sender: SessionSender)] = { [] }) throws
        -> SessionOpenResult {
        let found = inner.found
        switch state.lookup(found.label) {
        case .miss:
            return .notSession
        case .alreadyRead:
            throw SessionCipherError.alreadyRead
        case .earlierSession:
            throw SessionCipherError.earlierSession
        case .closedSession:
            // §26.1: o prazo venceu entre a fase A e esta rebusca (o `expire` desta fase C encerrou) — trata como o
            // `.earlierSession`, na mesma posição do switch: lança, sem consumir.
            throw SessionCipherError.sessionClosed
        case .unpairedOpening(let mode, let series, let counter, let keyID):
            // abertura de grupo ainda não pareado (§19.13, §19.14): o remetente sai da assinatura, entre os candidatos
            return try withInnerEnvelope(inner, form: .opening, mode: mode) { envelope in
                try receiveUnpairedStart(envelope, mode: mode, series: series, counter: counter, keyID: keyID, state: &state,
                                         candidates: candidates())
            }
        case .hit(let hit):
            // §19.17.3: o que separa o PRIMEIRO início da posição de uma sessão que já nasceu é a sessão do acerto
            if hit.form == .opening, hit.session == SessionLookupTable.noSession {
                return try withInnerEnvelope(inner, form: .opening, mode: hit.mode) { envelope in
                    try receiveStart(envelope, hit: hit, state: &state, sender: sender)
                }
            }
            // a forma do fio é a do contador (§19.17.1: o início na janela de abertura, só o cifrado depois dela). Posição viva sem sessão no
            // estado: defesa — quem tira sessão (`upsertSession`, `expire`, `purge(contact:)`, `discard`) trata a tabela no mesmo ato —, e o regime de época
            guard let index = state.sessions.firstIndex(where: { $0.sessionID == hit.session }) else { return .notSession }
            return try withInnerEnvelope(inner, form: Self.wireForm(of: hit), mode: hit.mode) { envelope in
                try receive(envelope, hit: hit, index: index, state: &state)
            }
        }
    }

    /// O corpo interno decodificado pela forma que a tabela diz (§19.18.1), com o cabeçalho do fio, entregue ao `body` e zerado na
    /// volta, em todo caminho: o corpo aberto é segredo nosso (§19.18.6), e o envelope que sai dele nasce e morre aqui, um dono só
    /// (o que o estado guardar de um campo é outra referência, que o `scrub` não toca). Aberta a camada de fora, o corpo que não
    /// decodifica é recusa de sessão (a mensagem é de sessão para mim), não o regime de época.
    private func withInnerEnvelope<T>(_ inner: SessionInner, form: SessionForm, mode: CryptoMode,
                                      _ body: (SessionEnvelope) throws -> T) throws -> T {
        var envelope: SessionEnvelope
        do {
            envelope = try codec.decodeBody(inner.body, label: inner.found.label, filler: inner.found.filler, as: form, mode: mode,
                                            buffers: buffers)
        } catch {
            throw SessionCipherError.tampered
        }
        defer { envelope.scrub() }
        return try body(envelope)
    }

    /// Sela a mensagem de sessão por fora (§19.18.1): o corpo interno (a mensagem sem os 14 B), um HPKE novo para a chave KEM
    /// estática do destinatário no modo, e o wire de fora. O corpo interno é segredo nosso: zerado depois de selado.
    private func wrap(_ e: SessionEnvelope, mode: CryptoMode, recipient: KeyBundle) throws -> Data {
        var body = try codec.encodeBody(e, mode: mode)
        defer { body.secureScrub() }
        let sealed = try SessionOuterLayer.seal(body: body, header: SessionOuterLayer.header(label: e.label, filler: e.filler),
                                                recipient: recipient, mode: mode)
        return try SessionOuterCodec().encode(SessionOuterWire(label: e.label, filler: e.filler, encE: sealed.encE, ctE: sealed.ctE),
                                              mode: mode)
    }

    /// O `idChave` da chave estática de um bundle no modo (§19.18.2): o que quem envia põe no rótulo.
    static func keyID(of bundle: KeyBundle, mode: CryptoMode) -> Data {
        SessionDerivation.keyID(mode: mode, publicKey: bundle.kemPublicKey(mode: mode).rawRepresentation)
    }

    /// O PRIMEIRO início de uma abertura, aberto numa cópia, sem tocar o estado (§19.17.4): a privada da abertura pela janela de
    /// rótulos → decapsular → a raiz e a cadeia A→B → as `MK` das posições puladas até o contador do acerto → AEAD → o plaintext do
    /// início. Nada aqui autentica o remetente: quem o faz é a assinatura de dentro, conferida depois. Tudo é zerado por quem recebe.
    private struct OpenedStart {
        let group: Data
        let opening: IssuedOpening
        var root: SessionRoot
        var chain: SessionChain        // já depois do contador do acerto
        var skipped: [SkippedKey]      // as posições 0…c−1, no máximo `openingWindow` − 1 (a janela nasce 0…`openingWindow` − 1)
        var signature: Data
        let signedBodyHash: Data?
        var body: SessionBody
        let bodyHash: Data             // SHA3-256 do corpo como veio, para o `h_corpo_assinado` do SBXS

        mutating func scrub() {
            root.scrub()
            chain.scrub()
            for i in skipped.indices { skipped[i].scrub() }
            signature.secureScrub()
            body.scrub()
        }
    }

    private func openFirstStart(_ e: SessionEnvelope, owner: UUID?, mode: CryptoMode, series: UInt32, counter: UInt32, keyID: Data,
                                seconds: UInt64, state: SessionState) throws -> OpenedStart {
        guard let enc = e.enc, let ekInitial = e.ekInitial, counter < SessionDerivation.openingWindow,
              let match = Self.startOpening(label: e.label, counter: counter, keyID: keyID, owner: owner, mode: mode, series: series,
                                            state: state)
        else { throw SessionCipherError.cannotOpenSession }
        var ss: Data
        do { ss = try SessionKEM.decapsulate(enc, with: match.opening.key) } catch { throw SessionCipherError.cannotOpenSession }
        defer { ss.secureScrub() }
        var begun = SessionRoot.begin(sharedSecret: ss)
        var skipped: [SkippedKey] = []
        var keep = false
        defer { if !keep { begun.root.scrub(); begun.aToB.scrub(); for i in skipped.indices { skipped[i].scrub() } } }
        let sessionID = begun.root.sessionID
        while begun.aToB.counter < counter {
            let c = begun.aToB.counter
            skipped.append(SkippedKey(round: 0, counter: c, mk: begun.aToB.advance(sessionID: sessionID), registeredAt: seconds))
        }
        var mk = begun.aToB.advance(sessionID: sessionID)
        defer { mk.secureScrub() }
        var plaintext: Data
        do { plaintext = try Self.openBox(e.ciphertext, mk: mk, aad: SessionEnvelopeCodec.aad(e)) } catch {
            throw SessionCipherError.cannotOpenSession
        }
        defer { plaintext.secureScrub() }
        do { try SessionKEM.validate(try SessionKEM.ratchetPublicKey(ekInitial, mode: mode)) } catch {
            throw SessionCipherError.cannotOpenSession
        }
        // plaintext que não é o de um início: a recusa do início, sem distinguir o motivo (§19.17.4)
        // o SBXS fora do lugar é recusado dentro do startBody, antes de qualquer cópia (§19.17.2)
        let parsed: (signature: Data, signedBodyHash: Data?, body: SessionBody, bodyHash: Data)
        do {
            parsed = try Self.startBody(from: &plaintext, mode: mode, counter: counter, buffers: buffers)
        } catch SessionCipherError.keyShareOutsideOpening {
            throw SessionCipherError.keyShareOutsideOpening
        } catch {
            throw SessionCipherError.cannotOpenSession
        }
        keep = true
        return OpenedStart(group: match.group, opening: match.opening, root: begun.root, chain: begun.aToB, skipped: skipped,
                           signature: parsed.signature, signedBodyHash: parsed.signedBodyHash, body: parsed.body,
                           bodyHash: parsed.bodyHash)
    }

    /// Recebe o PRIMEIRO início numa abertura de grupo pareado (§19.17.4): abrir numa cópia → cadeia do remetente (§5.7) →
    /// assinatura de dentro → o compromisso. Falha antes do compromisso não muda nada.
    private func receiveStart(_ e: SessionEnvelope, hit: SessionLookupTable.Hit, state: inout SessionState,
                              sender resolve: (UUID) throws -> SessionSender?) throws -> SessionOpenResult {
        guard let sender = try resolve(hit.contact), let enc = e.enc, let ekInitial = e.ekInitial else {
            throw SessionCipherError.cannotOpenSession
        }
        let (now, seconds) = instant()
        var opened = try openFirstStart(e, owner: hit.contact, mode: hit.mode, series: hit.series, counter: hit.counter,
                                        keyID: hit.keyID, seconds: seconds, state: state)
        defer { opened.scrub() }
        try checkChain(sender, now: now)
        guard verifies(opened, from: sender, mode: hit.mode, enc: enc, ekInitial: ekInitial) else {
            throw SessionCipherError.invalidSignature
        }
        return try commitFirstStart(e, opened: &opened, ekInitial: ekInitial, outerKeyID: hit.keyID, contact: hit.contact, mode: hit.mode,
                                    series: hit.series, counter: hit.counter, pairing: false, now: now, seconds: seconds,
                                    state: &state)
    }

    /// Recebe o PRIMEIRO início numa abertura de grupo ainda não pareado (§19.13: o convite por texto sem `usedConviteID`): abre
    /// numa cópia, e o remetente é o único candidato cuja assinatura de dentro confere — o TBS amarra as duas identidades, a
    /// abertura, o `enc` e a `ek_inicial` —; o aceite pareia o grupo com ele. Nenhum candidato assina, ou mais de um ⇒
    /// `cannotOpenSession`, sem gastar a abertura.
    private func receiveUnpairedStart(_ e: SessionEnvelope, mode: CryptoMode, series: UInt32, counter: UInt32, keyID: Data,
                                      state: inout SessionState,
                                      candidates: [(contact: UUID, sender: SessionSender)]) throws -> SessionOpenResult {
        guard let enc = e.enc, let ekInitial = e.ekInitial else { throw SessionCipherError.cannotOpenSession }
        let (now, seconds) = instant()
        var opened = try openFirstStart(e, owner: nil, mode: mode, series: series, counter: counter, keyID: keyID, seconds: seconds,
                                        state: state)
        defer { opened.scrub() }
        let signers = candidates.filter { verifies(opened, from: $0.sender, mode: mode, enc: enc, ekInitial: ekInitial) }
        guard signers.count == 1, let signer = signers.first else { throw SessionCipherError.cannotOpenSession }
        try checkChain(signer.sender, now: now)
        return try commitFirstStart(e, opened: &opened, ekInitial: ekInitial, outerKeyID: keyID, contact: signer.contact, mode: mode, series: series,
                                    counter: counter, pairing: true, now: now, seconds: seconds, state: &state)
    }

    /// A cadeia do remetente (§5.7): na janela de aviso ainda vale; vencida, ou sem certificação, recusa.
    private func checkChain(_ sender: SessionSender, now: Date) throws {
        switch certificateChain.validate(sender.bundle, fixedRoot: sender.fixedRoot, now: now) {
        case .valid, .expiringSoon: break
        case .expired: throw SessionCipherError.expiredSenderCertificate
        case .uncertified, .validityTooLong: throw SessionCipherError.uncertifiedKey
        }
    }

    /// A assinatura de DENTRO do início confere com a identidade do remetente (§19.17.2): o TBS amarra as duas identidades, o modo,
    /// a abertura pública, o `enc`, a `ek_inicial` e o `h_corpo_assinado` — o texto não entra.
    private func verifies(_ opened: OpenedStart, from sender: SessionSender, mode: CryptoMode, enc: Data, ekInitial: Data) -> Bool {
        let content = tbs.sessionStartContent(initiatorIdentity: serializer.encodeIdentity(sender.bundle.identityRoot),
                                              responderIdentity: serializer.encodeIdentity(myBundle.identityRoot),
                                              mode: opened.opening.key.modeTag, openingPublic: opened.opening.key.publicKey.rawRepresentation,
                                              enc: enc, ekInitial: ekInitial, signedBodyHash: opened.signedBodyHash)
        let tbsData = tbs.constructTBS(algorithm: OperationSignature.algorithm(for: mode), content: content)
        return OperationSignature.verifier(for: sender.bundle, mode: mode).isValidSignature(opened.signature, for: tbsData)
    }

    /// O COMPROMISSO do primeiro início, só depois da assinatura (§19.17.4): com `pairing`, a abertura é de um grupo ainda não
    /// pareado, e o grupo pareia com o contato antes de consumir (§19.13, §19.15: sai o grupo anterior dele, e a série consumida dele
    /// zera); a privada da abertura morre; as aberturas de série menor se aposentam; a janela daquela abertura passa a ser da sessão,
    /// deslizada até `contador + receiveWindow`; as posições puladas viram skipped keys; e a sessão nasce com a recepção na rodada 0, depois do
    /// contador aceito, devendo o passo 1 contra a `ek_inicial`.
    private func commitFirstStart(_ e: SessionEnvelope, opened: inout OpenedStart, ekInitial: Data, outerKeyID: Data, contact: UUID, mode: CryptoMode,
                                  series: UInt32, counter: UInt32, pairing: Bool, now: Date, seconds: UInt64,
                                  state: inout SessionState) throws -> SessionOpenResult {
        let openingPublic = opened.opening.key.publicKey.rawRepresentation
        let sessionID = opened.root.sessionID
        var work = state
        defer { work.scrub() }
        if pairing {
            // a colisão de rótulo do pareamento (62.4) é a mesma recusa do `acceptStart` logo abaixo; a cópia `work` se descarta sem gravar
            do { _ = try work.pairGroup(inviteID: opened.group, contact: contact, now: now) } catch SessionLookupTable.TableError.labelCollision {
                throw SessionCipherError.cannotOpenSession
            }
        }
        _ = work.consumeOpening(inviteID: opened.group, mode: opened.opening.key.modeTag, series: opened.opening.series)
        work.retireOpenings(contact: contact, mode: opened.opening.key.modeTag, below: opened.opening.series)
        guard work.table.acceptStart(label: e.label, publicKey: openingPublic, session: sessionID, now: now) else {
            throw SessionCipherError.cannotOpenSession
        }
        let session: StoredSession
        do {
            session = try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: false,
                                        sessionID: sessionID, root: opened.root, send: nil,
                                        recv: .init(chain: opened.chain, labelKey: nil), previousReceiveRound: nil, dk: nil,
                                        ekOwed: ekInitial, pending: nil, startPending: nil, startOpening: openingPublic,
                                        lastAccepted: seconds, lastSent: 0, skipped: opened.skipped)
        } catch {
            throw SessionCipherError.cannotOpenSession
        }
        work.upsertSession(session, now: now)
        let message = SessionMessage(text: SecureText(opened.body.text), audio: try MessageAudio(opening: opened.body.audio, discarded: opened.body.audioDiscarded != nil), kind: opened.body.kind, copy: opened.body.copy,
                                     repostedOpening: opened.body.repostedOpening, certObject: opened.body.certObject,
                                     contact: contact, mode: mode, sessionID: sessionID, signed: true, outerKeyID: outerKeyID)
        swap(&state, &work)
        return .message(message)
    }

    /// A abertura de um primeiro início, pelo rótulo da posição (§19.16.11, §19.17.3): nos grupos pareados com `owner`, ou nos ainda
    /// não pareados (`nil`); exatamente uma, do modo e da série do acerto — senão `nil`.
    private static func startOpening(label: Data, counter: UInt32, keyID: Data, owner: UUID?, mode: CryptoMode, series: UInt32,
                                     state: SessionState) -> (group: Data, opening: IssuedOpening)? {
        let found = state.groups.filter { $0.pairedContact == owner }.flatMap { group in
            group.openings.filter {
                SessionDerivation.openingLabel(publicKey: $0.key.publicKey.rawRepresentation, counter: counter, keyID: keyID) == label
            }.map { (group: group.id, opening: $0) }
        }
        guard found.count == 1, let match = found.first, match.opening.key.publicKey.mode == mode,
              match.opening.series == series else {
            return nil
        }
        return match
    }

    /// O cert-object de um primeiro início, lido sem gravar (§19.16.11; §11; `decisoes/forward-secrecy.md` §13.1 item 1). O
    /// cert-object viaja dentro do AEAD; rodada a chave de assinatura do remetente, ou vencida a cadeia dele, a recepção recusa, e a
    /// assinatura só confere depois de a fachada adotar esse cert-object — é o recurso de FALHA de sempre, não um passo de toda
    /// tentativa (§19.17.4). Aqui: rótulo → abertura ainda não usada → abrir numa cópia → corpo, sem verificar assinatura e sem tocar o
    /// estado, com o derivado zerado. `nil` se não é primeiro início do estado, se não abre, ou se não traz cert-object que
    /// decodifica. Nada aqui autentica a mensagem: quem autentica o cert-object é a raiz fixada, na adoção.
    /// §19.18.6: lê do corpo interno JÁ aberto na fase B — a camada de fora não se abre de novo (um Face ID só por leitura).
    @_spi(SealboxInternal) public func peekStartCertObject(_ inner: SessionInner, state: SessionState) -> Data? {
        let owner: UUID?, mode: CryptoMode, series: UInt32, counter: UInt32, keyID: Data
        switch state.lookup(inner.found.label) {
        case .unpairedOpening(let m, let s, let c, let k):
            (owner, mode, series, counter, keyID) = (nil, m, s, c, k)
        case .hit(let hit) where hit.form == .opening && hit.session == SessionLookupTable.noSession:
            (owner, mode, series, counter, keyID) = (hit.contact, hit.mode, hit.series, hit.counter, hit.keyID)
        default:
            return nil
        }
        guard var opened = try? withInnerEnvelope(inner, form: .opening, mode: mode, { e in
            try openFirstStart(e, owner: owner, mode: mode, series: series, counter: counter, keyID: keyID,
                               seconds: instant().seconds, state: state)
        }) else {
            return nil
        }
        defer { opened.scrub() }
        guard let certObject = opened.body.certObject, (try? serializer.decodeCertObject(certObject)) != nil else { return nil }
        return certObject
    }

    /// §19.17.7 — a VARREDURA, só de leitura: a mensagem que não está na tabela é desta conversa, à frente da janela? Percorre, por
    /// função direta do contador (a CADEIA depois da janela de abertura tem o rótulo de INÍCIO: não se anda cadeia), até `scanAhead` posições de
    /// (a) cada recepção viva — na rodada 0 pelos rótulos de INÍCIO da abertura da sessão, da rodada 1 em diante pelos de RODADA da
    /// `LK` da época —, (b) o passo que espero de cada sessão, pela `LK` seguinte, e (c) cada abertura viva ainda sem sessão, de
    /// grupo pareado ou não. Devolve quantas posições faltam abrir antes dela, ou `nil`. Nada muda, nada é guardado. A fachada só
    /// chama quando a mensagem também não abriu como de época: a mensagem de época comum não paga a varredura.
    @_spi(SealboxInternal) public static let scanAhead: UInt32 = 256
    @_spi(SealboxInternal) public static func ahead(_ payload: EncryptedPayload, state: SessionState) -> UInt32? {
        guard PastedWireLimit.withinLimit(payload.text), let wire = Data(base64URLEncoded: payload.text), wire.count >= 12,
              wire.prefix(4) == SessionEnvelopeCodec.magic else { return nil }
        let label = Data(wire.dropFirst(4).prefix(8))
        // §19.18.4: os candidatos de cada chave registrada do modo — o custo multiplica por N (o gate G-custo-varredura)
        for s in state.sessions {
            let keys = state.table.keys(of: s.mode)
            // a recepção cuja varredura não cabe num `UInt32` (o contador acima de 2³² − 256) não se varre: a guarda das janelas (M3-01)
            if let recv = s.recv, let window = SessionDerivation.window(from: recv.chain.counter, count: Self.scanAhead) {
                let from = recv.chain.counter
                for c in window {
                    for keyID in keys {
                        let candidate: Data? = recv.chain.round == 0
                            ? s.startOpening.map { SessionDerivation.openingLabel(publicKey: $0, counter: c, keyID: keyID) }
                            : recv.labelKey.map { SessionDerivation.roundLabel(lk: $0, counter: c, keyID: keyID) }
                        if candidate == label { return c - from }
                    }
                }
            }
            if s.dk != nil {
                var lk = s.root.nextRoundLabelKey()
                defer { lk.secureScrub() }
                for c in SessionDerivation.receiveWindow..<Self.scanAhead {
                    for keyID in keys where SessionDerivation.roundLabel(lk: lk, counter: c, keyID: keyID) == label { return c }
                }
            }
        }
        for g in state.groups {
            for o in g.openings {
                let publicKey = o.key.publicKey.rawRepresentation
                let keys = state.table.keys(of: o.key.publicKey.mode)
                for c in SessionDerivation.openingWindow..<Self.scanAhead {
                    for keyID in keys where SessionDerivation.openingLabel(publicKey: publicKey, counter: c, keyID: keyID) == label {
                        return c
                    }
                }
            }
        }
        return nil
    }

    /// O blob colado tem o magic das mensagens (`SBX1`, o mesmo do regime de época, §19.3)? É o que a fachada confere antes de pagar o
    /// carregamento do estado para a varredura: `"SBX1"` em base64url começa sempre por `U0JYM`.
    @_spi(SealboxInternal) public static func hasSessionMagic(_ payload: EncryptedPayload) -> Bool {
        payload.text.hasPrefix("U0JYM")
    }

    /// CADEIA ou RODADA (§19.16.5): a rodada da entrada diz o caminho, sem decifrar por tentativa — a recepção atual, a recepção
    /// anterior, o passo que espero (RODADA da rodada seguinte à da sessão, com a `dk` presente) ou, qualquer outra ainda presente
    /// na tabela, `oldRound`, sem tocar estado. Nenhuma cópia da sessão aqui: viva durante o compromisso, ela seguraria o buffer
    /// velho, e o `scrub` do estado velho zeraria só uma cópia dele (o COW do `secureScrub`).
    private func receive(_ e: SessionEnvelope, hit: SessionLookupTable.Hit, index: Int,
                         state: inout SessionState) throws -> SessionOpenResult {
        if hit.round == state.sessions[index].recv?.chain.round {
            if hit.counter < state.sessions[index].recv?.chain.counter ?? 0 {
                return try receiveSkipped(e, hit: hit, index: index, state: &state)
            }
            return try receiveLive(e, hit: hit, index: index, state: &state)
        }
        if hit.round == state.sessions[index].previousReceiveRound {
            return try receiveSkipped(e, hit: hit, index: index, state: &state)
        }
        if hit.form == .round, hit.round == state.sessions[index].root.round &+ 1, state.sessions[index].dk != nil {
            return try receiveStep(e, hit: hit, index: index, state: &state)
        }
        throw SessionCipherError.oldRound
    }

    /// A recepção atual, do contador da cadeia em diante (§19.16.6). Orçamento único (`maxSkippedPerRound`) por cadeia: as skipped keys da rodada mais
    /// as posições que a mensagem pula, senão `outOfOrder` — só esta mensagem é recusada, e a sessão segue. As MKs puladas e a MK
    /// saem de uma cópia da cadeia; depois do AEAD e do corpo, o compromisso: a cadeia avança, as skipped keys novas entram em ordem
    /// e o `consume` marca a posição e desliza a janela nos dois domínios até `contador + receiveWindow`.
    private func receiveLive(_ e: SessionEnvelope, hit: SessionLookupTable.Hit, index: Int,
                             state: inout SessionState) throws -> SessionOpenResult {
        var next = state.sessions[index]
        defer { next.scrub() }
        guard var chain = next.recv?.chain else { throw SessionCipherError.cannotOpenSession }
        defer { chain.scrub() }
        let pending = next.skipped.filter { $0.round == hit.round }.count
        guard pending + Int(hit.counter - chain.counter) <= StoredSession.maxSkippedPerRound else {
            throw SessionCipherError.outOfOrder
        }
        let (now, seconds) = instant()
        var passed: [SkippedKey] = []
        defer { for i in passed.indices { passed[i].scrub() } }
        while chain.counter < hit.counter {
            let counter = chain.counter
            passed.append(SkippedKey(round: hit.round, counter: counter, mk: chain.advance(sessionID: hit.session),
                                     registeredAt: seconds))
        }
        var mk = chain.advance(sessionID: hit.session)
        defer { mk.secureScrub() }
        var plaintext = try Self.openLater(e, mk: mk)
        defer { plaintext.secureScrub() }
        var body = try Self.laterBody(from: &plaintext, hit: hit, buffers: buffers)
        defer { body.scrub() }

        var work = state
        defer { work.scrub() }
        next.recv?.chain = chain
        next.skipped += passed
        next.lastAccepted = seconds
        if hit.form == .opening {
            // INÍCIO repetido (§19.17.3): a janela desliza pelo domínio de início, da abertura pública que a sessão guarda
            guard let openingPublic = next.startOpening else { throw SessionCipherError.cannotOpenSession }
            work.table.consumeStartPosition(hit: hit, openingPublic: openingPublic, now: now)
        } else {
            work.table.consume(hit: hit, chain: &chain, labelKey: next.recv?.labelKey, now: now)
        }
        work.sessions[index] = try Self.checked(next)
        return try accepted(&body, hit: hit, work: &work, state: &state)
    }

    /// Posição com skipped key: na recepção atual, abaixo do contador da cadeia, ou na recepção anterior (§19.16.5, §19.16.6). A MK
    /// guardada abre, e o compromisso tira a skipped key e marca a posição como consumida — sem deslizar: a borda da janela já passou
    /// dela. Sem a skipped key (o TTL dela venceu entre dois `expire`), `outOfWindow`.
    private func receiveSkipped(_ e: SessionEnvelope, hit: SessionLookupTable.Hit, index: Int,
                                state: inout SessionState) throws -> SessionOpenResult {
        var next = state.sessions[index]
        defer { next.scrub() }
        guard let k = next.skipped.firstIndex(where: { $0.round == hit.round && $0.counter == hit.counter }) else {
            throw SessionCipherError.outOfWindow
        }
        let (now, seconds) = instant()
        var plaintext = try Self.openLater(e, mk: next.skipped[k].mk)
        defer { plaintext.secureScrub() }
        var body = try Self.laterBody(from: &plaintext, hit: hit, buffers: buffers)
        defer { body.scrub() }

        var work = state
        defer { work.scrub() }
        next.skipped.remove(at: k)
        next.lastAccepted = seconds
        work.table.markConsumed(session: hit.session, round: hit.round, counter: hit.counter, now: now)
        work.sessions[index] = try Self.checked(next)
        return try accepted(&body, hit: hit, work: &work, state: &state)
    }

    /// O passo que espero (§19.16.6): RODADA da rodada seguinte à da sessão, contra a `dk` da última `ek` que publiquei. Orçamento da
    /// fundação — defesa em profundidade: a janela à frente já limita as posições puladas —, decapsular (falha é adulteração), a raiz e a
    /// cadeia novas numa cópia, as MKs puladas, o AEAD, a `ek_nova` pela operação de prova e o corpo; nada muda se algo falha. O
    /// compromisso: a recepção anterior que existia sai inteira; a atual congela como anterior, com as posições não lidas até a borda
    /// virando skipped keys dentro do orçamento que sobra e o resto saindo da tabela; a nova é fundada com a `LK` da época, a janela
    /// de CADEIA registrada a partir do contador 0 e deslizada, com a de RODADA, até `contador + receiveWindow`; a `dk` sai, o meu envio passa a
    /// reconhecido e fico devendo o próximo passo.
    private func receiveStep(_ e: SessionEnvelope, hit: SessionLookupTable.Hit, index: Int,
                             state: inout SessionState) throws -> SessionOpenResult {
        var next = state.sessions[index]
        defer { next.scrub() }
        guard let dk = next.dk, let enc = e.enc, let ekNew = e.ekNew else { throw SessionCipherError.cannotOpenSession }
        guard hit.counter <= UInt32(StoredSession.maxSkippedPerRound) else { throw SessionCipherError.outOfOrder }
        let (now, seconds) = instant()
        var ss: Data
        do { ss = try SessionKEM.decapsulate(enc, with: dk) } catch { throw SessionCipherError.tampered }
        defer { ss.secureScrub() }
        var step = next.root.step(sharedSecret: ss)
        defer { step.chain.scrub(); step.labelKey.secureScrub() }
        var chain = step.chain
        defer { chain.scrub() }
        var founded: [SkippedKey] = []
        defer { for i in founded.indices { founded[i].scrub() } }
        while chain.counter < hit.counter {
            let counter = chain.counter
            founded.append(SkippedKey(round: hit.round, counter: counter, mk: chain.advance(sessionID: hit.session),
                                      registeredAt: seconds))
        }
        var mk = chain.advance(sessionID: hit.session)
        defer { mk.secureScrub() }
        var plaintext = try Self.openLater(e, mk: mk)
        defer { plaintext.secureScrub() }
        do { try SessionKEM.validate(try SessionKEM.ratchetPublicKey(ekNew, mode: hit.mode)) } catch {
            throw SessionCipherError.cannotOpenSession
        }
        var body = try Self.laterBody(from: &plaintext, hit: hit, buffers: buffers)
        defer { body.scrub() }

        var work = state
        defer { work.scrub() }
        if let previous = next.previousReceiveRound {
            work.table.removeRound(session: hit.session, round: previous)
            next.skipped.removeAll { $0.round == previous }
        }
        next.previousReceiveRound = nil
        if var frozen = next.recv?.chain {
            defer { frozen.scrub() }
            let round = frozen.round
            // a rodada 0 só tem posições de INÍCIO (§19.17.3), e elas congelam como as de qualquer época
            if let border = work.table.maxCounter(session: hit.session, round: round) {
                var budget = StoredSession.maxSkippedPerRound - next.skipped.filter { $0.round == round }.count
                while frozen.counter <= border, budget > 0 {
                    let counter = frozen.counter
                    next.skipped.append(SkippedKey(round: round, counter: counter, mk: frozen.advance(sessionID: hit.session),
                                                   registeredAt: seconds))
                    budget -= 1
                }
                for counter in stride(from: frozen.counter, through: border, by: 1) {
                    work.table.removePosition(session: hit.session, round: round, counter: counter)
                }
            }
            next.previousReceiveRound = round
        }
        next.recv = .init(chain: chain, labelKey: step.labelKey)
        next.skipped += founded
        next.dk = nil
        next.pending = nil
        next.send?.acknowledged = true
        // §19.17.5: o passo do outro reconhece o meu início — o início pendente some, e a abertura pública da rodada 0 sai com ele, em
        // quem iniciou (reconhecido) e em quem recebeu (a recepção deixou a rodada 0). Quem ZERA a assinatura é o `scrub` do estado
        // velho, no compromisso: soltar a referência aqui é o que o deixa dono único do buffer (zerar nesta cópia dispararia o COW e
        // zeraria outra cópia — medido com bug plantado em 17/09)
        next.startPending = nil
        next.startOpening = nil
        next.ekOwed = ekNew
        next.lastAccepted = seconds
        do {
            try work.table.register(chain: step.chain, session: hit.session, contact: hit.contact, mode: hit.mode,
                                    series: hit.series, now: now)
        } catch {
            throw discard(hit.session, at: index, now: now, work: &work, state: &state)   // colisão (§19.5b-5)
        }
        work.table.consume(hit: hit, chain: &chain, labelKey: step.labelKey, now: now)
        work.sessions[index] = try Self.checked(next)
        return try accepted(&body, hit: hit, work: &work, state: &state)
    }

    /// O fim de todo aceite de CADEIA ou RODADA: a mensagem, não assinada (§19.6), e só então o `swap`. O corpo vem `inout` para
    /// que o dono o zere depois (uma cópia dele aqui manteria o buffer vivo e o `scrub` do dono zeraria outra cópia).
    private func accepted(_ body: inout SessionBody, hit: SessionLookupTable.Hit, work: inout SessionState,
                          state: inout SessionState) throws -> SessionOpenResult {
        let message = SessionMessage(text: SecureText(body.text), audio: try MessageAudio(opening: body.audio, discarded: body.audioDiscarded != nil), kind: body.kind, copy: body.copy, repostedOpening: body.repostedOpening,
                                     certObject: body.certObject, contact: hit.contact, mode: hit.mode, sessionID: hit.session,
                                     signed: false, outerKeyID: hit.keyID)
        swap(&state, &work)
        return .message(message)
    }

    /// Colisão num registro (§19.5b-5): a sessão que tentou registrar é descartada, e o descarte é compromisso — as entradas vivas
    /// dela, inclusive as que o registro já pôs, viram substituídas, e a sessão sai do estado (o `scrub` do estado velho a zera). É
    /// a única recusa que muda estado; devolve o erro para quem chama lançar.
    private func discard(_ session: Data, at index: Int, now: Date, work: inout SessionState,
                         state: inout SessionState) -> SessionCipherError {
        work.table.supersede(session: session, now: now)
        work.sessions.remove(at: index)
        swap(&state, &work)
        return .cannotOpenSession
    }

    /// Um instante por operação, em segundos inteiros — o que o SBXT grava (§19.14).
    private func instant() -> (date: Date, seconds: UInt64) {
        let seconds = UInt64(max(0, clock().timeIntervalSince1970))
        return (Date(timeIntervalSince1970: TimeInterval(seconds)), seconds)
    }

    /// O enchimento de 2 B, do CSPRNG do sistema (§19.5b-12): o gerador que falha lança, e nada vira wire.
    private func filler() throws -> Data {
        try random.bytes(2)
    }

    /// Corpo de RODADA → o cifrado (§19.16.11).
    private static func seal(_ body: SessionBody, mode: CryptoMode, mk: Data, aad: Data) throws -> Data {
        var plaintext = SessionBodyCodec.encode(body)
        defer { plaintext.secureScrub() }
        return try sealBox(&plaintext, mode: mode, mk: mk, aad: aad)
    }

    /// O plaintext do INÍCIO (§19.17.1) → o cifrado: a assinatura ÚNICA do começo e o `h_corpo_assinado` vão na frente do corpo, e o
    /// padding do Quantum cobre o plaintext inteiro.
    private static func sealStart(encodedBody: Data, start: StoredSession.StartPending, mode: CryptoMode, mk: Data,
                                  aad: Data) throws -> Data {
        var plaintext = SessionStartPlaintext.encode(signature: start.signature, signedBodyHash: start.signedBodyHash, body: encodedBody)
        defer { plaintext.secureScrub() }
        return try sealBox(&plaintext, mode: mode, mk: mk, aad: aad)
    }

    /// Padding só no Quantum (§19.16.11) → AES-256-GCM com a `MK`; o `ciphertext+tag` é o `combined` (nonce ‖ ct ‖ tag).
    private static func sealBox(_ plaintext: inout Data, mode: CryptoMode, mk: Data, aad: Data) throws -> Data {
        if mode == .quantum { LengthPadding.pad(&plaintext) }
        // o `combined` só é nil com nonce de tamanho diferente de 12 B, e o nonce aqui é o padrão
        guard let combined = try AES.GCM.seal(plaintext, using: SymmetricKey(data: mk), authenticating: aad).combined else {
            throw SessionCipherError.cannotOpenSession
        }
        return combined
    }

    /// Abre o `combined`: o `SealedBox` lança abaixo de 28 B e o `open` lança com a tag errada (medido em 15/09).
    private static func openBox(_ ciphertext: Data, mk: Data, aad: Data) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: ciphertext), using: SymmetricKey(data: mk), authenticating: aad)
    }

    /// O teto E4 do envio (§19.3): sem áudio, o texto; com áudio, a SOMA pelo `AudioClip.fits` (spec-audio-compor §3), o mesmo do decode.
    static func withinLimit(_ body: SessionBody) -> Bool {
        AudioClip.sendable(textCount: body.text.count, audioCount: body.audio?.count)
    }

    /// O corpo de uma CADEIA ou RODADA (§19.3): `unpad` só no Quantum; o `SBXS` recusado ANTES de qualquer cópia — o kind é
    /// o 1º byte do corpo, e a chave compartilhada nunca sai do plaintext fora do início (§19.7) —; e o decode estrito do resto.
    /// Forma malformada ⇒ `malformedBody`;
    /// o `SBXS` ⇒ `keyShareOutsideOpening`.
    static func chainBody(from plaintext: inout Data, mode: CryptoMode,
                          buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws -> SessionBody {
        do {
            if mode == .quantum { try LengthPadding.unpad(&plaintext) }
        } catch {
            throw SessionCipherError.malformedBody
        }
        guard plaintext.first != SessionBodyCodec.wireKind(.keyShare, .blocked) else { throw SessionCipherError.keyShareOutsideOpening }
        do {
            return try SessionBodyCodec.decode(plaintext, buffers: buffers)
        } catch {
            throw SessionCipherError.malformedBody
        }
    }

    /// A MK da posição abre o `combined` de uma CADEIA ou RODADA; falha é adulteração (§19.5b-8), e nada muda.
    private static func openLater(_ e: SessionEnvelope, mk: Data) throws -> Data {
        do { return try openBox(e.ciphertext, mk: mk, aad: SessionEnvelopeCodec.aad(e)) } catch {
            throw SessionCipherError.tampered
        }
    }

    /// O plaintext de um INÍCIO (§19.17.1): `unpad` só no Quantum, e o decode do início inteiro (`SessionStartPlaintext.decodeWithBody`: os dois
    /// `LP` e o corpo validados antes de qualquer cópia), com a guarda do `SBXS` (§19.7, §19.17.2: só no contador 0, com o h batendo)
    /// na porta de admissão — o kind é o 1º byte do corpo e os dois hashes saem de fatias: a recusa não deixa copiada nem a assinatura nem
    /// a chave compartilhada. `SBXS` fora do lugar ⇒ `keyShareOutsideOpening`; o resto ⇒ `malformedBody`.
    static func startBody(from plaintext: inout Data, mode: CryptoMode, counter: UInt32,
                          buffers: @escaping PlaintextReader.Buffers = PlaintextReader.heap) throws
        -> (signature: Data, signedBodyHash: Data?, body: SessionBody, bodyHash: Data) {
        do {
            if mode == .quantum { try LengthPadding.unpad(&plaintext) }
            return try SessionStartPlaintext.decodeWithBody(plaintext, mode: mode, buffers: buffers) { kind, signedBodyHash, bodyHash in
                guard kind == SessionBodyCodec.wireKind(.keyShare, .blocked) else { return }
                try checkKeyShare(.keyShare, counter: counter, signedBodyHash: signedBodyHash, bodyHash: bodyHash)
            }
        } catch SessionCipherError.keyShareOutsideOpening {
            throw SessionCipherError.keyShareOutsideOpening
        } catch {
            throw SessionCipherError.malformedBody
        }
    }

    /// A guarda do `SBXS` na recepção (§19.7, §19.17.2): a chave compartilhada só entra no contador 0 de um começo, com o SHA3-256 do
    /// corpo batendo com o `h_corpo_assinado` do início; fora disso, recusa antes do compromisso, com o estado intocado.
    private static func checkKeyShare(_ kind: SessionBodyKind, counter: UInt32, signedBodyHash: Data?, bodyHash: Data) throws {
        guard kind == .keyShare else { return }
        guard counter == 0, signedBodyHash == bodyHash else { throw SessionCipherError.keyShareOutsideOpening }
    }

    /// A forma do fio de um acerto de INÍCIO (§19.17.1, emenda de 18/09): as posições 0…`openingWindow` − 1 do domínio de início viajam como INÍCIO
    /// (qualquer delas pode ser a primeira aberta); do contador `openingWindow` em diante, enquanto o início não é reconhecido, a mensagem é só o
    /// cifrado — a forma CADEIA, com o rótulo de início —, porque nenhuma delas pode ser a primeira aberta (a janela de abertura é
    /// 0…`openingWindow` − 1). A tabela continua dizendo `.opening`: quem decide a forma do fio é o contador. CADEIA e RODADA ficam como estão.
    private static func wireForm(of hit: SessionLookupTable.Hit) -> SessionForm {
        hit.form == .opening && hit.counter >= SessionDerivation.openingWindow ? .chain : hit.form
    }

    /// O corpo de uma posição de sessão viva, pela forma do FIO (§19.17.1: o INÍCIO na janela de abertura, a CADEIA depois dela). INÍCIO repetido
    /// (§19.17.3): o plaintext é o do início; a
    /// assinatura de dentro não é reconferida — quem tem a `MK` é um dos dois, a mesma autenticação da RODADA — e é zerada aqui; o
    /// `SBXS` segue a guarda do início. CADEIA e RODADA: o `SBXS` nunca entra (§19.7).
    private static func laterBody(from plaintext: inout Data, hit: SessionLookupTable.Hit,
                                  buffers: @escaping PlaintextReader.Buffers) throws -> SessionBody {
        guard Self.wireForm(of: hit) == .opening else { return try chainBody(from: &plaintext, mode: hit.mode, buffers: buffers) }
        var parsed = try startBody(from: &plaintext, mode: hit.mode, counter: hit.counter, buffers: buffers)   // a guarda do SBXS, antes da cópia
        parsed.signature.secureScrub()
        return parsed.body
    }

    /// A sessão mudada passa pelo `init`, que confere as invariantes da §19.16.2: um defeito do cifrador vira recusa, e não um estado
    /// que o decode do SBXT recusaria, perdendo o blob inteiro.
    private static func checked(_ s: StoredSession) throws -> StoredSession {
        do {
            return try StoredSession(contact: s.contact, series: s.series, mode: s.mode, initiatedByMe: s.initiatedByMe,
                                     sessionID: s.sessionID, root: s.root, send: s.send, recv: s.recv,
                                     previousReceiveRound: s.previousReceiveRound, dk: s.dk, ekOwed: s.ekOwed,
                                     pending: s.pending, startPending: s.startPending, startOpening: s.startOpening,
                                     lastAccepted: s.lastAccepted, lastSent: s.lastSent, skipped: s.skipped)
        } catch {
            throw SessionCipherError.cannotOpenSession
        }
    }
}
