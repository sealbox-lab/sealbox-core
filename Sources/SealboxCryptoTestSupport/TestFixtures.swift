import Foundation
import CryptoKit
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto

/// Fixtures de teste compartilhadas (extraídas no bloco 4; estendidas no 6b.2 p/ bundles certificados).
/// Geram chaves CryptoKit reais (software) para os testes do kit.
@_spi(TestSupport) public enum TestFixtures {

    @_spi(TestSupport) public static func makeRoot() throws -> IdentityRootPublicKey {
        IdentityRootPublicKey(
            mldsa: try MLDSA65.PrivateKey().publicKey,
            ed25519: Curve25519.Signing.PrivateKey().publicKey
        )
    }

    /// Bundle bem-formado (chaves software). `includeHW` deve casar com `hardwareMode` (o init valida).
    /// `identityRoot`/`certificate`/`notAfter` são parametrizáveis p/ montar bundles certificados.
    /// Raiz determinística p/ snapshot de regressão (seeds fixas — só teste; produção é CSPRNG).
    @_spi(TestSupport) public static func fixedRoot(_ seed: UInt8) throws -> IdentityRootPublicKey {
        let mldsa = try MLDSA65.PrivateKey(seedRepresentation: Data(repeating: seed, count: 32), publicKey: nil)
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: seed &+ 1, count: 32))
        return IdentityRootPublicKey(mldsa: mldsa.publicKey, ed25519: ed.publicKey)
    }

    @_spi(TestSupport) public static func makeBundle(
        hardwareMode: HardwareMode, includeHW: Bool, name: String = "Ana",
        certEpoch: UInt32 = 0, notAfter: UInt64 = 1_820_000_000,
        identityRoot: IdentityRootPublicKey? = nil, certificate: Data? = nil,
        invite: Invite? = nil
    ) throws -> KeyBundle {
        try KeyBundle(
            kemClassic: P256.KeyAgreement.PrivateKey().publicKey,
            kemCompact: Curve25519.KeyAgreement.PrivateKey().publicKey,
            kemQuantum: try XWingMLKEM768X25519.PrivateKey().publicKey,
            signClassic: Curve25519.Signing.PrivateKey().publicKey,
            signQuantum: try MLDSA65.PrivateKey().publicKey,
            kemQuantumHW: includeHW ? (try MLKEM768.PrivateKey().publicKey) : nil,
            identityRoot: try (identityRoot ?? makeRoot()),
            certificate: certificate ?? Data(repeating: 0, count: 3373),
            name: name, hardwareMode: hardwareMode, certEpoch: certEpoch, notAfter: notAfter,
            invite: invite
        )
    }

    /// Reconstrói o bundle (imutável) com `certificate`/`notAfter` novos, MESMAS chaves.
    @_spi(TestSupport) public static func reCertify(_ b: KeyBundle, certificate: Data, notAfter: UInt64? = nil) throws -> KeyBundle {
        try KeyBundle(
            kemClassic: b.kemClassic, kemCompact: b.kemCompact, kemQuantum: b.kemQuantum,
            signClassic: b.signClassic, signQuantum: b.signQuantum, kemQuantumHW: b.kemQuantumHW,
            identityRoot: b.identityRoot, certificate: certificate, name: b.name,
            hardwareMode: b.hardwareMode, certEpoch: b.certEpoch, notAfter: notAfter ?? b.notAfter,
            invite: b.invite
        )
    }

    /// A pubkey composite (1984 B) de um signer da raiz, como `IdentityRootPublicKey`.
    @_spi(TestSupport) public static func rootPublicKey(of signer: CompositeIdentitySigning) throws -> IdentityRootPublicKey {
        let pk = signer.publicKey
        return IdentityRootPublicKey(
            mldsa: try MLDSA65.PublicKey(rawRepresentation: Data(pk.prefix(1952))),
            ed25519: try Curve25519.Signing.PublicKey(rawRepresentation: Data(pk.suffix(32)))
        )
    }

    /// Bundle CONSISTENTE: a raiz fresca certifica as PRÓPRIAS chaves de operação (cert real §5.5).
    /// Devolve o bundle + a raiz fixada (TOFU) + o signer (p/ re-certificar nos testes de rotação).
    @_spi(TestSupport) public static func makeCertifiedBundle(
        hardwareMode: HardwareMode, includeHW: Bool, certEpoch: UInt32 = 7, notAfter: UInt64 = 1_820_000_000
    ) throws -> (bundle: KeyBundle, fixedRoot: IdentityRootPublicKey, root: CompositeIdentitySigning) {
        var mldsaSeed = try MLDSA65.PrivateKey().seedRepresentation
        var edSeed = Curve25519.Signing.PrivateKey().rawRepresentation
        let root = try CompositeIdentitySigning(mldsaSeed: &mldsaSeed, edSeed: &edSeed)
        let fixedRoot = try rootPublicKey(of: root)
        let placeholder = try makeBundle(hardwareMode: hardwareMode, includeHW: includeHW,
                                         certEpoch: certEpoch, notAfter: notAfter, identityRoot: fixedRoot)
        let opKeys = CanonicalBundleSerializer().operationKeys(placeholder)
        let cert = try OperationCertifier().certify(root: root, operationKeys: opKeys,
                                                    certEpoch: certEpoch, notAfter: notAfter)
        return (try reCertify(placeholder, certificate: cert), fixedRoot, root)
    }

    /// Seis aberturas frescas na ordem fixa do §19.13 (chaves CSPRNG; séries 1 e 2 por modo).
    @_spi(TestSupport) public static func makeOpenings() throws -> [InviteOpening] {
        [
            InviteOpening(key: .classic(P256.KeyAgreement.PrivateKey().publicKey), series: 1),
            InviteOpening(key: .classic(P256.KeyAgreement.PrivateKey().publicKey), series: 2),
            InviteOpening(key: .compact(Curve25519.KeyAgreement.PrivateKey().publicKey), series: 1),
            InviteOpening(key: .compact(Curve25519.KeyAgreement.PrivateKey().publicKey), series: 2),
            InviteOpening(key: .quantum(try XWingMLKEM768X25519.PrivateKey().publicKey), series: 1),
            InviteOpening(key: .quantum(try XWingMLKEM768X25519.PrivateKey().publicKey), series: 2),
        ]
    }

    /// Convite com assinatura PLACEHOLDER (3373 zeros) — serve ao serializer e ao fuzz, não à cadeia.
    @_spi(TestSupport) public static func makeInvite(notAfter: UInt64 = 1_800_000_000,
                                                     usedInviteID: Data = Invite.noUsedInviteID,
                                                     commitment: Data? = nil) throws -> Invite {
        // TASK-119 (a classe do M2l): o `commitment` `nil` fica OMITIDO e vale o padrão de produção (repassar o `nil` era uma cópia dele)
        let id = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let signature = Data(repeating: 0, count: Invite.signatureLength)
        guard let commitment else {
            return try Invite(id: id, notAfter: notAfter, usedInviteID: usedInviteID, openings: try makeOpenings(), signature: signature)
        }
        return try Invite(id: id, notAfter: notAfter, usedInviteID: usedInviteID, commitment: commitment, openings: try makeOpenings(),
                          signature: signature)
    }

    /// Convite ASSINADO pela raiz (o que o `InviteChain` valida).
    @_spi(TestSupport) public static func makeSignedInvite(root: CompositeIdentitySigning, encodedRoot: Data,
                                                           certEpoch: UInt32, operationKeys: Data,
                                                           notAfter: UInt64 = 1_800_000_000,
                                                           usedInviteID: Data = Invite.noUsedInviteID,
                                                           commitment: Data? = nil) throws -> Invite {
        try InviteSigner().sign(root: root, encodedRoot: encodedRoot,
                                id: Data((0..<16).map { _ in UInt8.random(in: 0...255) }),
                                notAfter: notAfter, usedInviteID: usedInviteID, commitment: commitment, openings: try makeOpenings(),
                                certEpoch: certEpoch, operationKeys: operationKeys)
    }

    /// O mesmo bundle (imutável) com outro `invite` — MESMAS chaves, cert, nome, modo.
    @_spi(TestSupport) public static func withInvite(_ b: KeyBundle, _ invite: Invite?) throws -> KeyBundle {
        try KeyBundle(
            kemClassic: b.kemClassic, kemCompact: b.kemCompact, kemQuantum: b.kemQuantum,
            signClassic: b.signClassic, signQuantum: b.signQuantum, kemQuantumHW: b.kemQuantumHW,
            identityRoot: b.identityRoot, certificate: b.certificate, name: b.name,
            hardwareMode: b.hardwareMode, certEpoch: b.certEpoch, notAfter: b.notAfter, invite: invite
        )
    }

    /// A chave estática de teste de um modo (§19.18.2): 32 B fixos por modo, o `idChave` que os fixtures de estado de sessão
    /// registram.
    @_spi(TestSupport) public static func sessionKeyID(_ mode: CryptoMode) -> Data { Data(repeating: mode.tag, count: 32) }

    /// Uma tabela vazia com as chaves de teste dos três modos já registradas (§19.18.4: sem chave registrada, registrar janela ou
    /// abertura não cria posição).
    @_spi(TestSupport) public static func keyedTable() -> SessionLookupTable {
        var table = SessionLookupTable()
        for mode in [CryptoMode.classic, .compact, .quantum] { table.addKey(sessionKeyID(mode), mode: mode) }
        return table
    }

    /// Um estado de sessão realista (§19.14, §19.16.2): um grupo pareado com `contactA` (seis privadas, séries 1 e 2 por
    /// modo), um grupo não pareado e três sessões por época, coerentes e derivadas de verdade. s1 (`contactA`, quântico, eu
    /// iniciei) recebeu o passo da rodada 1 e deve o da rodada 2, com a recepção no contador 5 e uma skipped key (rodada 1,
    /// contador 3); s2 (`contactA`, clássico, o outro iniciou) deu o passo da rodada 1, ainda não reconhecido; s3
    /// (`contactB`, compacto, eu iniciei) só mandou a rodada 0, e guarda o início pendente (§19.17.5). A tabela tem, de s1, as
    /// janelas de CADEIA (a partir do contador 0) e de RODADA da rodada 1; de s2, as posições de INÍCIO da rodada 0 (§19.17.3: a 0
    /// consumida, a 1…`receiveWindow` vivas, pela abertura pública que a sessão guarda) e a de RODADA do passo que ela espera (rodada 2); de s3, a
    /// de RODADA do passo que ela espera (rodada 1). Instantes em segundos inteiros.
    @_spi(TestSupport) public static func makeSessionState(now: UInt64 = 1_700_000_000) throws -> (state: SessionState, contactA: UUID, contactB: UUID) {
        func privates() throws -> [IssuedOpening] {
            [
                IssuedOpening(series: 1, key: .classic(P256.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 2, key: .classic(P256.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 1, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 2, key: .compact(Curve25519.KeyAgreement.PrivateKey())),
                IssuedOpening(series: 1, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
                IssuedOpening(series: 2, key: .quantum(try XWingMLKEM768X25519.PrivateKey())),
            ]
        }
        func bytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }
        let a = UUID(), b = UUID()
        let paired = try IssuedInviteGroup(id: bytes(16), notAfter: now + 30 * 86_400, usedInviteID: Data(count: 16),
                                           pairedContact: a, openings: try privates())
        let unpaired = try IssuedInviteGroup(id: bytes(16), notAfter: now + 30 * 86_400, usedInviteID: Data(count: 16),
                                             pairedContact: nil, openings: try privates())
        var table = SessionLookupTable()
        // §19.18.4: uma chave estática de teste por modo, registrada antes das janelas (sem chave não há rótulo)
        for mode in [CryptoMode.classic, .compact, .quantum] { table.addKey(sessionKeyID(mode), mode: mode) }
        let at = Date(timeIntervalSince1970: TimeInterval(now))

        // s1: eu iniciei (rodada 0, A→B, 2 enviadas) e recebi o passo da rodada 1 (B→A); devo o passo da rodada 2
        let begun1 = SessionRoot.begin(sharedSecret: bytes(32))
        var root1 = begun1.root
        var send1 = begun1.aToB
        for _ in 0..<2 { _ = send1.advance(sessionID: root1.sessionID) }
        var step1 = root1.step(sharedSecret: bytes(32))
        try table.register(chain: step1.chain, session: root1.sessionID, contact: a, mode: .quantum, series: 1, now: at)
        try table.registerRoundWindow(labelKey: step1.labelKey, round: 1, session: root1.sessionID, contact: a, mode: .quantum,
                                      series: 1, now: at)
        var mk3 = Data()
        for counter in 0..<5 {
            let mk = step1.chain.advance(sessionID: root1.sessionID)
            if counter == 3 { mk3 = mk }
        }
        let s1 = try StoredSession(contact: a, series: 1, mode: .quantum, initiatedByMe: true, sessionID: root1.sessionID,
                                   root: root1, send: .init(chain: send1, acknowledged: true),
                                   recv: .init(chain: step1.chain, labelKey: step1.labelKey), previousReceiveRound: nil,
                                   dk: nil, ekOwed: bytes(1216), pending: nil, startPending: nil, startOpening: nil,
                                   lastAccepted: now, lastSent: now, skipped: [SkippedKey(round: 1, counter: 3, mk: mk3, registeredAt: now)])

        // s2: o outro iniciou (li o início, contador 0 da rodada 0) e eu dei o passo da rodada 1, ainda não reconhecido
        let begun2 = SessionRoot.begin(sharedSecret: bytes(32))
        var root2 = begun2.root
        var recv2 = begun2.aToB
        _ = recv2.advance(sessionID: root2.sessionID)
        let opening2 = InviteOpeningKey.classic(P256.KeyAgreement.PrivateKey().publicKey).rawRepresentation
        table.registerOpening(contact: a, mode: .classic, publicKey: opening2, series: 2, now: at)
        table.acceptStart(label: SessionDerivation.openingLabel(publicKey: opening2, counter: 0, keyID: sessionKeyID(.classic)),
                          publicKey: opening2,
                          session: root2.sessionID, now: at)
        let step2 = root2.step(sharedSecret: bytes(32))
        try table.registerRoundWindow(labelKey: root2.nextRoundLabelKey(), round: 2, session: root2.sessionID, contact: a,
                                      mode: .classic, series: 2, now: at)
        let dk2 = P256.KeyAgreement.PrivateKey()
        let s2 = try StoredSession(contact: a, series: 2, mode: .classic, initiatedByMe: false, sessionID: root2.sessionID,
                                   root: root2, send: .init(chain: step2.chain, acknowledged: false),
                                   recv: .init(chain: recv2, labelKey: nil), previousReceiveRound: nil,
                                   dk: .classic(dk2), ekOwed: nil,
                                   pending: .init(enc: bytes(65), ekNew: dk2.publicKey.x963Representation, labelKey: step2.labelKey),
                                   startPending: nil, startOpening: opening2, lastAccepted: now, lastSent: now, skipped: [])

        // s3: eu iniciei e só mandei a rodada 0; guardo o dk da ek inicial
        let begun3 = SessionRoot.begin(sharedSecret: bytes(32))
        var send3 = begun3.aToB
        _ = send3.advance(sessionID: begun3.root.sessionID)
        try table.registerRoundWindow(labelKey: begun3.root.nextRoundLabelKey(), round: 1, session: begun3.root.sessionID,
                                      contact: b, mode: .compact, series: 1, now: at)
        let s3 = try StoredSession(contact: b, series: 1, mode: .compact, initiatedByMe: true, sessionID: begun3.root.sessionID,
                                   root: begun3.root, send: .init(chain: send3, acknowledged: false), recv: nil,
                                   previousReceiveRound: nil, dk: .compact(Curve25519.KeyAgreement.PrivateKey()), ekOwed: nil,
                                   pending: nil,
                                   startPending: .init(enc: bytes(32), ekInitial: bytes(32), signature: bytes(64), signedBodyHash: nil),
                                   startOpening: bytes(32), lastAccepted: now, lastSent: now, skipped: [])
        return (SessionState(groups: [paired, unpaired], sessions: [s1, s2, s3], table: table), a, b)
    }
}
