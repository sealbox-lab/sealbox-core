import CryptoKit
import Foundation

/// Erro do decode estrito do wire SBXB (§8, "Decode estrito").
enum BundleDecodeError: Error, Equatable {
    case badMagic
    case unsupportedVersion
    case unexpectedKind        // kind fora de {0x01, 0x03, 0x04}: o 0x02 (cert-object/key-update) e o 0x05 (revelação) não são um bundle completo
    case truncated             // buffer curto / over-read (um length aponta além do buffer)
    case trailingData          // sobra de bytes após o bundle
    case unknownTypeTag
    case tagsOutOfOrder        // type_tags não estritamente crescentes
    case inconsistentKeyCount  // keyCount não casa com kind/modo/presença das chaves
    case nameTooLong           // nameLength > 64
    case invalidName           // name não é UTF-8 válido
    case invalidHardwareMode   // byte hardwareMode != 0x01/0x02
    case invalidRootLength     // IdentityRoot != 1984B
    case missingRequiredKey    // faltou uma op key obrigatória ou a raiz
    case invalidPublicKey      // o init CryptoKit lançou (ex.: P-256 fora da curva); o do X25519 aceita ordem baixa e o do X-Wing, 1.216 B quaisquer: quem os recusa é o uso (SessionKEMTests)
    case invalidInvite        // seção do convite fora do §19.13 (contagem, ordem, série, tamanhos)
    case zeroInviteID         // convite 0x04 com `id` de 16 zeros: o sentinela «nenhum» não é um id (TASK-76, 76.3.0 f′)
}

/// Resultado do decode do cert-object (kind 0x02) — as PARTES do key-update (§11): chaves de
/// operação correntes + epoch + validade + cert. SEM raiz/nome/modo de propósito: a raiz que o
/// valida é a FIXADA do contato (TOFU), e o `KeyUpdateCodec` (F4.4c) junta as partes para
/// reconstruir o `KeyBundle` adotável. Tudo PÚBLICO (chave pública não precisa de sigilo, §11).
@_spi(SealboxInternal) public struct CertObject {
    let kemClassic: P256.KeyAgreement.PublicKey
    let kemCompact: Curve25519.KeyAgreement.PublicKey
    let kemQuantum: XWingMLKEM768X25519.PublicKey
    let signClassic: Curve25519.Signing.PublicKey
    let signQuantum: MLDSA65.PublicKey
    let kemQuantumHW: MLKEM768.PublicKey?
    let certEpoch: UInt32
    let notAfter: UInt64
    let certificate: Data
}

/// Erro do decode estrito da revelação do código curto (SBXB kind 0x05, TASK-76, 76.5.2): um erro por regra, na ordem dos campos do wire.
@_spi(SealboxInternal) public enum PairingRevealError: Error, Equatable {
    case truncated            // menos de 63 bytes: a leitura passou do fim
    case badMagic
    case unsupportedVersion   // versão ≠ 0x03
    case unexpectedKind       // kind ≠ 0x05 (o 0x04 do convite incluso: «isso é um convite», B6)
    case badRBits             // R[0] & 0xC0 ≠ 0: a SAS é de 70 bits, e um R de 71 ou 72 não é um R do Sealbox
    case trailingData         // sobra depois dos 63 bytes
}

/// A revelação do código curto (TASK-76, 76.5.2): os dois ids, `R` e o `nonce` que abrem o compromisso do convite. `meuInviteID` é o convite de quem
/// revela; `idDoOutro`, o do outro lado. O tipo só guarda o que cabe no wire: ids de 16 B, `R` de 9 B com os 2 bits altos do 1º byte em zero, `nonce`
/// de 16 B (qualquer outra coisa, `nil`). Os valores viram texto público ao sair; antes de sair são o segredo do grupo, que quem monta a revelação
/// (a fachada) zera.
@_spi(SealboxInternal) public struct PairingReveal {
    @_spi(SealboxInternal) public let meuInviteID: Data
    @_spi(SealboxInternal) public let idDoOutro: Data
    @_spi(SealboxInternal) public private(set) var r: Data
    @_spi(SealboxInternal) public private(set) var nonce: Data

    @_spi(SealboxInternal) public init?(meuInviteID: Data, idDoOutro: Data, r: Data, nonce: Data) {
        guard meuInviteID.count == Invite.idLength, idDoOutro.count == Invite.idLength,
              r.count == PairingSecret.rLength, r[r.startIndex] & 0xC0 == 0,
              nonce.count == PairingSecret.nonceLength else { return nil }
        self.meuInviteID = meuInviteID
        self.idDoOutro = idDoOutro
        self.r = r
        self.nonce = nonce
    }

    /// Zera o `R` e o `nonce` no lugar (A7-NF2, TASK-35): quem monta a revelação com o segredo do grupo (a fachada, `makeReveal`) a zera ao fim.
    @_spi(SealboxInternal) public mutating func scrub() {
        r.secureScrub()
        nonce.secureScrub()
    }
}

/// Dono único da serialização canônica do bundle (criptografia.md §8). Determinístico e injetivo —
/// consumido por SecurityCode, QR, TOFU e o TBS de mensagem.
///
/// **Dois encodings distintos, de propósito:** o **wire SBXB** transporta as pubkeys como bytes
/// (a raiz como `mldsaPK||edPK` brutos, 1984 B); o **`encodeIdentity`** (com `compositeGen` + LP) é o
/// material assinado/hasheado (TBS §5.4, código §10), onde a injetividade LP e a cripto-agility importam.
@_spi(SealboxInternal) public struct CanonicalBundleSerializer: BundleSerializing {
    // Espelho do init() sintetizado (reempacotamento §7.3).
    @_spi(SealboxInternal) public init() {}


    /// Codepoint compacto da combinação composite (§5.6). `0x01` = `MLDSA65-Ed25519-SHA512`.
    static let compositeGen: UInt8 = 0x01

    /// `Encode(IK) = LP(compositeGen) || LP(mldsaPK 1952B) || LP(edPK 32B)` (§5.4/§5.6).
    @_spi(SealboxInternal) public func encodeIdentity(_ root: IdentityRootPublicKey) -> Data {
        var out = Data()
        out.append(LengthPrefix.lp(Data([Self.compositeGen])))
        out.append(LengthPrefix.lp(root.mldsa.rawRepresentation))
        out.append(LengthPrefix.lp(root.ed25519.rawRepresentation))
        return out
    }

    /// A digital da identidade (§10): o hex do SHA3-256 do `encodeIdentity`. Dono único da conta: a minha (`Sealbox.myFingerprint`), a de UM
    /// contato (`Sealbox.contactFingerprint`) e a que o contato listado leva do mesmo decode do grafo (`Contact.fingerprint`, TASK-144).
    @_spi(SealboxInternal) public func identityFingerprint(_ root: IdentityRootPublicKey) -> String {
        Data(SHA3_256.hash(data: encodeIdentity(root))).hexEncodedString()
    }

    /// Chaves de **operação** em ordem fixa de type_tag (5 SW / 6 HW), o que a raiz certifica (§5.5). A SPI deixa o grafo
    /// conferir o "mesmo conjunto" sob o lock pelo mesmo dono (G4 r23, X7).
    @_spi(SealboxInternal) public func operationKeys(_ bundle: KeyBundle) -> Data {
        var out = Data()
        for key in operationPublicKeys(bundle) {
            out.append(LengthPrefix.lp(key.rawRepresentation))
        }
        return out
    }

    // MARK: - Wire SBXB (§8) — UInt16 BE (length/certLen), UInt8 (nameLength)

    @_spi(SealboxInternal) public func canonicalData(_ bundle: KeyBundle) -> Data {
        // kind pela presença do convite (§19.13) e do compromisso (TASK-76): um bundle, um encoding.
        var out = wireHeader(bundle, kind: Self.bundleKind(bundle.invite))
        out.append(operationWireFields(bundle))
        out.append(wireField(0x07, bundle.identityRoot.mldsa.rawRepresentation
                                 + bundle.identityRoot.ed25519.rawRepresentation))  // raiz: 1984B brutos
        out.append(certWireField(bundle))
        let name = Data(bundle.name.utf8)                       // ≤ 64 B garantido pelo KeyBundle.init
        out.append(UInt8(name.count))
        out.append(name)
        out.append(bundle.hardwareMode == .hardware ? 0x01 : 0x02)
        if let invite = bundle.invite { out.append(inviteSection(invite)) }
        return out
    }

    /// Os seis registros das aberturas, byte a byte como no wire (§19.13) — são também o que o
    /// `InvitePayload` assina, por construção (dono único destes bytes).
    func openingRecords(_ openings: [InviteOpening]) -> Data {
        var out = Data()
        for opening in openings {
            out.append(opening.key.modeTag)
            out.append(BE.u32(opening.series))
            let raw = opening.key.rawRepresentation
            out.append(BE.u16(UInt16(raw.count)))
            out.append(raw)
        }
        return out
    }

    /// O kind do bundle completo: 0x01 sem convite, 0x03 com o convite legado, 0x04 com o convite que traz o compromisso do código curto.
    private static func bundleKind(_ invite: Invite?) -> UInt8 {
        guard let invite else { return 0x01 }
        return invite.commitment == nil ? 0x03 : 0x04
    }

    /// Seção do convite (§19.13), nos kinds 0x03 e 0x04; no 0x04 o compromisso (32 B, fixo) vem logo depois do `usedInviteID`.
    private func inviteSection(_ invite: Invite) -> Data {
        var out = Data()
        out.append(invite.id)
        out.append(BE.u64(invite.notAfter))
        out.append(invite.usedInviteID)
        if let commitment = invite.commitment { out.append(commitment) }
        out.append(UInt8(invite.openings.count))
        out.append(openingRecords(invite.openings))
        out.append(BE.u16(UInt16(invite.signature.count)))
        out.append(invite.signature)
        return out
    }

    /// O cert-object do MEU bundle para sair do aparelho (§19.18.5): só com o token, que prova as chaves registradas.
    @_spi(SealboxInternal) public func certObjectParaEmissao(_ token: ChavesEmitiveis) -> Data { certObject(token.bundle) }

    /// O MEU bundle com o convite (kind 0x03, ou 0x04 se o convite traz o compromisso; §19.13), para sair do aparelho (§19.18.5): só com o token.
    @_spi(SealboxInternal) public func bundleDoConvite(_ token: ChavesEmitiveis, convite: Invite) throws -> Data {
        try bundleComConvite(token.bundle, convite: convite)
    }

    /// O MEU bundle com o convite (kind 0x03 ou 0x04, §19.13) das sessões ilegíveis (§62.6): só com o token que não registra, que prova as chaves
    /// vivas. A montagem é a mesma da sobrecarga acima.
    @_spi(SealboxInternal) public func bundleDoConvite(_ token: ChavesDoConvite, convite: Invite) throws -> Data {
        try bundleComConvite(token.bundle, convite: convite)
    }

    private func bundleComConvite(_ b: KeyBundle, convite: Invite) throws -> Data {
        canonicalData(try KeyBundle(
            kemClassic: b.kemClassic, kemCompact: b.kemCompact, kemQuantum: b.kemQuantum, signClassic: b.signClassic,
            signQuantum: b.signQuantum, kemQuantumHW: b.kemQuantumHW, identityRoot: b.identityRoot, certificate: b.certificate,
            name: b.name, hardwareMode: b.hardwareMode, certEpoch: b.certEpoch, notAfter: b.notAfter, invite: convite))
    }

    @_spi(SealboxInternal) public func certObject(_ bundle: KeyBundle) -> Data {
        var out = wireHeader(bundle, kind: 0x02)
        out.append(operationWireFields(bundle))
        out.append(certWireField(bundle))
        return out
    }

    /// O `kind` de um wire SBXB (§32.3, R6): o byte de índice 5, CONTADO A PARTIR DO `startIndex` (o `Data` pode ser fatia). `nil` com
    /// menos de 6 bytes, magic ≠ `SBXB` ou versão ≠ `0x03`. É o dono único do discriminador: os roteadores o usam para o kind 0x02.
    @_spi(SealboxInternal) public func wireKind(_ wire: Data) -> UInt8? {
        guard wire.count >= 6, wire.prefix(4) == Data("SBXB".utf8), wire[wire.startIndex + 4] == 0x03 else { return nil }
        return wire[wire.startIndex + 5]
    }

    // MARK: - Decode estrito (4c) — wire kind 0x01 → KeyBundle

    @_spi(SealboxInternal) public func decode(_ data: Data) throws -> KeyBundle {
        var r = ByteReader(data, overread: BundleDecodeError.truncated)

        guard try r.readBytes(4) == Data("SBXB".utf8) else { throw BundleDecodeError.badMagic }
        guard try r.readUInt8() == 0x03 else { throw BundleDecodeError.unsupportedVersion }
        let kind = try r.readUInt8()
        guard kind == 0x01 || kind == 0x03 || kind == 0x04 else { throw BundleDecodeError.unexpectedKind }
        let certEpoch = try r.readUInt32()
        let notAfter = try r.readUInt64()
        let keyCount = try r.readUInt8()
        guard keyCount == 0x06 || keyCount == 0x07 else { throw BundleDecodeError.inconsistentKeyCount }

        // Campos {type_tag, UInt16 len, bytes} no parser ÚNICO (extraído no 2º consumidor —
        // decodeCertObject/kind 0x02, F4.4a; era a nota do L87 desde a Fase 1).
        let f = try parseOperationFields(&r, count: Int(keyCount), allowRoot: true)
        let p256 = f.p256, x25519 = f.x25519, xwing = f.xwing
        let ed25519 = f.ed25519, mldsa65 = f.mldsa65, kemHW = f.kemHW, root = f.root

        let certificate = try r.readBytes(Int(try r.readUInt16()))
        let nameLen = Int(try r.readUInt8())
        guard nameLen <= 64 else { throw BundleDecodeError.nameTooLong }
        // UTF-8 válido e SEM BOM inicial (K1-2, G4 r24): o `String(data:encoding:)` do Foundation descarta o BOM, e o re-encode do nome
        // deixaria de ser o wire lido (`canonicalData(decode(w)) != w`) — compara BYTES, nunca `String ==`.
        let nameBytes = try r.readBytes(nameLen)
        guard let name = String(data: nameBytes, encoding: .utf8), Data(name.utf8) == nameBytes else {
            throw BundleDecodeError.invalidName
        }
        let hardwareMode: HardwareMode
        switch try r.readUInt8() {
        case 0x01: hardwareMode = .hardware
        case 0x02: hardwareMode = .software
        default: throw BundleDecodeError.invalidHardwareMode
        }
        // Seção do convite (§19.13) — só nos kinds 0x03 e 0x04, sempre antes do fim; o 0x04 traz o compromisso depois do `usedInviteID`.
        let invite: Invite? = kind == 0x01 ? nil : try decodeInviteSection(&r, withCommitment: kind == 0x04)
        guard r.isAtEnd else { throw BundleDecodeError.trailingData }   // rejeita sobra

        // keyCount consistente com a presença da kemQuantumHW (hint estrutural; a autenticação
        // cripto do modo = recompute do opKeys + CompositeVerify do cert é o CertificateChain, 6b).
        let hasHW = kemHW != nil
        guard (hasHW && keyCount == 0x07) || (!hasHW && keyCount == 0x06) else {
            throw BundleDecodeError.inconsistentKeyCount
        }
        // Inatingível por construção (keyCount ∈ {6,7} + tags estritamente crescentes + consistência
        // hasHW⇔keyCount já garantem os 6/7 tags obrigatórios: faltar um obrigatório com keyCount=6
        // força incluir 0x06 → dispara .inconsistentKeyCount antes). Mantido como falha-fechado para
        // desempacotar os optionals SEM force-unwrap — defesa contra regressão das guardas acima,
        // exercitada estatisticamente pelo fuzz N19. Não há teste direto possível.
        guard let p256, let x25519, let xwing, let ed25519, let mldsa65, let root else {
            throw BundleDecodeError.missingRequiredKey
        }

        // Reconstrói via o init validante do bloco 2 (kemQuantumHW ⇔ hardwareMode + name ≤ 64).
        do {
            return try KeyBundle(
                kemClassic: p256, kemCompact: x25519, kemQuantum: xwing,
                signClassic: ed25519, signQuantum: mldsa65, kemQuantumHW: kemHW,
                identityRoot: root, certificate: certificate, name: name,
                hardwareMode: hardwareMode, certEpoch: certEpoch,
                notAfter: notAfter, invite: invite
            )
        } catch let e as KeyBundleError where e == .hardwareModeMismatch {
            throw BundleDecodeError.inconsistentKeyCount
        }
    }

    /// Decode ESTRITO da seção do convite (§19.13): posicional; seis registros na ordem fixa; chaves
    /// construídas pelo CryptoKit (nunca bytes crus); a estrutura é validada pelo `Invite.init`.
    private func decodeInviteSection(_ r: inout ByteReader, withCommitment: Bool) throws -> Invite {
        let id = try r.readBytes(Invite.idLength)
        // O 0x04 recusa o id de 16 zeros (76.3.0 f′): é o sentinela «nenhum» de `usedInviteID`, e os dois papéis se confundiriam. O 0x03 legado não muda.
        if withCommitment, id == Invite.noUsedInviteID { throw BundleDecodeError.zeroInviteID }
        let notAfter = try r.readUInt64()
        let usedInviteID = try r.readBytes(Invite.idLength)
        let commitment: Data? = withCommitment ? try r.readBytes(Invite.commitmentLength) : nil
        let count = Int(try r.readUInt8())
        guard count == Invite.fixedOrder.count else { throw BundleDecodeError.invalidInvite }
        var openings: [InviteOpening] = []
        for _ in 0..<count {
            let mode = try r.readUInt8()
            let series = try r.readUInt32()
            let raw = try r.readBytes(Int(try r.readUInt16()))
            let key: InviteOpeningKey
            switch mode {
            case 0x01: key = .classic(try validated { try P256.KeyAgreement.PublicKey(compressedRepresentation: raw) })
            case 0x02: key = .compact(try validated { try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw) })
            case 0x03: key = .quantum(try validated { try XWingMLKEM768X25519.PublicKey(rawRepresentation: raw) })
            default: throw BundleDecodeError.invalidInvite
            }
            openings.append(InviteOpening(key: key, series: series))
        }
        let signature = try r.readBytes(Int(try r.readUInt16()))
        do {
            return try Invite(id: id, notAfter: notAfter, usedInviteID: usedInviteID, commitment: commitment,
                              openings: openings, signature: signature)
        } catch {
            throw BundleDecodeError.invalidInvite
        }
    }

    // MARK: - Decode do cert-object (F4.4a) — wire kind 0x02 → CertObject (§11)

    /// Decode estrito do **kind 0x02** (cert-object/key-update): `certEpoch + notAfter + 5/6
    /// chaves de operação + cert` — SEM raiz/nome/modo (a raiz que valida é a FIXADA do contato;
    /// o `KeyUpdateCodec` junta as partes, F4.4c). Gêmeo do `decode` (mesmo parser de campos).
    func decodeCertObject(_ data: Data) throws -> CertObject {
        var r = ByteReader(data, overread: BundleDecodeError.truncated)
        guard try r.readBytes(4) == Data("SBXB".utf8) else { throw BundleDecodeError.badMagic }
        guard try r.readUInt8() == 0x03 else { throw BundleDecodeError.unsupportedVersion }
        guard try r.readUInt8() == 0x02 else { throw BundleDecodeError.unexpectedKind }   // 0x01 = bundle completo
        let certEpoch = try r.readUInt32()
        let notAfter = try r.readUInt64()
        let keyCount = try r.readUInt8()
        guard keyCount == 0x05 || keyCount == 0x06 else { throw BundleDecodeError.inconsistentKeyCount }
        let f = try parseOperationFields(&r, count: Int(keyCount), allowRoot: false)
        let certificate = try r.readBytes(Int(try r.readUInt16()))
        guard r.isAtEnd else { throw BundleDecodeError.trailingData }

        let hasHW = f.kemHW != nil
        guard (hasHW && keyCount == 0x06) || (!hasHW && keyCount == 0x05) else {
            throw BundleDecodeError.inconsistentKeyCount
        }
        guard let p256 = f.p256, let x25519 = f.x25519, let xwing = f.xwing,
              let ed25519 = f.ed25519, let mldsa65 = f.mldsa65 else {
            throw BundleDecodeError.missingRequiredKey
        }
        return CertObject(kemClassic: p256, kemCompact: x25519, kemQuantum: xwing,
                          signClassic: ed25519, signQuantum: mldsa65, kemQuantumHW: f.kemHW,
                          certEpoch: certEpoch, notAfter: notAfter, certificate: certificate)
    }

    // MARK: - A revelação do código curto (TASK-76) — wire kind 0x05, 63 bytes

    /// `"SBXB" ‖ 0x03 ‖ 0x05 ‖ meuInviteID (16) ‖ idDoOutro (16) ‖ R (9) ‖ nonce (16)` = 63 bytes (84 caracteres em base64url). Sem campo opcional.
    @_spi(SealboxInternal) public func encodeReveal(_ reveal: PairingReveal) -> Data {
        var out = Data(capacity: 63)
        out.append(contentsOf: "SBXB".utf8)
        out.append(0x03)
        out.append(0x05)
        out.append(reveal.meuInviteID)
        out.append(reveal.idDoOutro)
        out.append(reveal.r)
        out.append(reveal.nonce)
        return out
    }

    /// Decode ESTRITO e posicional da revelação (kind 0x05; 76.5.2): tamanho exato de 63 bytes, magic, versão, kind, `R[0] & 0xC0 == 0`, sem sobra. O 1º
    /// erro, na ordem dos campos, é o que sobe (`PairingRevealError`). Gêmeo do `decodeCertObject`: o `wireKind` segue o dono único do discriminador.
    @_spi(SealboxInternal) public func decodeReveal(_ data: Data) throws -> PairingReveal {
        var r = ByteReader(data, overread: PairingRevealError.truncated)
        guard try r.readBytes(4) == Data("SBXB".utf8) else { throw PairingRevealError.badMagic }
        guard try r.readUInt8() == 0x03 else { throw PairingRevealError.unsupportedVersion }
        guard try r.readUInt8() == 0x05 else { throw PairingRevealError.unexpectedKind }   // 0x04 = o convite com compromisso
        let meuInviteID = try r.readBytes(Invite.idLength)
        let idDoOutro = try r.readBytes(Invite.idLength)
        let rBytes = try r.readBytes(PairingSecret.rLength)
        guard rBytes[rBytes.startIndex] & 0xC0 == 0 else { throw PairingRevealError.badRBits }
        let nonce = try r.readBytes(PairingSecret.nonceLength)
        guard r.isAtEnd else { throw PairingRevealError.trailingData }
        // Inatingível por construção (tamanhos exatos e bits de R já conferidos acima); falha fechado em vez de desempacotar à força.
        guard let reveal = PairingReveal(meuInviteID: meuInviteID, idDoOutro: idDoOutro, r: rBytes, nonce: nonce) else {
            throw PairingRevealError.truncated
        }
        return reveal
    }

    // MARK: - Helpers privados

    /// Parser ÚNICO dos campos `{type_tag, UInt16 len, bytes}` (tags ESTRITAMENTE crescentes, §8):
    /// `decode` (kind 0x01, com a raiz 0x07) + `decodeCertObject` (kind 0x02, SEM raiz — 0x07 lá é
    /// tag inválido via `allowRoot: false`).
    private struct ParsedOperationFields {
        var p256: P256.KeyAgreement.PublicKey?
        var x25519: Curve25519.KeyAgreement.PublicKey?
        var xwing: XWingMLKEM768X25519.PublicKey?
        var ed25519: Curve25519.Signing.PublicKey?
        var mldsa65: MLDSA65.PublicKey?
        var kemHW: MLKEM768.PublicKey?
        var root: IdentityRootPublicKey?
    }

    private func parseOperationFields(_ r: inout ByteReader, count: Int, allowRoot: Bool) throws -> ParsedOperationFields {
        var f = ParsedOperationFields()
        var lastTag: UInt8 = 0x00
        for _ in 0..<count {
            let tag = try r.readUInt8()
            guard tag > lastTag else { throw BundleDecodeError.tagsOutOfOrder }
            lastTag = tag
            let bytes = try r.readBytes(Int(try r.readUInt16()))
            switch tag {
            case 0x01: f.p256 = try validated { try P256.KeyAgreement.PublicKey(compressedRepresentation: bytes) }
            case 0x02: f.x25519 = try validated { try Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes) }
            case 0x03: f.xwing = try validated { try XWingMLKEM768X25519.PublicKey(rawRepresentation: bytes) }
            case 0x04: f.ed25519 = try validated { try Curve25519.Signing.PublicKey(rawRepresentation: bytes) }
            case 0x05: f.mldsa65 = try validated { try MLDSA65.PublicKey(rawRepresentation: bytes) }
            case 0x06: f.kemHW = try validated { try MLKEM768.PublicKey(rawRepresentation: bytes) }
            case 0x07 where allowRoot:
                guard bytes.count == 1952 + 32 else { throw BundleDecodeError.invalidRootLength }
                f.root = IdentityRootPublicKey(
                    mldsa: try validated { try MLDSA65.PublicKey(rawRepresentation: Data(bytes.prefix(1952))) },
                    ed25519: try validated { try Curve25519.Signing.PublicKey(rawRepresentation: Data(bytes.suffix(32))) }
                )
            default: throw BundleDecodeError.unknownTypeTag
            }
        }
        return f
    }

    private func operationPublicKeys(_ bundle: KeyBundle) -> [PublicKey] {
        var ops: [PublicKey] = [
            .p256(bundle.kemClassic), .curve25519(bundle.kemCompact), .xwing(bundle.kemQuantum),
            .ed25519(bundle.signClassic), .mldsa65(bundle.signQuantum),
        ]
        if let hw = bundle.kemQuantumHW { ops.append(.mlkem768(hw)) }
        return ops
    }

    private func wireHeader(_ bundle: KeyBundle, kind: UInt8) -> Data {
        var out = Data()
        out.append(contentsOf: "SBXB".utf8)
        out.append(0x03)
        out.append(kind)
        out.append(BE.u32(bundle.certEpoch))
        out.append(BE.u64(bundle.notAfter))
        let opCount: UInt8 = bundle.kemQuantumHW != nil ? 6 : 5
        out.append(kind == 0x02 ? opCount : opCount + 1)
        return out
    }

    private func operationWireFields(_ bundle: KeyBundle) -> Data {
        var out = Data()
        for key in operationPublicKeys(bundle) { out.append(wireField(key.typeTag, key.rawRepresentation)) }
        return out
    }

    private func certWireField(_ bundle: KeyBundle) -> Data {
        var out = Data()
        out.append(BE.u16(UInt16(bundle.certificate.count)))
        out.append(bundle.certificate)
        return out
    }

    private func wireField(_ tag: UInt8, _ bytes: Data) -> Data {
        var out = Data(capacity: 3 + bytes.count)
        out.append(tag)
        out.append(BE.u16(UInt16(bytes.count)))
        out.append(bytes)
        return out
    }

    private func validated<T>(_ make: () throws -> T) throws -> T {
        do { return try make() } catch { throw BundleDecodeError.invalidPublicKey }
    }
}

// Sendable EXPLÍCITO (reempacotamento §7.3): era implícito no módulo único; a inferência não cruza o boundary.
extension CanonicalBundleSerializer: Sendable {}
