import CryptoKit
import Foundation

/// Codec do estado de sessão (§19.14) — dono único do `SBXT`. Encode canônico (tabela em ordem de rótulo,
/// séries em ordem de contato), num buffer só; decode ESTRITO e posicional pelo `PlaintextReader` (cada seção é um `LP` e tem
/// de terminar exatamente onde o seu comprimento diz), que lê o blob no lugar — o blob é plaintext COM SEGREDO, e o `PlaintextReader`
/// dos wires públicos o copiaria para um `[UInt8]` que morre sem zeragem (ZER-SBXT, 17/09/2026). Cada campo sai em buffer
/// próprio: o do estado é zerado no `scrub`, o temporário é zerado aqui.
@_spi(SealboxInternal) public struct SessionStateCodec {
    static let magic = Data("SBXT".utf8)
    /// `0x09` (AT79-02, AT91-02; SPEC-ENTREGA-NO-CONVITE-3011 §6.3): na 1.ª parte (convites não pareados), acrescenta
    /// `flag(u8) [certEpoch(u32 BE) ‖ notAfter(u64 BE)]` depois do contato (zeros) e antes de `n`. A 2.ª parte (sessões) é idêntica à `0x08`.
    static let version: UInt8 = 0x09
    /// `0x08` (TASK-76, spec 76.6): as duas partes da `0x07`, com o REGISTRO DE PAREAMENTO depois das aberturas de cada grupo (`visitGroups`), sem o pacote emitido.
    /// Lido para migrar (inclusive no `decodeInvites`, sem decodificar a 2.ª parte, que é igual à da `0x09`); a próxima gravação sai `0x09`.
    static let version08: UInt8 = 0x08
    /// `0x07` (§62.3): duas partes, `LP(convites) ‖ LP(sessões)` — os convites (os grupos NÃO pareados) numa, e as cinco seções do `0x06` com os grupos
    /// pareados na outra —, SEM o registro de pareamento (todo grupo lido com `pairing = nil`). Lido uma última vez para migrar; a próxima gravação sai `0x09`.
    static let version07: UInt8 = 0x07

    /// O layout de cada grupo conforme a versão e a parte (§6.3):
    /// `0x09`: 1.ª parte `.pairingAndPackage`, 2.ª parte `.pairing`; `0x08`: `.pairing` nas duas; `0x07`/`0x06`/`0x05`: `.plain`.
    private enum GroupLayout {
        case plain
        case pairing
        case pairingAndPackage
    }
    /// O formato de antes da §62, lido para migrar: o `0x06` (§60), de cinco seções planas depois da versão; só o SIGNIFICADO da tabela
    /// difere do `0x05` (as janelas são as da §60), e o layout é o mesmo. O `decodeBody(_:version:)` o lê como o `0x05`, sem alargar.
    static let version06: UInt8 = 0x06
    /// O formato anterior ao `0x06`, lido UMA última vez para migrar (§60.2 item 3, o molde da §26.1): o `0x05`, gravado pela regra de 8,
    /// com o mesmo layout plano; o `decodeBody(_:version:)` o lê pelo mesmo caminho e alarga as janelas (`SessionState.widenWindows`).
    /// As sessões ficam. O `0x04` deixa de abrir (`unsupportedVersion`).
    static let legacyVersion: UInt8 = 0x05

    /// Maior instante (Unix-secs) que o `Date` da tabela guarda sem perder bits: acima de 2^53 o `Double`
    /// arredonda e o re-encode divergiria do blob (a lição do N19, §8). O decode recusa.
    static let maxExactSeconds: UInt64 = 1 << 53

    @_spi(SealboxInternal) public init() {}

    // MARK: - Encode

    /// O blob nasce UMA vez, no tamanho medido, e os campos são copiados para dentro dele: nenhum `append` que realoque um prefixo
    /// com segredo, nenhum `Data` temporário com uma seção inteira (o `LengthPrefix.lp` de antes). O mesmo `visit` mede (1ª passada)
    /// e escreve (2ª): tamanho e conteúdo nunca divergem por construção — o desenho do plaintext do backup (`BackupPayload.encode`).
    /// Quem recebe o blob o zera depois de gravar (o store). O estado que o decode recusaria é recusado antes, com o erro da regra
    /// (`SessionState.validate`): nada que o próximo carregamento não leia chega ao disco.
    @_spi(SealboxInternal) public func encode(_ s: SessionState) throws -> Data {
        try s.validate()
        return encodeUnvalidated(s)
    }

    /// O corpo do encode, sem a conferência: só os testes e o fuzz o alcançam (pelo `@testable`), para montar o blob que o decode
    /// tem de recusar.
    func encodeUnvalidated(_ s: SessionState) -> Data { blob { visit(s, $0) } }

    /// O arquivo da `0x07` a partir da parte dos convites (`saveInvites`, §62.5): `"SBXT" ‖ 0x07 ‖ LP(convites) ‖ LP(os bytes das sessões,
    /// como lidos)`. Os grupos da parte nascem válidos (o `init` do grupo os confere) e não pareados (só o `addInvite` e o
    /// `decodeInvites` a montam), então o encode cumpre R2 por construção. O blob leva TODOS os segredos das sessões: quem o recebe o zera.
    @_spi(SealboxInternal) public func encode(_ part: SessionInvitesPart) -> Data {
        blob { emit in
            put(Self.magic, emit)
            putU8(Self.version, emit)
            putSection(emit) { visitGroups(part.groups, layout: .pairingAndPackage, $0) }
            putU32(UInt32(part.sessionBytes.count), emit)
            put(part.sessionBytes, emit)
        }
    }

    /// Os bytes da parte das sessões de um estado (§62.5): o que a 2ª parte da `0x09` e da `0x08` leva, sem o `LP` dela. COM segredo: quem os
    /// recebe os zera.
    func sessionsBytes(of s: SessionState) -> Data { blob { visitSessionsPart(s, $0) } }

    /// O layout PLANO do legado (§62.12): `"SBXT" ‖ versão ‖` as cinco seções com TODOS os grupos, o mesmo visitor e a mesma conferência
    /// do `encode`. Só os testes e o fuzz o alcançam: a produção grava a `0x09`, e o legado existe para provar a migração com um wire
    /// no layout de antes.
    @_spi(TestSupport) public func encodeLegacy(_ s: SessionState, version: UInt8) throws -> Data {
        try s.validate()
        return blob {
            put(Self.magic, $0)
            putU8(version, $0)
            visitSections(s, groups: s.groups, layout: .plain, $0)
        }
    }

    /// O blob de uma visita, no tamanho medido: a visita mede (1ª passada) e escreve (2ª).
    private func blob(_ visit: (Emit) -> Void) -> Data {
        let total = measure(visit)
        var out = Data(count: total)
        var written = 0
        out.withUnsafeMutableBytes { dst in
            var at = 0
            visit { src in
                guard src.count > 0 else { return }
                precondition(at + src.count <= total)   // a trava da invariante medição == escrita
                dst.baseAddress!.advanced(by: at).copyMemory(from: src.baseAddress!, byteCount: src.count)
                at += src.count
            }
            written = at
        }
        precondition(written == total)
        return out
    }

    private typealias Emit = (UnsafeRawBufferPointer) -> Void

    private func measure(_ visit: (Emit) -> Void) -> Int {
        var total = 0
        visit { total += $0.count }
        return total
    }

    /// Um pedaço PÚBLICO (ids, contadores, públicas): pode passar por um `Data` pequeno. Segredo vai direto do buffer em que mora.
    private func put(_ data: Data, _ emit: Emit) { data.withUnsafeBytes { emit($0) } }
    private func putU8(_ v: UInt8, _ emit: Emit) { withUnsafeBytes(of: v) { emit($0) } }
    private func putU16(_ v: UInt16, _ emit: Emit) { put(BE.u16(v), emit) }
    private func putU32(_ v: UInt32, _ emit: Emit) { put(BE.u32(v), emit) }
    private func putU64(_ v: UInt64, _ emit: Emit) { put(BE.u64(v), emit) }
    private func putFlag(_ present: Bool, _ emit: Emit) { putU8(present ? 0x01 : 0x00, emit) }
    private func putUUID(_ id: UUID?, _ emit: Emit) {
        if let id { withUnsafeBytes(of: id.uuid) { emit($0) } } else { put(Data(count: 16), emit) }
    }
    /// Uma seção `LP`: o comprimento medido pela própria visita, e então o conteúdo — sem materializar a seção num `Data`.
    private func putSection(_ emit: Emit, _ visitSection: (Emit) -> Void) {
        putU32(UInt32(measure(visitSection)), emit)
        withoutActuallyEscaping(emit) { visitSection($0) }   // o `emit` não escapa: a visita termina antes de voltar
    }
    /// Uma privada (abertura ou `dk`): a cópia própria que o CryptoKit deixa zerar, emitida e zerada na hora.
    private func putPrivate(_ key: OpeningPrivateKey, lengthPrefixed: Bool, _ emit: Emit) {
        var secret = key.scrubbableSecret()
        if lengthPrefixed { putU16(UInt16(secret.count), emit) }
        secret.withUnsafeBytes { emit($0) }
        secret.secureScrub()
    }

    /// O layout do `SBXT` (§19.14, §19.17.5, §19.18.9, §62.3), na ordem do fio: magic ‖ versão ‖ LP(convites) ‖ LP(sessões), e as sessões
    /// são LP(grupos) ‖ LP(sessões) ‖ LP(chaves) ‖ LP(tabela) ‖ LP(séries). Cada grupo vai na parte do seu papel (os não pareados nos
    /// convites, os pareados nas sessões): por isso o encode cumpre R2 e R3 por construção.
    private func visit(_ s: SessionState, _ emit: Emit) {
        put(Self.magic, emit)
        putU8(Self.version, emit)
        putSection(emit) { visitGroups(s.groups.filter { $0.pairedContact == nil }, layout: .pairingAndPackage, $0) }
        putSection(emit) { visitSessionsPart(s, $0) }
    }

    /// A parte das sessões da `0x09` e da `0x08` (§62.3, §6.3): as cinco seções, com os grupos pareados (layout `.pairing`, sem pacote emitido). Os bytes que o `SessionInvitesPart` guarda sem decodificar.
    private func visitSessionsPart(_ s: SessionState, _ emit: Emit) {
        visitSections(s, groups: s.groups.filter { $0.pairedContact != nil }, layout: .pairing, emit)
    }

    /// As cinco seções, uma depois da outra, com os grupos dados: as da 2ª parte da `0x09`/`0x08` (os pareados) e as do legado plano (todos).
    private func visitSections(_ s: SessionState, groups: [IssuedInviteGroup], layout: GroupLayout, _ emit: Emit) {
        putSection(emit) { visitGroups(groups, layout: layout, $0) }
        putSection(emit) { visitSessions(s.sessions, $0) }
        putSection(emit) { visitKeys(s.table, $0) }
        putSection(emit) { visitTable(s.table, $0) }
        putSection(emit) { visitSeries(s.table.consumedSeries, $0) }
    }

    /// Os grupos: `id 16 ‖ notAfter 8 ‖ usedInviteID 16 ‖ contato 16` + (no `.pairingAndPackage`, 1.ª parte da `0x09`: `flag 1 [certEpoch 4 ‖ notAfter 8]`) +
    /// `n(u8) ‖ n × (modo 1 ‖ série 4 ‖ tamanho u16 ‖ privada 32)` + (no `.pairing` e `.pairingAndPackage`: o registro de pareamento DEPOIS das aberturas).
    /// O legado plano (`0x06`/`0x05`) e o `0x07` usam `.plain`.
    private func visitGroups(_ groups: [IssuedInviteGroup], layout: GroupLayout, _ emit: Emit) {
        putU32(UInt32(groups.count), emit)
        for g in groups {
            put(g.id, emit)
            putU64(g.notAfter, emit)
            put(g.usedInviteID, emit)
            putUUID(g.pairedContact, emit)
            if layout == .pairingAndPackage {
                putFlag(g.package != nil, emit)
                if let pkg = g.package {
                    putU32(pkg.certEpoch, emit)
                    putU64(pkg.notAfter, emit)
                }
            }
            putU8(UInt8(g.openings.count), emit)
            for o in g.openings {
                putU8(o.key.modeTag, emit)
                putU32(o.series, emit)
                putPrivate(o.key, lengthPrefixed: true, emit)
            }
            if layout != .plain { visitPairing(g.pairing, emit) }
        }
    }

    /// O registro de um grupo: o segredo sai do buffer em que mora (`put` não copia para um temporário), o vínculo e o `peerR` são públicos.
    private func visitPairing(_ record: PairingRecord?, _ emit: Emit) {
        putFlag(record != nil, emit)
        guard let record else { return }
        put(record.secret.bytes, emit)
        putFlag(record.bound != nil, emit)
        if let bound = record.bound {
            put(bound.peerInviteID, emit)
            put(bound.peerCommitment, emit)
            putUUID(bound.contact, emit)
        }
        putFlag(record.peerR != nil, emit)
        if let peerR = record.peerR { put(peerR, emit) }
    }

    private func modeTag(_ m: CryptoMode) -> UInt8 {
        switch m {
        case .classic: 0x01
        case .compact: 0x02
        case .quantum: 0x03
        }
    }

    /// Sessões na ordem do layout da §19.14 (0x05): cada campo opcional é uma flag seguida do conteúdo.
    private func visitSessions(_ sessions: [StoredSession], _ emit: Emit) {
        putU32(UInt32(sessions.count), emit)
        for s in sessions {
            putUUID(s.contact, emit)
            putU32(s.series, emit)
            putU8(modeTag(s.mode), emit)
            putFlag(s.initiatedByMe, emit)
            put(s.sessionID, emit)
            put(s.root.rk, emit)
            putU32(s.root.round, emit)
            putFlag(s.send != nil, emit)
            if let send = s.send {
                put(send.chain.ck, emit)
                putU32(send.chain.counter, emit)
                putU32(send.chain.round, emit)
                putFlag(send.acknowledged, emit)
            }
            putFlag(s.recv != nil, emit)
            if let recv = s.recv {
                put(recv.chain.ck, emit)
                putU32(recv.chain.counter, emit)
                putU32(recv.chain.round, emit)
                if let labelKey = recv.labelKey { put(labelKey, emit) }   // só a partir da rodada 1 (o validate garante)
            }
            putFlag(s.previousReceiveRound != nil, emit)
            if let previous = s.previousReceiveRound { putU32(previous, emit) }
            putFlag(s.dk != nil, emit)
            if let dk = s.dk { putPrivate(dk, lengthPrefixed: false, emit) }
            putFlag(s.ekOwed != nil, emit)
            if let ekOwed = s.ekOwed { put(ekOwed, emit) }
            putFlag(s.pending != nil, emit)
            if let pending = s.pending {
                put(pending.enc, emit)
                put(pending.ekNew, emit)
                put(pending.labelKey, emit)
            }
            // §19.17.5 (0x03): o início pendente — enc ‖ ek_inicial ‖ assinatura, e o h_corpo_assinado atrás de uma flag
            putFlag(s.startPending != nil, emit)
            if let start = s.startPending {
                put(start.enc, emit)
                put(start.ekInitial, emit)
                put(start.signature, emit)
                putFlag(start.signedBodyHash != nil, emit)
                if let hash = start.signedBodyHash { put(hash, emit) }
            }
            // §19.17.3 (0x03): a abertura pública da rodada 0, no tamanho do modo
            putFlag(s.startOpening != nil, emit)
            if let opening = s.startOpening { put(opening, emit) }
            putU64(s.lastAccepted, emit)
            putU64(s.lastSent, emit)   // §26.1 (0x05): logo depois do lastAccepted
            putU8(UInt8(s.skipped.count), emit)
            for k in s.skipped {
                putU32(k.round, emit)
                putU32(k.counter, emit)
                put(k.mk, emit)
                putU64(k.registeredAt, emit)
            }
        }
    }

    private func formTag(_ f: SessionForm) -> UInt8 {
        switch f {
        case .chain: 0x01
        case .round: 0x02
        case .opening: 0x03
        }
    }

    /// `chavesRegistradas` (§19.18.9): count(4 BE) ‖ por modo, em ordem crescente: modo(1) ‖ n(4 BE) ‖ n × idChave(32), em ordem
    /// estritamente crescente.
    private func visitKeys(_ t: SessionLookupTable, _ emit: Emit) {
        let modes = [CryptoMode.classic, .compact, .quantum].filter { !t.keys(of: $0).isEmpty }
        putU32(UInt32(modes.count), emit)
        for mode in modes {
            putU8(modeTag(mode), emit)
            let keys = t.keys(of: mode)
            putU32(UInt32(keys.count), emit)
            for k in keys { put(k, emit) }
        }
    }

    /// A tabela (§19.18.4, §19.18.9): count(4 BE) ‖ por posição, em ordem estritamente crescente do menor rótulo: n(1) ‖ n ×
    /// (rótulo(8) ‖ idChave(32)), em ordem estritamente crescente de idChave ‖ sessão(16) ‖ contato(16) ‖ forma(1) ‖ modo(1) ‖
    /// estado(1) ‖ rodada(4) ‖ contador(4) ‖ série(4) ‖ registro(8).
    private func visitTable(_ t: SessionLookupTable, _ emit: Emit) {
        let entries = t.allPositions
        putU32(UInt32(entries.count), emit)
        for e in entries {
            putU8(UInt8(e.labels.count), emit)
            for l in e.labels {
                put(l.label, emit)
                put(l.keyID, emit)
            }
            put(e.session, emit)
            putUUID(e.contact, emit)
            putU8(formTag(e.form), emit)
            putU8(modeTag(e.mode), emit)
            putU8(e.state.rawValue, emit)
            putU32(e.round, emit)
            putU32(e.counter, emit)
            putU32(e.series, emit)
            putU64(UInt64(max(0, e.registeredAt.timeIntervalSince1970)), emit)
        }
    }

    /// (contato ‖ modo) em bytes — a chave canônica da seção de séries (§19.14/§19.15).
    private func seriesKeyBytes(_ k: SessionLookupTable.SeriesKey) -> Data {
        var d = withUnsafeBytes(of: k.contact.uuid) { Data($0) }
        d.append(modeTag(k.mode))
        return d
    }

    private func visitSeries(_ series: [SessionLookupTable.SeriesKey: UInt32], _ emit: Emit) {
        let sorted = series.sorted { seriesKeyBytes($0.key).lexicographicallyPrecedes(seriesKeyBytes($1.key)) }
        putU32(UInt32(sorted.count), emit)
        for (key, last) in sorted {
            put(seriesKeyBytes(key), emit)
            putU32(last, emit)
        }
    }

    // MARK: - Decode

    @_spi(SealboxInternal) public func decode(_ wire: Data) throws -> SessionState {
        try decode(wire, buffers: PlaintextReader.heap)
    }

    /// O decode com o provedor das cópias (`PlaintextReader.Buffers`): o público usa o heap; os testes, memória deles.
    func decode(_ wire: Data, buffers: @escaping PlaintextReader.Buffers) throws -> SessionState {
        var r = PlaintextReader(wire, overread: SessionStateError.short, buffers: buffers)
        let version = try readHeader(&r)
        switch version {
        case Self.version: return try decodeCurrent(&r, invitesLayout: .pairingAndPackage, sessionsLayout: .pairing)
        case Self.version08: return try decodeCurrent(&r, invitesLayout: .pairing, sessionsLayout: .pairing)
        case Self.version07: return try decodeCurrent(&r, invitesLayout: .plain, sessionsLayout: .plain)
        default: return try decodeBody(&r, version: version)
        }
    }

    /// A parte dos convites de um arquivo (§62.5, §6.3), para emitir um convite com as sessões ilegíveis: a moldura (R1) e os convites (R2)
    /// decodificados, e a parte das sessões guardada como BYTES, sem decodificar (uma regra que ela quebre, R3, não é daqui). Os bytes
    /// saem do plaintext por CÓPIA com buffer próprio (`readToEnd`), nunca por fatia: o `secureScrub` do plaintext, que o store faz logo
    /// depois, não os alcançaria. No `0x09` e no `0x08` a 2.ª parte é idêntica (byte a byte), então ambos preservam a 2.ª parte sem decodificar.
    /// No `0x07`, no `0x06` e no `0x05` a parte das sessões NÃO está no layout vigente: decodifica-se tudo (a migração) e separa-se.
    /// O que não decodifica lança o erro tipado.
    @_spi(SealboxInternal) public func decodeInvites(_ wire: Data) throws -> SessionInvitesPart {
        try decodeInvites(wire, buffers: PlaintextReader.heap)
    }

    /// O `decodeInvites` com o provedor das cópias, como o `decode(_:buffers:)`: os testes dão a memória deles.
    func decodeInvites(_ wire: Data, buffers: @escaping PlaintextReader.Buffers) throws -> SessionInvitesPart {
        var r = PlaintextReader(wire, overread: SessionStateError.short, buffers: buffers)
        let version = try readHeader(&r)
        guard version == Self.version || version == Self.version08 else {
            var state = version == Self.version07 ? try decodeCurrent(&r, invitesLayout: .plain, sessionsLayout: .plain) : try decodeBody(&r, version: version)
            defer { state.scrub() }   // as sessões decodificadas só existem para virar bytes: saem zeradas
            return SessionInvitesPart(groups: state.groups.filter { $0.pairedContact == nil }, sessionBytes: sessionsBytes(of: state))
        }
        var frame = try decodeFrame(&r, layout: version == Self.version ? .pairingAndPackage : .pairing)
        return SessionInvitesPart(groups: frame.invites, sessionBytes: try frame.sessions.readToEnd())
    }

    /// A magic e a versão, comuns aos dois decodes: `badMagic`; versão fora de {`0x09`, `0x08`, `0x07`, `0x06`, `0x05`} ⇒ `unsupportedVersion`.
    private func readHeader(_ r: inout PlaintextReader) throws -> UInt8 {
        guard try r.readBytes(4) == Self.magic else { throw SessionStateError.badMagic }
        let version = try r.readUInt8()
        guard version == Self.version || version == Self.version08 || version == Self.version07 || version == Self.version06 || version == Self.legacyVersion else {
            throw SessionStateError.unsupportedVersion
        }
        return version
    }

    /// A moldura e os convites da `0x09`/`0x08`/`0x07` (§62.3, §6.3), comuns ao decode inteiro e ao `decodeInvites`: R1, exatamente dois `LP` e nada depois;
    /// R2, todo grupo da 1ª parte com o contato zerado. Devolve os convites e o cursor da 2ª parte, ainda por ler.
    private func decodeFrame(_ r: inout PlaintextReader, layout: GroupLayout) throws -> (invites: [IssuedInviteGroup], sessions: PlaintextReader) {
        let invitesPart = try section(&r)
        let sessions = try section(&r)
        guard r.isAtEnd else { throw SessionStateError.trailingData }
        var invites = try decodeGroups(invitesPart, layout: layout)
        guard invites.allSatisfy({ $0.pairedContact == nil }) else {
            releaseDecoded(&invites)   // D2 (76.3.0 g): os grupos já lidos saem zerados
            throw SessionStateError.pairedInInvites
        }
        return (invites, sessions)
    }

    /// O corpo do `0x09`/`0x08`/`0x07` (§62.3, §6.3): a moldura e os convites (R1, R2), e R3, as sessões (todo grupo com contato, nenhuma posição da tabela
    /// sem contato, e as regras de hoje das cinco seções). Em qualquer falha depois da leitura de um grupo, quem o segura o zera (D3): cada dono zera o seu
    /// `var`, e o último zera o original (76.3.0 g).
    private func decodeCurrent(_ r: inout PlaintextReader, invitesLayout: GroupLayout, sessionsLayout: GroupLayout) throws -> SessionState {
        var frame = try decodeFrame(&r, layout: invitesLayout)
        var rest = frame.sessions
        var paired: [IssuedInviteGroup] = []
        do {
            paired = try decodeGroups(section(&rest), layout: sessionsLayout)
            guard paired.allSatisfy({ $0.pairedContact != nil }) else { throw SessionStateError.unpairedInSessions }
            return try decodeSections(&rest, groups: paired + frame.invites, legacy: false, widen: false)
        } catch {
            releaseDecoded(&paired)
            releaseDecoded(&frame.invites)
            throw error
        }
    }

    /// O corpo do `0x06` e do `0x05` legado (§60.2 item 3), um caminho só: o layout plano é o mesmo, e as sessões, a tabela e o
    /// anti-rollback atravessam. Só o `0x05` alarga as janelas, depois de montar o estado e antes de devolvê-lo (`widenWindows`, que não
    /// lança). Os `groups` saem na ordem canônica da 62.5 (os pareados, depois os não pareados, cada lado na ordem do fio: uma partição
    /// estável), porque a `0x06` não ordena os grupos no fio e o estado em memória tem de sair `==` do que a `0x07` relê.
    private func decodeBody(_ r: inout PlaintextReader, version: UInt8) throws -> SessionState {
        var groups = try decodeGroups(section(&r), layout: .plain)
        var canonical = groups.filter { $0.pairedContact != nil } + groups.filter { $0.pairedContact == nil }
        do {
            return try decodeSections(&r, groups: canonical, legacy: true, widen: version == Self.legacyVersion)
        } catch {
            // D4 (76.3.0 g): DEFENSIVO — o 0x06/0x05 não têm registro, e nenhum corte exerce este sítio (o 0x07/0x08 não passam por aqui)
            releaseDecoded(&groups)
            releaseDecoded(&canonical)
            throw error
        }
    }

    /// As quatro seções depois dos grupos (sessões, chaves, tabela, séries) e o fim do leitor, comuns à `0x08`/`0x07` e ao legado plano.
    private func decodeSections(_ r: inout PlaintextReader, groups: [IssuedInviteGroup], legacy: Bool, widen: Bool) throws -> SessionState {
        var sessions: [StoredSession] = []
        var owned = groups   // D5 (76.3.0 g): DEFENSIVO, mais um dono dos mesmos buffers do D3/D4 — o último a zerar zera o original. NÃO protege sozinho: só vale junto da zeragem do chamador (D3/D4), e não tem mutante (M67/M68 saíram por equivalentes)
        do {
            sessions = try decodeSessions(section(&r))
            let keys = try decodeKeys(section(&r))
            let (positions, discarded) = try decodeTable(section(&r), keys: keys, legacy: legacy)
            let series = try decodeSeries(section(&r))
            guard r.isAtEnd else { throw SessionStateError.trailingData }
            var state = SessionState(groups: groups, sessions: sessions,
                                     table: SessionLookupTable(positions: positions, registeredKeys: keys, lastConsumedSeries: series))
            if widen { state.widenWindows(excluding: discarded) }
            return state
        } catch {
            // uma seção depois das sessões falhou: as sessões já montadas saem zeradas (as chaves, a tabela e as séries são públicas;
            // as privadas dos grupos são do CryptoKit, e os bytes delas já foram zerados na leitura)
            for i in sessions.indices { sessions[i].scrub() }
            releaseDecoded(&owned)
            throw error
        }
    }

    /// O reparo dos cinco sítios onde um decode que lança solta os grupos já lidos (D1–D5, TASK-76, 76.3.0 g): o segredo do registro de cada um é zerado pelo
    /// `dropGroups`, o único lugar que solta um grupo. Todo dono zera o seu `var`, e o último zera o original (o copy-on-write de `Data+SecureScrub.swift`).
    private func releaseDecoded(_ groups: inout [IssuedInviteGroup]) {
        groups.dropGroups(where: { _ in true })
    }

    /// `chavesRegistradas` (§19.18.9): modos em ordem estritamente crescente, cada um com ao menos uma chave, as chaves de 32 B em
    /// ordem estritamente crescente, no máximo `SessionState.maxKeysPerMode` por modo (AT6-08) — o encode canônico; qualquer outra coisa é `keySetRule`.
    private func decodeKeys(_ rr: PlaintextReader) throws -> [CryptoMode: [Data]] {
        var r = rr
        var out: [CryptoMode: [Data]] = [:]
        var previousMode: UInt8?
        let count = Int(try r.readUInt32())
        for _ in 0..<count {
            let tag = try r.readUInt8()
            let mode = try decodeMode(tag)
            if let p = previousMode, p >= tag { throw SessionStateError.keySetRule }
            previousMode = tag
            let n = Int(try r.readUInt32())
            guard n > 0, n <= SessionState.maxKeysPerMode else { throw SessionStateError.keySetRule }   // AT6-08: o teto do registro
            var keys: [Data] = []
            for _ in 0..<n {
                let k = try r.readBytes(32)
                if let last = keys.last, !last.lexicographicallyPrecedes(k) { throw SessionStateError.keySetRule }
                keys.append(k)
            }
            out[mode] = keys
        }
        guard r.isAtEnd else { throw SessionStateError.trailingData }
        return out
    }

    /// Um `LP`: o comprimento e os bytes da seção — a seção é lida por um cursor próprio sobre a mesma memória, que tem de
    /// terminar exatamente no fim dela.
    private func section(_ r: inout PlaintextReader) throws -> PlaintextReader {
        try r.section(Int(try r.readUInt32()))
    }

    private func uuid(_ r: inout PlaintextReader) throws -> UUID {
        try r.readBytes(16).withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }

    private func optionalUUID(_ r: inout PlaintextReader) throws -> UUID? {
        let bytes = try r.readBytes(16)
        if bytes.allSatisfy({ $0 == 0 }) { return nil }
        return bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }

    /// Os grupos de uma seção. Se a leitura lança no meio, os grupos já prontos saem zerados (D1 (i), 76.3.0 g): o segredo do registro de cada um mora num buffer
    /// que ninguém mais segura.
    private func decodeGroups(_ rr: PlaintextReader, layout: GroupLayout) throws -> [IssuedInviteGroup] {
        var groups: [IssuedInviteGroup] = []
        do { try readGroups(rr, into: &groups, layout: layout) } catch {
            releaseDecoded(&groups)
            throw error
        }
        return groups
    }

    private func readGroups(_ rr: PlaintextReader, into groups: inout [IssuedInviteGroup], layout: GroupLayout) throws {
        var r = rr
        let count = Int(try r.readUInt32())
        for _ in 0..<count {
            let id = try r.readBytes(16)
            let notAfter = try r.readUInt64()
            let used = try r.readBytes(16)
            let paired = try optionalUUID(&r)
            let package: SessionState.IssuedPackage?
            if layout == .pairingAndPackage {
                if try flag(&r) {
                    package = SessionState.IssuedPackage(certEpoch: try r.readUInt32(), notAfter: try r.readUInt64())
                } else {
                    package = nil
                }
            } else {
                package = nil
            }
            let n = Int(try r.readUInt8())
            var openings: [IssuedOpening] = []
            for _ in 0..<n {
                let mode = try r.readUInt8()
                let series = try r.readUInt32()
                let len = Int(try r.readUInt16())
                guard len == 32 else { throw SessionStateError.badPrivateLength }
                var secret = try r.readBytes(len)
                defer { secret.secureScrub() }
                let key: OpeningPrivateKey
                do {
                    switch mode {
                    case 0x01: key = .classic(try P256.KeyAgreement.PrivateKey(rawRepresentation: secret))
                    case 0x02: key = .compact(try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret))
                    case 0x03: key = .quantum(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: secret, publicKey: nil))
                    default: throw SessionStateError.badMode
                    }
                } catch let e as SessionStateError {
                    throw e
                } catch {
                    throw SessionStateError.invalidKey
                }
                openings.append(IssuedOpening(series: series, key: key))
            }
            // O registro (0x08+) vem DEPOIS das aberturas: a cópia do segredo (buffer 2) nasce depois do último `throw` do laço, por construção (o M89 não existe).
            var record = layout != .plain ? try decodePairingRecord(&r) : nil
            do {
                groups.append(try IssuedInviteGroup(id: id, notAfter: notAfter, usedInviteID: used, pairedContact: paired, openings: openings, pairing: record, package: package))
            } catch {
                record?.secret.scrub()   // D1 (ii): o `validate()` do `init` lança depois de o registro ser lido, e ninguém mais segura a cópia
                throw error
            }
        }
        guard r.isAtEnd else { throw SessionStateError.trailingData }
    }

    /// O registro de pareamento de um grupo do `0x08` (76.6.1; o layout está em `visitGroups`). O segredo é lido num `var` LOCAL (buffer 1), zerado pelo `defer` no idioma
    /// das privadas das aberturas, e o grupo recebe uma CÓPIA feita pelo mesmo provedor (buffer 2), que nasce depois da última leitura que pode lançar: nenhum `throw`
    /// entre a cópia e o `init` do grupo, a não ser a recusa do próprio tipo, que a zera (76.3.0 g, desenho A).
    private func decodePairingRecord(_ r: inout PlaintextReader) throws -> PairingRecord? {
        guard try flag(&r) else { return nil }
        var secret = try r.readBytes(PairingSecret.rLength + PairingSecret.nonceLength)
        defer { secret.secureScrub() }
        var bound: PairingBond?
        if try flag(&r) {
            bound = PairingBond(peerInviteID: try r.readBytes(PairingBond.inviteIDLength), peerCommitment: try r.readBytes(PairingBond.commitmentLength),
                                contact: try uuid(&r))
        }
        let peerR = try flag(&r) ? try r.readBytes(PairingSecret.rLength) : nil
        var own = r.copy(of: secret)
        guard let adopted = PairingSecret(adopting: own) else {
            own.secureScrub()
            throw SessionStateError.pairingRecordRule
        }
        return PairingRecord(secret: adopted, bound: bound, peerR: peerR)
    }

    private func decodeMode(_ tag: UInt8) throws -> CryptoMode {
        switch tag {
        case 0x01: .classic
        case 0x02: .compact
        case 0x03: .quantum
        default: throw SessionStateError.badMode
        }
    }

    /// As sessões (§19.14). Se uma não nasce, as já montadas saem zeradas — e a que falhou zera o que já tinha lido (`decodeSession`):
    /// nenhum caminho de erro fica com uma raiz, uma cadeia, uma `LK`, a assinatura do início ou uma chave pulada.
    private func decodeSessions(_ rr: PlaintextReader) throws -> [StoredSession] {
        var r = rr
        var sessions: [StoredSession] = []
        do {
            let count = Int(try r.readUInt32())
            for _ in 0..<count { sessions.append(try decodeSession(&r)) }
            guard r.isAtEnd else { throw SessionStateError.trailingData }
            return sessions
        } catch {
            for i in sessions.indices { sessions[i].scrub() }
            throw error
        }
    }

    /// Uma sessão. Cada segredo lido entra também em `secrets`, que é zerado se a sessão não nasce: no `catch`, os locais do `do` já
    /// saíram de cena, o array é o único dono de cada buffer, e a zeragem é no lugar (sem o COW do `secureScrub`). O `dk` zera os
    /// bytes dele no `stepKey`.
    private func decodeSession(_ r: inout PlaintextReader) throws -> StoredSession {
        var secrets: [Data] = []
        func secret(_ n: Int) throws -> Data {
            let d = try r.readBytes(n)
            secrets.append(d)
            return d
        }
        do {
            let contact = try uuid(&r)
            let series = try r.readUInt32()
            let mode = try decodeMode(try r.readUInt8())
            let initiatedByMe = try flag(&r)
            let sessionID = try r.readBytes(16)
            let rk = try secret(32)
            let round = try r.readUInt32()
            let sizes = SessionEnvelopeCodec.sizes(mode: mode)
            var send: StoredSession.Send?
            if try flag(&r) {
                let ck = try secret(32)
                let counter = try r.readUInt32()
                let sendRound = try r.readUInt32()
                let acknowledged = try flag(&r)
                send = StoredSession.Send(chain: chain(round: sendRound, ck: ck, counter: counter, sessionID: sessionID),
                                          acknowledged: acknowledged)
            }
            var recv: StoredSession.Receive?
            if try flag(&r) {
                let ck = try secret(32)
                let counter = try r.readUInt32()
                let recvRound = try r.readUInt32()
                var labelKey: Data?
                if recvRound >= 1 { labelKey = try secret(32) }   // a rodada 0 não usa a forma RODADA: não tem LK
                recv = StoredSession.Receive(chain: chain(round: recvRound, ck: ck, counter: counter, sessionID: sessionID),
                                             labelKey: labelKey)
            }
            var previousReceiveRound: UInt32?
            if try flag(&r) { previousReceiveRound = try r.readUInt32() }
            var dk: OpeningPrivateKey?
            if try flag(&r) { dk = try stepKey(&r, mode: mode) }
            var ekOwed: Data?
            if try flag(&r) { ekOwed = try r.readBytes(sizes.ek) }
            var pending: StoredSession.Pending?
            if try flag(&r) {
                let enc = try r.readBytes(sizes.enc)
                let ekNew = try r.readBytes(sizes.ek)
                let labelKey = try secret(32)
                pending = StoredSession.Pending(enc: enc, ekNew: ekNew, labelKey: labelKey)
            }
            var startPending: StoredSession.StartPending?
            if try flag(&r) {
                let enc = try r.readBytes(sizes.enc)
                let ekInitial = try r.readBytes(sizes.ek)
                let signature = try secret(sizes.sig)
                let hash = try flag(&r) ? try r.readBytes(32) : nil
                startPending = StoredSession.StartPending(enc: enc, ekInitial: ekInitial, signature: signature, signedBodyHash: hash)
            }
            var startOpening: Data?
            if try flag(&r) { startOpening = try r.readBytes(StoredSession.openingPublicSize(mode: mode)) }
            let lastAccepted = try r.readUInt64()
            // §26.1: o lastSent vem do wire. A guarda dos instantes (§29) é do `StoredSession.validate`, que o `init` abaixo roda.
            let lastSent = try r.readUInt64()
            let n = Int(try r.readUInt8())
            var skipped: [SkippedKey] = []
            for _ in 0..<n {
                let skippedRound = try r.readUInt32()
                let counter = try r.readUInt32()
                let mk = try secret(32)
                let at = try r.readUInt64()
                skipped.append(SkippedKey(round: skippedRound, counter: counter, mk: mk, registeredAt: at))
            }
            let root = SessionRoot(rk: rk, sessionID: sessionID, round: round)
            return try StoredSession(contact: contact, series: series, mode: mode, initiatedByMe: initiatedByMe,
                                     sessionID: sessionID, root: root, send: send, recv: recv,
                                     previousReceiveRound: previousReceiveRound, dk: dk, ekOwed: ekOwed,
                                     pending: pending, startPending: startPending, startOpening: startOpening,
                                     lastAccepted: lastAccepted, lastSent: lastSent, skipped: skipped)
        } catch {
            for k in secrets.indices { secrets[k].secureScrub() }
            throw error
        }
    }

    /// Byte booleano (§19.14): 0x00 ou 0x01, nada mais.
    private func flag(_ r: inout PlaintextReader) throws -> Bool {
        let b = try r.readUInt8()
        guard b == 0x00 || b == 0x01 else { throw SessionStateError.badFlag }
        return b == 0x01
    }

    /// Cadeia persistida: a direção sai da paridade da rodada (§19.16.1: par A→B, ímpar B→A).
    private func chain(round: UInt32, ck: Data, counter: UInt32, sessionID: Data) -> SessionChain {
        SessionChain(direction: round % 2 == 0 ? .aToB : .bToA, round: round, ck: ck, counter: counter, sessionID: sessionID)
    }

    /// O `dk` do passo (§19.14): 32 B → a privada do modo da sessão, como a das aberturas; o buffer temporário é zerado.
    private func stepKey(_ r: inout PlaintextReader, mode: CryptoMode) throws -> OpeningPrivateKey {
        var secret = try r.readBytes(32)
        defer { secret.secureScrub() }
        do {
            switch mode {
            case .classic: return .classic(try P256.KeyAgreement.PrivateKey(rawRepresentation: secret))
            case .compact: return .compact(try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret))
            case .quantum: return .quantum(try XWingMLKEM768X25519.PrivateKey(seedRepresentation: secret, publicKey: nil))
            }
        } catch {
            throw SessionStateError.invalidKey
        }
    }

    private func decodeForm(_ tag: UInt8) throws -> SessionForm {
        switch tag {
        case 0x01: .chain
        case 0x02: .round
        case 0x03: .opening
        default: throw SessionStateError.badForm
        }
    }

    /// A tabela (§19.18.9): as recusas da coerência INTERNA do blob — posição sem rótulo, com a mesma chave duas vezes, pares fora
    /// de ordem de `idChave`, chave fora do conjunto do modo (`positionLabels`); rótulo repetido na tabela ou posições fora da ordem
    /// do menor rótulo (`unorderedEntries`). Uma posição pode ter MENOS chaves que o conjunto: a que perdeu o material antes de uma
    /// chave nova (§19.18.4). O confronto com o chaveiro é o `startSession` (§19.18.5 ponto 4), não o decode. Devolve também os rótulos das
    /// posições DESCARTADAS (a de INÍCIO sem contato do legado, §62.3), para o `widenWindows` não as recriar.
    private func decodeTable(_ rr: PlaintextReader, keys: [CryptoMode: [Data]], legacy: Bool) throws -> (positions: [SessionLookupTable.Position], discarded: Set<Data>) {
        var r = rr
        var entries: [SessionLookupTable.Position] = []
        var discarded = Set<Data>()
        var seen = Set<Data>()
        var previous: Data?
        let count = Int(try r.readUInt32())
        for _ in 0..<count {
            let n = Int(try r.readUInt8())
            guard n > 0 else { throw SessionStateError.positionLabels }
            var labels: [SessionLookupTable.KeyedLabel] = []
            for _ in 0..<n {
                let label = try r.readBytes(8)
                let keyID = try r.readBytes(32)
                if let last = labels.last, !last.keyID.lexicographicallyPrecedes(keyID) { throw SessionStateError.positionLabels }
                guard seen.insert(label).inserted else { throw SessionStateError.unorderedEntries }
                labels.append(.init(label: label, keyID: keyID))
            }
            // canônico: posições em ordem estritamente crescente do menor rótulo (a do encode)
            let smallest = labels.map(\.label).min { $0.lexicographicallyPrecedes($1) }!
            if let p = previous, !p.lexicographicallyPrecedes(smallest) { throw SessionStateError.unorderedEntries }
            previous = smallest
            let session = try r.readBytes(16)
            let contact = try optionalUUID(&r)
            let form = try decodeForm(try r.readUInt8())
            // §62.3 (R3): na 0x07 nenhuma posição vem sem contato; no legado (§19.14) só a de INÍCIO de um grupo ainda não pareado vinha, e o
            // descarte mais abaixo a tira
            guard contact != nil || (legacy && form == .opening) else { throw SessionStateError.entryWithoutContact }
            let mode = try decodeMode(try r.readUInt8())
            let registered = Set(keys[mode] ?? [])
            guard labels.allSatisfy({ registered.contains($0.keyID) }) else { throw SessionStateError.positionLabels }
            guard let state = SessionLookupTable.EntryState(rawValue: try r.readUInt8()) else { throw SessionStateError.badFlag }
            let round = try r.readUInt32()
            let counter = try r.readUInt32()
            // §19.17.3 (emenda a §19.16.7): a entrada de INÍCIO é sempre da rodada 0; a de uma abertura ainda não usada (sessão
            // zerada) está na janela 0…`openingWindow` − 1; a que já é de uma sessão tem o contador da posição
            if form == .opening {
                let unused = session.allSatisfy { $0 == 0 }
                guard round == 0, !unused || counter < SessionDerivation.openingWindow else {
                    throw SessionStateError.openingEntryNotZero
                }
            }
            let series = try r.readUInt32()
            let at = try r.readUInt64()
            guard at <= Self.maxExactSeconds else { throw SessionStateError.timestampOutOfRange }
            // §62: a posição de INÍCIO sem contato (a abertura de um grupo não pareado, que a tabela guardava até a 0x06; só o legado chega aqui) foi lida e
            // conferida pelas mesmas regras acima, e é DESCARTADA: a busca (`SessionState.lookup`) deriva o rótulo dela, e o `widenWindows` não a recria (os rótulos vão em `discarded`)
            guard let contact else { discarded.formUnion(labels.map(\.label)); continue }
            entries.append(SessionLookupTable.Position(session: session, contact: contact, form: form, mode: mode, state: state,
                                                       round: round, counter: counter, series: series,
                                                       registeredAt: Date(timeIntervalSince1970: TimeInterval(at)), labels: labels))
        }
        guard r.isAtEnd else { throw SessionStateError.trailingData }
        return (entries, discarded)
    }

    private func decodeSeries(_ rr: PlaintextReader) throws -> [SessionLookupTable.SeriesKey: UInt32] {
        var r = rr
        var out: [SessionLookupTable.SeriesKey: UInt32] = [:]
        var previous: Data?
        let count = Int(try r.readUInt32())
        for _ in 0..<count {
            let raw = try r.readBytes(16)
            let tag = try r.readUInt8()
            let mode = try decodeMode(tag)
            var keyBytes = raw
            keyBytes.append(tag)
            // canônico: (contato ‖ modo) em ordem estritamente crescente de bytes (a do encode); repetição é fora de ordem
            if let p = previous, !p.lexicographicallyPrecedes(keyBytes) { throw SessionStateError.unorderedEntries }
            previous = keyBytes
            let contact = raw.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
            out[SessionLookupTable.SeriesKey(contact: contact, mode: mode)] = try r.readUInt32()
        }
        guard r.isAtEnd else { throw SessionStateError.trailingData }
        return out
    }
}
