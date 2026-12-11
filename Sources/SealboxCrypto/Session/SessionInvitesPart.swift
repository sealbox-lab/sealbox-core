import Foundation

/// A parte dos convites do estado de sessão (§62.5): os grupos NÃO pareados — o que o Meu QR emite e grava, sem depender das sessões — e,
/// ao lado, os bytes da parte das sessões do arquivo, guardados SEM decodificar para o `saveInvites` regravá-los iguais. Assim as sessões
/// ilegíveis (a marca de recomeço, uma regra que o decode recusa) não impedem emitir um convite, e a gravação dele não toca nas sessões.
///
/// Os bytes das sessões têm segredo (as raízes e as cadeias, LEV4 §1.1): vivem numa CÓPIA com buffer próprio (a do `PlaintextReader.readToEnd`, como o `Data(scrubbableCopyOf:)`,
/// nunca fatia do plaintext, que o `secureScrub` do store zeraria) e só saem do tipo pelo encode do `SessionStateCodec`, para o
/// `saveInvites`. Quem tem a parte a zera com o `scrub()`.
@_spi(SealboxInternal) public struct SessionInvitesPart: Sendable {
    /// Os convites ainda não pareados, na ordem em que entraram. Só mudam pelos métodos desta parte.
    private(set) var groups: [IssuedInviteGroup]
    /// A parte das sessões como lida do arquivo: as cinco seções da 2ª parte da `0x07`, sem o `LP` dela. Com segredo.
    private(set) var sessionBytes: Data
    /// Os convites mudaram desde a leitura (um `addInvite`, ou um `expire` que baixou um `notAfter` ou tirou um vencido): é o que decide
    /// se o `withInvites` grava. Nasce desligada.
    @_spi(SealboxInternal) public private(set) var dirty = false

    /// Sem arquivo: nenhum convite e a parte das sessões do estado vazio.
    @_spi(SealboxInternal) public init() {
        self.init(groups: [], sessionBytes: SessionStateCodec().sessionsBytes(of: SessionState()))
    }

    /// Só o codec monta a parte lida: os convites decodificados e os bytes das sessões já copiados.
    init(groups: [IssuedInviteGroup], sessionBytes: Data) {
        self.groups = groups
        self.sessionBytes = sessionBytes
    }

    /// Grava um convite emitido (§19.13): o grupo, sem posição e sem o `collides` — a tabela é das sessões, e o grupo não pareado não vive
    /// nela (62.4). O grupo é construído como o `SessionState.addInvite` o faz. O `dirty` liga DEPOIS do `try` que o monta: se ele
    /// lança, nada mudou.
    @_spi(SealboxInternal) public mutating func addInvite(_ prepared: PreparedInvite) throws {
        try addInvite(id: prepared.invite.id, notAfter: prepared.invite.notAfter, usedInviteID: prepared.invite.usedInviteID,
                      openings: prepared.openings, secret: prepared.pairingSecret, package: prepared.package)
    }

    /// O corpo do `addInvite`, com as aberturas e o provedor do buffer injetáveis (TASK-76, SC-13 (e)): o grupo é construído numa variável, ANTES da cópia do segredo
    /// (o `init` valida e pode lançar: `badIDLength`, `duplicateOpening`), e a cópia nasce depois do último `throw`, logo antes do `append` — a que nascesse no
    /// argumento do `init` seria solta sem zerar. O grupo recebe uma CÓPIA própria: o `scrubSecret` do preparado não zera o dele, e o dele não depende do preparado.
    mutating func addInvite(id: Data, notAfter: UInt64, usedInviteID: Data, openings: [PendingOpening], secret: PairingSecret? = nil,
                            package: SessionState.IssuedPackage? = nil,
                            buffers: PlaintextReader.Buffers = PlaintextReader.heap) throws {
        var group = try IssuedInviteGroup(unpairedID: id, notAfter: notAfter, usedInviteID: usedInviteID, openings: openings, package: package)
        if let secret { group.pairing = PairingRecord(secret: secret.copied(from: buffers)) }
        groups.append(group)
        dirty = true
    }

    /// A validade dos convites (§19.14, §29), a mesma regra do `SessionState.expire`: o grampo e o vencido sai. Liga o `dirty` quando os
    /// grupos saem DIFERENTES dos de antes — o que pega o vencido que sai e o grampo que baixa o `notAfter` sem tirar grupo: sem o
    /// segundo, o convite emitido com o relógio adiantado se refaria na memória a cada passada, sem gravar, e não venceria.
    @_spi(SealboxInternal) public mutating func expire(now: Date) {
        let before = expirySignature
        groups.expireInvites(now: UInt64(max(0, now.timeIntervalSince1970)))
        if expirySignature != before { dirty = true }
    }

    /// O que o `expireInvites` altera, SEM segredo: o `id` e o `notAfter` de cada grupo, na ordem (o `id` é `let`; o `notAfter` só baixa pelo grampo; a remoção tira o
    /// grupo). O snapshot é uma assinatura, e não uma cópia do array: a cópia dividiria o buffer do segredo do registro, e o `dropGroups` zeraria uma cópia e deixaria o
    /// original no snapshot (TASK-76, 76.6.5, portador 3b).
    private var expirySignature: [InviteExpiry] { groups.map { InviteExpiry(id: $0.id, notAfter: $0.notAfter) } }

    private struct InviteExpiry: Equatable {
        let id: Data
        let notAfter: UInt64
    }

    /// O token do convite sem o registro (§62.6): confere as chaves KEM do bundle contra as vivas do chaveiro (`emissionKeyNotLive` se uma não
    /// está) e NÃO registra nada — a tabela é das sessões, e elas estão ilegíveis. A parte não muda (nem os grupos, nem os bytes das sessões).
    @_spi(SealboxInternal) public func inviteToken(meuBundle: KeyBundle, chavesVivas vivas: [ChaveViva]) throws -> ChavesDoConvite {
        _ = try SessionState.chavesKEMVivas(meuBundle: meuBundle, chavesVivas: vivas)
        return ChavesDoConvite(bundle: meuBundle)
    }

    /// O estado novo do recomeço (§62.7): os convites e nada mais. O `SessionState.init(groups:sessions:table:)` e o `IssuedInviteGroup`
    /// são internos ao módulo, e o KitCore nunca vê um grupo.
    @_spi(SealboxInternal) public func restartedState() -> SessionState {
        SessionState(groups: groups, sessions: [], table: SessionLookupTable())
    }

    /// Zera os bytes das sessões in-place e solta os grupos, com o segredo do registro de pareamento zerado pelo `dropGroups` (as privadas são tipos do
    /// CryptoKit: aqui só se soltam, como no `SessionState.scrub`).
    @_spi(SealboxInternal) public mutating func scrub() {
        sessionBytes.secureScrub()
        groups.dropGroups(where: { _ in true })
    }
}
