import Foundation

/// Os papéis da revelação do código curto (TASK-76, 76.3.0 f e 76.3.1): o INICIADOR (dono do convite que o outro respondeu) revela primeiro; o RESPONDEDOR só revela depois de aceitar a
/// abertura do iniciador. O papel não muda a SAS (o XOR é comutativo): decide só a ORDEM das revelações. É público (sem SPI): o `.withRole` do `PairingCodeAvailability` o carrega até a tela (emenda v2.17, TASK-127), que só mostra as 7 palavras ao respondedor depois de ele enviar a própria confirmação.
public enum PairingRole: Sendable, Equatable {
    case initiator
    case responder
}

/// O que um `bindAndReveal` entrega: os dois ids da revelação e o `R` e o `nonce` do segredo do grupo. O `bindAndReveal` os atribui direto de `record.secret.r` e `.nonce`; quem faz a cópia é o getter do `PairingSecret` (`Data(scrubbableCopyOf:)`, buffer próprio), então o `scrub()` de quem recebe zera a cópia local e não toca o segredo do grupo, e é o que ele faz depois de montar o texto.
@_spi(SealboxInternal) public struct PairingRevealMaterial: Sendable {
    @_spi(SealboxInternal) public let myInviteID: Data
    @_spi(SealboxInternal) public let peerInviteID: Data
    @_spi(SealboxInternal) public var r: Data
    @_spi(SealboxInternal) public var nonce: Data

    @_spi(SealboxInternal) public mutating func scrub() {
        r.secureScrub()
        nonce.secureScrub()
    }
}

/// O que o MEU estado diz do pareamento com um contato (76.3.0 f, 76.3.4, 76.4.7), lido sob o lock: quem decide a forma do código por texto é o meu estado, nunca a mensagem.
@_spi(SealboxInternal) public enum PairingStanding: Sendable, Equatable {
    /// Há papel e vínculo (ou o iniciador que ainda não revelou): a SAS só existe com o `R` do outro (`sas == nil` antes dele). O `role` sai da regra única do `usedInviteID` (`role(of:)`); o cruzado (`.crossed`) não tem papel.
    case roleful(myInviteID: Data, peerInviteID: Data, sas: Data?, role: PairingRole)
    /// Nenhum grupo meu pareado com o contato por resposta (o cruzado puro, ou pareado por outro caminho, sem papel): sem SAS; vale o texto de corpo constante.
    case crossed
    /// O registro já foi fechado (verificado, ou «não batem»).
    case closed
    /// Nenhuma forma vale (as 26 palavras): o convite do outro é o `0x03`, não há o grupo, ou o respondedor não tem a cópia. Leva a razão.
    case unavailable(PairingCodeError)
}

/// O veredito do corpo de uma confirmação por texto contra o meu estado (76.4.4, depois do `kind` e do `expecting`).
@_spi(SealboxInternal) public enum PairingCodeVerdict: Sendable, Equatable {
    case match, mismatch, otherPairing, notReady, alreadyDone
}

extension PairingStanding {
    /// A ordem de 76.4.4: registro fechado ⇒ `alreadyDone`; sem forma que valha ⇒ `otherPairing`; sem o `R` do outro ⇒ `notReady`; os ids do remetente e do destinatário da mensagem
    /// são os do MEU registro (senão `otherPairing`, B13); só então a SAS (`match` / `mismatch`). No cruzado vale só o corpo constante (76.4.7); o corpo com ids num contato cruzado,
    /// e o constante num contato com papel, dão `otherPairing`. Toda comparação é de tempo constante.
    @_spi(SealboxInternal) public func judge(_ body: Data) -> PairingCodeVerdict {
        switch self {
        case .closed:
            return .alreadyDone
        case .unavailable:
            return .otherPairing
        case .crossed:
            return isConstantTimeEqual(body, PairingCodeBody.crossed()) ? .match : .otherPairing
        case .roleful(let myInviteID, let peerInviteID, let sas, _):
            guard let sas else { return .notReady }
            // o remetente da mensagem é o OUTRO: o `meuInviteID` dele é o meu `peerInviteID`, e o `idDoOutro` dele é o meu id
            guard let parts = PairingCodeBody.parts(body), isConstantTimeEqual(parts.sender, peerInviteID),
                  isConstantTimeEqual(parts.receiver, myInviteID) else { return .otherPairing }
            return isConstantTimeEqual(parts.sas, sas) ? .match : .mismatch
        }
    }
}

extension SessionState {
    /// O papel de um grupo pela ÚNICA regra (76.3.0 f): `usedInviteID` zeros ⇒ iniciador (o convite não respondeu a nenhum outro); senão o grupo nasceu como a resposta a um convite do outro ⇒ respondedor. O `resolveRole` e o `pairingStanding` leem o papel só daqui; nada o grava (o formato `0x08` não muda).
    private static func role(of group: IssuedInviteGroup) -> PairingRole {
        group.usedInviteID == Invite.noUsedInviteID ? .initiator : .responder
    }

    /// O papel de um grupo PAREADO (76.3.0 f, f′, f″), e o vínculo a gravar se este for o 1º `makeReveal` do iniciador. Com vínculo o papel sai SÓ do grupo (`usedInviteID` zeros ⇒
    /// iniciador): o bundle regravado por um re-pareamento não o muda. Sem vínculo, o bundle gravado do contato (`peerInvite`, lido só aqui) confere os requisitos: o iniciador exige
    /// o convite `0x04` do outro respondendo ao dele; o respondedor sem a cópia não tem papel. Sem registro (legado `0x03`, ou fechado) ⇒ `peerHasNoCommitment` ou `alreadyBound`.
    private func resolveRole(_ group: IssuedInviteGroup, contact: UUID, peerInvite: (UUID) throws -> Invite?) throws -> (role: PairingRole, newBond: PairingBond?) {
        guard let record = group.pairing else {
            let legacy = try peerInvite(contact)?.commitment == nil
            throw legacy ? PairingCodeError.peerHasNoCommitment : PairingCodeError.alreadyBound
        }
        if record.bound != nil {
            return (Self.role(of: group), nil)
        }
        let stored = try peerInvite(contact)
        guard group.usedInviteID == Invite.noUsedInviteID else {   // respondedor sem a cópia (f″)
            throw stored?.commitment == nil ? PairingCodeError.peerHasNoCommitment : PairingCodeError.revealBeforeInvite
        }
        guard let invite = stored, let commitment = invite.commitment else { throw PairingCodeError.peerHasNoCommitment }
        guard invite.usedInviteID == group.id else { throw PairingCodeError.noRole }
        return (.initiator, PairingBond(peerInviteID: invite.id, peerCommitment: commitment, contact: contact))
    }

    /// A revelação do MEU lado (76.3.1, 76.7): sem `pairGroup` — o grupo já tem de estar pareado com o contato (`notPaired` ANTES de qualquer papel, 76.3.6; pareado com OUTRO ⇒
    /// `alreadyBound`). O iniciador grava o vínculo na 1ª chamada (a cópia do convite do outro, congelada) e devolve o segredo; o respondedor exige o `R` do outro (`revealNotYet`).
    /// ATÔMICO: toda recusa vem antes de qualquer mutação, e a segunda chamada devolve os MESMOS `(R, nonce)` sem regravar o vínculo.
    @_spi(SealboxInternal) public mutating func bindAndReveal(groupID: Data, answering contact: UUID, peerInvite: (UUID) throws -> Invite?) throws -> PairingRevealMaterial {
        guard let g = groups.firstIndex(where: { $0.id == groupID }) else { throw PairingCodeError.groupNotFound }
        guard let paired = groups[g].pairedContact else { throw PairingCodeError.notPaired }
        guard paired == contact else { throw PairingCodeError.alreadyBound }
        let (role, newBond) = try resolveRole(groups[g], contact: contact, peerInvite: peerInvite)
        if role == .responder, groups[g].pairing?.peerR == nil { throw PairingCodeError.revealNotYet }
        if let newBond { groups[g].pairing?.bound = newBond }
        guard let record = groups[g].pairing, let bound = record.bound else { throw PairingCodeError.alreadyBound }   // inatingível: o papel acima já exigiu o registro e o vínculo
        return PairingRevealMaterial(myInviteID: groups[g].id, peerInviteID: bound.peerInviteID, r: record.secret.r, nonce: record.secret.nonce)
    }

    /// A abertura do OUTRO (76.7): acha o grupo pelo `idDoOutro` (`groupNotFound`), exige o par (`notPaired`) e o vínculo (`revealNotYet` no iniciador que não revelou; o respondedor sem a
    /// cópia já deu `peerHasNoCommitment`/`revealBeforeInvite`), confere o id contra a CÓPIA (`alreadyBound`) e a abertura contra o compromisso da cópia, injetada (`commitmentMismatch`), e só
    /// então grava o `peerR`. O mesmo `peerR` de novo é idempotente; outro ⇒ `alreadyBound`. Devolve a SAS (9 B). Nunca lê o bundle fora do `peerInvite` do papel.
    @_spi(SealboxInternal) public mutating func acceptPeerReveal(_ reveal: PairingReveal, peerInvite: (UUID) throws -> Invite?,
                                                                 opens: (PairingBond) throws -> Bool) throws -> Data {
        guard let g = groups.firstIndex(where: { $0.id == reveal.idDoOutro }) else { throw PairingCodeError.groupNotFound }
        guard let contact = groups[g].pairedContact else { throw PairingCodeError.notPaired }
        _ = try resolveRole(groups[g], contact: contact, peerInvite: peerInvite)
        guard let record = groups[g].pairing, let bound = record.bound else { throw PairingCodeError.revealNotYet }
        guard isConstantTimeEqual(reveal.meuInviteID, bound.peerInviteID) else { throw PairingCodeError.alreadyBound }
        var mine = record.secret.r
        defer { mine.secureScrub() }
        if let known = record.peerR {
            guard isConstantTimeEqual(known, reveal.r) else { throw PairingCodeError.alreadyBound }
            return try PairingSAS.code(mine, known)
        }
        guard try opens(bound) else { throw PairingCodeError.commitmentMismatch }
        let sas = try PairingSAS.code(mine, reveal.r)
        groups[g].pairing?.peerR = reveal.r
        return sas
    }

    /// O meu estado diante de um contato, sob o lock (76.3.0 f, 76.3.4): só leitura. `peerInvite` (o convite do bundle gravado dele) é lido só quando não há vínculo.
    @_spi(SealboxInternal) public func pairingStanding(contact: UUID, peerInvite: (UUID) throws -> Invite?) throws -> PairingStanding {
        let group = groups.first { $0.pairedContact == contact }
        if let group, let record = group.pairing, let bound = record.bound {
            var sas: Data?
            if let peerR = record.peerR {
                var mine = record.secret.r
                defer { mine.secureScrub() }
                sas = try PairingSAS.code(mine, peerR)
            }
            return .roleful(myInviteID: group.id, peerInviteID: bound.peerInviteID, sas: sas, role: Self.role(of: group))
        }
        let stored = try peerInvite(contact)
        guard let invite = stored, invite.commitment != nil else { return .unavailable(.peerHasNoCommitment) }
        guard let group else {
            return invite.usedInviteID == Invite.noUsedInviteID ? .crossed : .unavailable(.groupNotFound)
        }
        guard group.pairing != nil else { return .closed }
        guard group.usedInviteID == Invite.noUsedInviteID else { return .unavailable(.revealBeforeInvite) }
        return invite.usedInviteID == group.id ? .roleful(myInviteID: group.id, peerInviteID: invite.id, sas: nil, role: Self.role(of: group)) : .crossed
    }

    /// O convite do contato que eu posso responder agora (TASK-76 «uma contagem», §4.1), ou `nil`: só leitura, sob o lock, sem tocar o `pairingStanding`. O convite gravado dele (`peerInvite`) precisa ter
    /// compromisso (`0x04`), nenhuma resposta (`usedInviteID` zerado), validade à frente do MEU relógio (`notAfter > now`: o grupo dele sai pelo relógio dele, B15) e não ser o que o meu grupo pareado com
    /// ele já respondeu — nem o `bound.peerInviteID` (a cópia do vínculo) nem o `usedInviteID` do grupo (o registro fechado perde o vínculo, mas o grupo segue citando o convite respondido). Os ids são
    /// públicos (viajam em claro): sem segredo a zerar.
    @_spi(SealboxInternal) public func answerablePeerInvite(contact: UUID, peerInvite: (UUID) throws -> Invite?, now: Date) throws -> Data? {
        let nowS = UInt64(max(0, now.timeIntervalSince1970))
        guard let invite = try peerInvite(contact), invite.commitment != nil,
              invite.usedInviteID == Invite.noUsedInviteID, invite.notAfter > nowS else { return nil }
        if let group = groups.first(where: { $0.pairedContact == contact }) {
            if invite.id == group.usedInviteID { return nil }
            if let bound = group.pairing?.bound, invite.id == bound.peerInviteID { return nil }
        }
        return invite.id
    }
}

#if DEBUG
/// O erro DEBUG do gancho `plantPeerReveal`. Nenhum caso carrega o `R`.
@_spi(SealboxInternal) public enum PlantPeerRevealError: Error, Equatable {
    case invalidReveal        // o `R` não tem 9 B, ou tem um dos 2 bits altos ligados (a invariante I-c do registro, 76.6.1)
    case noStandingPairing    // nenhum grupo pareado com o contato tem registro com vínculo (desconhecido, cruzado, legado ou já fechado)
}

/// O gancho de TESTE do E7 do texto no aparelho (TASK-76, G-76-telas), só em DEBUG: troca o `R` do outro no registro em pé do contato, para a SAS deste lado deixar de ser a do outro e o texto que ele sela dar `.mismatch`
/// (o mesmo plantio que os testes do kit fazem com `@testable`, que o runner do aparelho não tem). Valida antes de gravar e não grava nada se recusa: o `R` com a forma da invariante I-c, e um registro com vínculo (I-a: `peerR` só existe com vínculo).
extension SessionState {
    @_spi(SealboxInternal) public mutating func plantPeerReveal(_ r: Data, forContact contact: UUID) throws {
        guard r.count == PairingSecret.rLength, r[r.startIndex] & 0xC0 == 0 else { throw PlantPeerRevealError.invalidReveal }
        guard let g = groups.firstIndex(where: { $0.pairedContact == contact && $0.pairing?.bound != nil }) else { throw PlantPeerRevealError.noStandingPairing }
        groups[g].pairing?.peerR = r
    }
}
#endif
