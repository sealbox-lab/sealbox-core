import Foundation

/// As recusas tipadas da revelação e do código curto (TASK-76, spec v2.11, 76.3.6, 76.7, 76.9): cada uma é um estado do MEU registro, nunca um palpite — falha fechada, e nada é
/// gravado quando uma delas sobe. A ordem em que o `bindAndReveal` e o `acceptPeerReveal` as conferem é a da 76.3.6: o grupo (`groupNotFound`), `notPaired` ANTES de qualquer
/// papel, depois o papel e o vínculo.
public enum PairingCodeError: Error, Equatable, Sendable {
    /// O grupo do convite não existe (venceu, saiu, o restauro não o traz: B11).
    case groupNotFound
    /// O grupo existe e ainda não está pareado com o contato (o iniciador, antes de importar a resposta; o cruzado puro): a revelação exige o par, e nunca chama o `pairGroup`.
    case notPaired
    /// O grupo pareado com o contato não tem papel (pareou por outro caminho, o cruzado: 76.3.4) — sem código curto, as 26 palavras ou o texto de corpo constante.
    case noRole
    /// O convite do outro é o `0x03` legado, sem compromisso (ou o grupo não tem registro): sem código curto, as 26 palavras (T5, B19).
    case peerHasNoCommitment
    /// O respondedor cujo grupo de resposta, já pareado, não tem a cópia do convite respondido (76.3.0 f″).
    case revealBeforeInvite
    /// A revelação ainda não pode sair ou ser aceita: o iniciador que não revelou, ou o respondedor que ainda não aceitou a abertura do outro (B31, B32).
    case revealNotYet
    /// O vínculo é de outro convite ou de outro contato (`bound` é escrito uma vez só), ou o `peerR` já gravado é outro, ou o registro já foi fechado (B2, B8, B9, B15).
    case alreadyBound
    /// A abertura do outro não confere com a CÓPIA do compromisso do vínculo (B10): nada é gravado.
    case commitmentMismatch
}
