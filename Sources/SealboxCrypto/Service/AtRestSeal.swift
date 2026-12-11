import Foundation
import Security

/// §37.2 — o selo de UMA rodada: os textos cifrados e o que abre a chave da rodada — o embrulho pela SUK, ou a conta do item próprio
/// do Keychain (`atrest.<id>`). Nenhum segredo em claro: a chave da rodada nunca fica aqui. O dono e o campo de cada texto andam em
/// claro (são dos conjuntos fixos, sem segredo) e entram na AAD do AES-GCM, então trocá-los, ou trocar os cifrados de lugar, não abre.
/// Só o `Sealbox.sealAtRest` o produz e só o `openAtRest` o abre; o app o guarda e o devolve, sem olhar dentro.
public struct AtRestSeal: Sendable {
    /// Onde a chave da rodada está: embrulhada pela SUK do cache (o caso comum), ou no item próprio (a SUK fria).
    enum Key: Sendable {
        case wrapped(Data)
        case item(account: String)
    }

    struct Entry: Sendable {
        let owner: String
        let field: String
        let sealed: Data   // AES-GCM combined: nonce ‖ cifrado ‖ tag
    }

    let key: Key
    let entries: [Entry]

    /// Verdadeiro quando a chave da rodada está no item próprio (`Key.item`, a SUK estava fria ao selar); falso quando está embrulhada
    /// pela SUK (`Key.wrapped`). O guardião do app escolhe por ele a ordem do abrir (§37.3, a tabela do abrir): o selo de item abre pela
    /// marca do funil, sem o `unlockSession()` quando não há dado protegido; o embrulhado abre depois de o `unlock` aquecer a SUK.
    @_spi(SealboxInternal) public var opensWithItem: Bool {
        if case .item = key { return true }
        return false
    }
}

/// Por que o `sealAtRest`/`openAtRest` lançou — a §37.4 decide o destino de cada um (o app age pelo caso).
public enum AtRestError: Error, Equatable {
    /// O Face ID cancelado, a biometria bloqueada ou o Keychain sem poder interagir agora: nada foi perdido, o selo fica e a próxima
    /// tentativa abre. Os três status são os que o Keychain documenta para isso; o que o aparelho devolve em cada caso é a medição
    /// da §37.2 (não verificada aqui).
    case interrupted(OSStatus)
    /// Abrir pela SUK sem a SUK no cache (o `didEnterBackground` esfriou-a no meio): o selo fica, e o trancar roda de novo.
    case coldCache
    /// O selo não confere: o embrulho ou os cifrados não abrem (adulterados, SUK trocada), o item sumiu ou não é uma chave.
    case notMatching
    /// Dono ou campo fora dos conjuntos fixos da §37.2.
    case invalidLabel
    /// Qualquer outro status do Keychain (o item próprio recusado ao criar, o apagar que falhou).
    case keychainFailed(OSStatus)

    init(keychainStatus status: OSStatus) {
        switch status {
        case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed: self = .interrupted(status)
        default: self = .keychainFailed(status)
        }
    }
}
