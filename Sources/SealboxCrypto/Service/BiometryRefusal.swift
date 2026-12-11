import Foundation

/// TASK-146 U2 (`spec-t146-face-id-bloqueado.md` §11.3) — o classificador único da recusa da biometria, que o portão, a parede e as telas do app chamam:
/// a pessoa (ou o sistema) cancelou (`PersonCancellation.matches`, TASK-116 U9), o sistema bloqueou o Face ID (`BiometryLockout.matches`), ou outro erro.
/// É o ÚNICO lugar da ordem entre os dois reconhecedores: o cancelamento vem primeiro (fica mudo, TASK-116). Os conversores do núcleo
/// (`Sealbox.swift`) e o `MessageCipher.open` (TASK-146, a causa 2, 24/11: por ele o reconhecedor mora no `SealboxCrypto`) repassam como veio todo erro
/// que não é `.other`.
public enum BiometryRefusal: Equatable, Sendable {
    case cancelled, lockedOut, other

    public static func classify(_ error: any Error) -> BiometryRefusal {
        // D5 (§11.4, linha D5): se a medida (c) der `errSecUserCanceled` no bloqueio, estas duas linhas trocam de ordem; nenhuma tela muda.
        if PersonCancellation.matches(error) { return .cancelled }
        if BiometryLockout.matches(error) { return .lockedOut }
        return .other
    }

    /// TASK-146 (a lacuna 2; o alarme falso): a leitura sob a chave da sessão que, falhando, vale `nil` — o `try?` de antes —, salvo a recusa da
    /// biometria (cancelada, bloqueada), que sobe como veio. O `nil` dela virava «sem remetente», `unknownSender` ou o alarme de convite trocado.
    /// Mora aqui (antes `SessionService`, `private`) para o núcleo e o `KeyRotation` usarem o mesmo ponto, ao lado do descarte nomeado.
    @_spi(SealboxInternal) public static func readOrNil<T>(_ read: () throws -> T) throws -> T? {
        do { return try read() }
        catch let refusal where classify(refusal) != .other { throw refusal }
        catch { return nil }
    }

    /// Por que uma leitura fora do lock descarta a recusa de propósito (TASK-146, o alarme falso): um caso por motivo, lido no chamador.
    @_spi(SealboxInternal) public enum DiscardReason: Sendable {
        case underLock                 // só roda sob o lock do App Group, por quem a chama: ali a chave fria não chega ao Keychain
        case warmedJustBefore          // a guarda ou a leitura logo antes aquece a chave, sem pedido de Face ID no meio
        case restoreAlreadyDone        // repassar faria a restauração já concluída aparecer como falha
        case messageAlreadyOpened      // repassar faria falhar a mensagem já aberta e autenticada
        case nonThrowingPublicAPI      // a API pública não lança; o funil do app só a chama com a chave aberta
    }

    /// O `try?` de antes, com o motivo no nome e no parâmetro: todo erro vale `nil`, a recusa da biometria inclusive. A regra
    /// `swallowedSessionReadTryViolations` proíbe o `try?` cru nessas leituras fora do lock: todo descarte da recusa passa por aqui.
    @_spi(SealboxInternal) @discardableResult
    public static func readDiscardingRefusal<T>(_ reason: DiscardReason, _ read: () throws -> T) -> T? {
        try? read()
    }
}
