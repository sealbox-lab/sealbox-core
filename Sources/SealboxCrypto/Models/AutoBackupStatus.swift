import Foundation

/// Ponto-chave de estado que dispara o backup automático (§12). O observador agrupa rajadas
/// por debounce e re-cifra o ÚLTIMO estado.
public enum BackupTrigger: Sendable, Equatable {
    case contactChanged       // adicionar/modificar/remover contato
    case localVaultChanged    // criar/deletar/renomear chave local (§12.5)
    case sharedKeyChanged     // criar/deletar/renomear/importar chave compartilhada (§12.6; api 4167e99)
    case draftChanged         // salvar/deletar draft (§12.7; api 5b75c6d — o campo (e) está no pacote)
    case ownKeysRotated       // rotação das chaves próprias (§11)
    case identityRenamed      // renomear a identidade (§54.2): o pacote leva o nome; sem imediato (não apaga nada)
    case autoBackupToggled    // ligou/desligou o automático (11/07): ligado → o estado ATUAL sobe
                              // já (sem isto o status ficava .disabled até a PRÓXIMA mudança e a
                              // settings dizia "Desligado" recém-ligada); desligado → normaliza o
                              // lastStatus pra .disabled (um flush atrasado não deixa .keyInvalidated
                              // assombrar um desligamento explícito/wipe)
}

extension Notification.Name {
    /// O `lastStatus` do backup automático MUDOU (11/07): a settings observa — sem isto o
    /// "Atualizando…" congelava na tela (o estado convergia por baixo e ninguém re-renderizava).
    public static let sealboxAutoBackupStatusDidChange =
        Notification.Name("sealbox.autoBackupStatusDidChange")
    /// TASK-117 (§8.1, achado 3): o automático assentou a chance de algum rascunho que apodreceu — a home pede a manutenção (a retirada espera por isto).
    public static let sealboxAutoBackupRottenSettled =
        Notification.Name("sealbox.autoBackupRottenSettled")
}

public enum ICloudUnavailableReason: Sendable, Equatable {
    case noAccount
    case disabled
    case outOfSpace
    case temporarilyUnavailable   // §56 (R12): falha passageira (rede, serviço, limite, conta temporária) — NÃO é "desligado"
}

/// Estado do backup automático (pra UI). `.iCloudUnavailable` é o que o rótulo da row "Backup" dos Ajustes e a linha Status da tela do backup mostram;
/// a linha, sem conta, sem espaço ou com o iCloud indisponível, manda para o backup manual. Não há aviso fora do app (Q5 da §54.15: não se faz).
public enum AutoBackupStatus: Sendable, Equatable {
    case disabled                                             // o USUÁRIO desligou (K não cacheada por escolha)
    case synced(at: Date)                                     // último estado refletido no iCloud
    case pending                                              // mudança dentro da janela de debounce
    case iCloudUnavailable(reason: ICloudUnavailableReason)   // sem conta/espaço/desligado/falha passageira → sugerir manual
    case exportFailed                                         // o export falhou duas vezes seguidas por algo que não é
                                                              // a K (ela está viva): a 1ª falha tenta de novo sozinha
                                                              // depois da janela; na 2ª, a UI diz que não salvou (§12
                                                              // nunca-em-silêncio; auditoria de 26/09). Só o resultado de
                                                              // rede zera a contagem (§52.3).
    case exceedsRestoreLimit                                  // TASK-131: o pacote passou do teto do restore (`BackupPackage.maxBytes`); a causa não se
                                                              // resolve sozinha — o automático não reagenda por tempo, não conta como falha local e
                                                              // só apagar rascunho muda o resultado (o apagar dispara o envio, e um envio que couber
                                                              // tira o estado). A UI diz a causa (os rascunhos) e o que fazer
    case keyInvalidated                                       // a K cacheada MORREU sozinha (ex.: biometria trocada
                                                              // invalida o item) — ≠ escolha do usuário; a UI pede
                                                              // "re-habilite com a frase" (5bae889; §12 nunca-em-silêncio)
    case deletePending                                        // §27.3: o desligar pediu o apagar da cópia no iCloud e ele
                                                              // não confirmou; repete a cada abertura e volta ao app
    case resealPending                                        // §27.2: um apagamento pediu o re-selo na hora, e o envio
                                                              // começado depois dele ainda não confirmou
    case anotherDeviceBackup                                  // §52: há um backup no iCloud que este aparelho não reconhece como seu, sem dizer
                                                              // de quem (o serviço não distingue outro aparelho, a identidade de antes, o livro
                                                              // incompleto e a mesma identidade restaurada); nada subiu e o automático segura os envios até o "Substituir"
    case disabledKeepingOtherBackup                           // AT26-01: o desligar encerrou neste aparelho, mas o registro no iCloud não foi reconhecido (.notOurs) e permaneceu lá
}
