import Foundation

/// Guarda as chaves da identidade e devolve **handles** de operação — nunca o material bruto.
///
/// CORE (Fase 1, ISP): o dublê `InMemoryKeyStore` (bloco 8) conforma **só** este protocolo —
/// o compilador o barra de "fingir" as operações de hardware (`QuantumHardwareKeyStore`, Fase 3)
/// ou a rotação (`RotatableKeyStore`, Fase 4), que só o `KeychainEnclaveKeyStore` real conforma
/// incrementalmente. Segurança por tipo, mesma régua do "Enclave não-exportável".
@_spi(SealboxInternal) public protocol KeyStore {
    /// Gera 1 identidade-raiz composite (SEMPRE software) + as chaves de operação (5 Software /
    /// 6 Hardware, +`kemQuantumHW`); a raiz certifica todas (§5.5).
    func generateIdentity(name: String, hardwareMode: HardwareMode) throws -> KeyBundle

    /// A descriptografia HPKE (recipient-side) por modo: lê a KEM privada e abre com ela, na mesma chamada (TASK-134). LANÇA o que acontece
    /// até a chave estar pronta (resolver a conta, ler o item — é aqui que o Keychain pede o rosto —, reconstruir a chave); devolve
    /// `.failure` para o que o `open` do HPKE lança, e `.success` quando abre. `context`: o passe do ato que já abriu a SUK (TASK-136,
    /// `Sealbox.unlockSessionAndDecrypt`; a leitura da privada sob ele não pede outro rosto) ou o ausente, o de sempre. O passe só
    /// atravessa a chamada: não se copia nem se guarda.
    func hpkeOpen(forMode mode: CryptoMode, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error>

    /// Handle da assinatura de MENSAGEM por modo (Ed25519 ou ML-DSA-65 de operação).
    func messageSigningOperations(forMode mode: CryptoMode) throws -> Signing

    /// Handle da identidade-raiz composite — assina certificados (raro: pareamento/rotação).
    func identityCertifier(context: borrowing AuthGrant) throws -> CompositeSigning

    /// Certificado vigente da raiz sobre as chaves de operação (viaja no bundle/QR — §5.5/§8).
    func operationCertificate() throws -> Data

    /// Material exportável para backup (raiz SEMPRE + operação exportável). Chaves Enclave não exportam.
    func exportableForBackup(context: borrowing AuthGrant) throws -> ExportableKeyMaterial
}

/// Extensão ROTAÇÃO (F4.4b, §11) — ROTATE-ONLY (dropKey ADIADO, decisão 262b7fe). O `MessageCipher` e o `SessionCipher` a pedem por
/// `as?` e, sem ela (o dublê core), seguem na chave corrente; só o serviço de rotação (`KeyRotation`) depende dela. O store guarda
/// MATERIAL e épocas; a POLÍTICA de exclusão (timer 30d + trava + `rotatedAt` durável no grafo)
/// é do serviço.
@_spi(SealboxInternal) public protocol RotatableKeyStore: KeyStore {
    /// O `certEpoch` VIGENTE (do bundle persistido) — a fonte do "+1" da rotação e da comparação
    /// do attach implícito (F4.4d). Barato (não toca segredo).
    func currentCertEpoch() throws -> UInt32
    /// O bundle VIGENTE (público) — p/ exportar key-update/QR e propagar o pós-restore (F4.6/F6).
    func currentBundle() throws -> KeyBundle
    /// Re-persiste o bundle com nome novo, MESMO cert (8.1 — o nome está fora do CertPayload §5.5).
    func renameIdentity(to name: String) throws
    /// O caminho de PRODUÇÃO da geração (item nomeado F5.2→F5.3): o `notAfter` é derivado NO
    /// MOMENTO da geração (a fachada passa clock()+validade) — o init-fixado do store fica para
    /// os dublês/testes determinísticos (app bootado e abandonado meses antes do onboarding não
    /// pode nascer com validade encurtada).
    func generateIdentity(name: String, hardwareMode: HardwareMode, notAfter: UInt64) throws -> KeyBundle
    /// RESTORE (§12/F4.6): persiste o material importado, REGENERA as chaves SEP (P-256 sempre;
    /// +kemQuantumHW/signQuantum no `.hardware`) e re-certifica com **certEpoch + 1 mais a folga de 2^16** (correção 2,
    /// 2fa84ff: as opKeys mudaram — o mesmo epoch dispararia o conflito N20c; subir é a "rotação
    /// legítima por restore" da §11; a folga, §38.2: o contato já conhece épocas além do backup).
    /// Remonta o índice de rotação + as retidas importadas. `restoringData` grava os dados do restore (contatos,
    /// cofre, compartilhadas, rascunhos, âncoras) DENTRO do commit, depois da limpeza e antes do bundle (§38.1): o bundle, o
    /// marco de commit, é a última gravação, e uma falha em qualquer passo não deixa identidade.
    func restoreIdentity(from material: ExportableKeyMaterial, notAfter: UInt64, restoringData: () throws -> Void) throws -> KeyBundle
    /// Gera nova(s) chave(s) selecionada(s), RETÉM as KEM antigas (material por id + índice de
    /// épocas), re-certifica o conjunto pela raiz, sobe o certEpoch, persiste e devolve o bundle.
    /// `anchoring` recebe os ids das retidas novas e grava as âncoras delas, chamado dentro do lock ANTES de o índice as registrar
    /// (§20.13b item 1): todo id que um leitor sem lock vê no índice já tem âncora. Sobre uma rotação parada entre o índice e o bundle
    /// (§39.4), a KEM que se retém é a que o bundle ainda publica (a da retida escondida, e não a do ponteiro): a retida nova a refaz,
    /// com a janela dela, e o id que chega aqui é o dela; a escondida de antes, e as outras da mesma chave e época, saem do índice no commit.
    func rotate(_ keys: Set<RotatableKey>, certEpoch: UInt32, notAfter: UInt64, context: borrowing AuthGrant,
                anchoring: ([OldKeyID]) throws -> Void) throws -> KeyBundle
    /// Re-assina o cert vigente renovando `notAfter` SEM mudar o certEpoch (frescor §11/N23). O `renewedAt` (§32.2 passo 3) entra no
    /// índice só com o `notAfter` maior que o do bundle; o `context` é o passe do ato (a raiz pede a Face ID por ele).
    func reissueCertificate(notAfter: UInt64, context: borrowing AuthGrant, renewedAt: UInt64) throws -> Data
    /// §32.4: o instante da última renovação (`nil` antes da primeira), lido do índice público (sem SUK). Quem decide o anexo trata a
    /// leitura que lança como `.unknown` (o lado conservador).
    func renewedAt() throws -> Date?
    /// HPKE recipient-side na KEM privada do EPOCH dado — a corrente OU uma retida (§11:
    /// o recipientEpoch da mensagem diz qual usar, padrão prekey-index).
    /// `context`: o passe do ato (TASK-136) ou o ausente, como no `KeyStore`; as duas etapas (lança / `.failure`), também.
    func hpkeOpen(forMode mode: CryptoMode, atEpoch: UInt32, _ request: HPKEOpenRequest, context: borrowing AuthGrant) throws -> Result<Data, any Error>
    /// As KEMs antigas retidas (material/épocas — visão do store). A retida escondida (§39.3: a KEM que o bundle ainda publica, de
    /// uma rotação parada entre o índice e o bundle) não é antiga e não entra.
    func retainedOldKEMKeys() throws -> [RetainedKEMKey]
    /// Os ids de TODAS as retidas do índice, a escondida (§39.3) inclusive — o `retainedOldKEMKeys` a exclui. Só quem decide o que o índice
    /// não lista mais (a poda das âncoras órfãs, R26-K1) precisa dela. Só o índice público, sem biometria.
    func allRetainedKEMKeyIDs() throws -> [OldKeyID]
    /// wipe F5.9 (api L801): apaga a identidade INTEIRA (incl. retained.* por prefixo).
    func wipeIdentity() throws
    /// §58: a recolha do serviço da identidade quando não há bundle (a criação ou o restore que não terminou); com o bundle, nada.
    /// `canWipe` corre sob o lock após confirmar a ausência do bundle (`requireNoIdentity`): só autoriza `wipeIdentity()` quando
    /// devolve `true` (RF-F2-01 / B-06: `rotation.index` presente ou ilegível bloqueia o apagamento sem esconder recusa do bundle).
    func sweepUncommittedIdentity(canWipe: () -> Bool) throws
    /// O BURN (N24b): apaga o material — decifrar daquela época passa a falhar. QUANDO apagar é
    /// política do KeyRotation (timer fixo + trava-que-só-encurta).
    func deleteOldKEMKey(_ id: OldKeyID) throws
    /// AT93-01 (TASK-35, molde `VaultStore.delete` C2b-2): `afterBurn` roda assim que o material morreu no Keychain, antes de `saveRotationIndex`:
    /// quem apaga avisa o backup e a tabela de sessão mesmo que a gravação do índice falhe depois do burn.
    func deleteOldKEMKey(_ id: OldKeyID, afterBurn: () -> Void) throws
    /// §22.14.4 (o lance 4): o burn por NOME, só com o índice que não decodifica (o `corruptedStore`), quando não há índice que diga quem é
    /// quem. Apaga a conta de cada id (a ausente é sucesso), isolado; a primeira recusa volta em `refused`. Com o índice legível, ou com
    /// outro erro dele, não apaga nada e devolve `([], nil)`: aí o caminho é o `deleteOldKEMKey`, que guarda o índice e a escondida.
    func burnRetainedWhileIndexUnreadable(_ ids: [OldKeyID]) -> (burned: [OldKeyID], refused: Error?)
    /// Apaga as contas sem dono de uma rotação que caiu no meio (§20.14 item 4); sem nenhuma, não pega o lock.
    func sweepOrphans() throws
    /// As chaves KEM estáticas vivas de um modo (§19.18.2): a corrente, se a janela dela não é vazia, e as retidas com a
    /// pública guardada no índice. Sem biometria (só o bundle e o índice, públicos).
    func chavesVivas(modo: CryptoMode) throws -> [ChaveViva]
}

/// A rotação sem âncoras: só para os testes do keystore (§20.13b item 1). Em produção, o `KeyRotation.rotate` é o único chamador
/// (a régua `verify callsites`), e passa o fechamento que grava as âncoras.
extension RotatableKeyStore {
    @_spi(SealboxInternal) public func rotate(_ keys: Set<RotatableKey>, certEpoch: UInt32, notAfter: UInt64,
                context: borrowing AuthGrant) throws -> KeyBundle {
        try rotate(keys, certEpoch: certEpoch, notAfter: notAfter, context: context, anchoring: { _ in })
    }
}

/// Extensão HARDWARE (F3.3e) — em PRODUÇÃO, só o `KeychainEnclaveKeyStore` real conforma (exige
/// Secure Enclave); o `InMemoryKeyStore` core segue barrado POR TIPO de "fingir" a decifração de
/// hardware. EXCEÇÃO ÚNICA (cravada 10/06, api-superficie): um dublê DEDICADO DE TESTE
/// (Tests/Support, MLKEM768 software no lugar do SEP) pode conformar p/ exercitar o N36 integrado
/// em simulador — vive SÓ no target de teste. O `MessageCipher` pede este handle só no ramo 0x04.
protocol QuantumHardwareKeyStore: KeyStore {
    /// Decifração ATÔMICA da camada dupla 0x04 sob **1 LAContext** (a exceção do §7 ao
    /// reuseDuration=0): decapsula a camada SEP (`kemQuantumHW`), abre o `QuantumHardwareEnvelope`
    /// (HKDF→AES-GCM) e faz o open do HPKE-X-Wing — as 2 chaves autorizadas pelo MESMO contexto
    /// (escopo-de-uma-mensagem). O boundary é DONO do LAContext: nunca o expõe.
    /// TASK-136: com o passe presente do ato (o que já abriu a SUK), as duas leituras usam ELE, sem abrir outro; com o passe ausente, o
    /// boundary abre o seu, como sempre.
    func openQuantumHardware(encXWing: Data, encSEP: Data, outerCT: Data, aad: Data, atEpoch: UInt32, context: borrowing AuthGrant) throws -> Data
}
