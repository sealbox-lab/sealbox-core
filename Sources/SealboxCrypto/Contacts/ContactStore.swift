import Foundation

/// O que uma mutação de um store fez (§27.2): `.destructive` apagou algo que o backup ainda guarda — o re-selo sai na hora, sem o
/// debounce, e o boot o repete até sair; `.write` é todo o resto. Os quatro stores que avisam o automático (os contatos, as chaves
/// pessoais, as compartilhadas e os rascunhos) dizem qual.
@_spi(SealboxInternal) public enum StoreChange: Sendable {
    case write
    case destructive
}

/// Repositório do GRAFO sensível (api-superficie): contatos pareados + nomes + estado de
/// verificação + estado de rotação por contato (último `certEpoch`/`cert`/`opKeys`) — vive
/// CIFRADO pela metadataKey de sessão (`.biometryCurrentSet`, 1×/sessão) → resiste ao passcode;
/// `lockSession()` tranca o grafo. `AnyObject`: o `onChange` (hook do backup automático §12) é
/// estado mutável de instância compartilhada.
///
/// `insert(_:name:)` é ADITIVO sobre a superfície (lacuna registrada na conferência F4.3): o
/// `Contact` não carrega o bundle, então o caminho de criar contato novo a partir do pareamento
/// (§9) precisa receber o `KeyBundle` — deriva o id determinístico da raiz; nasce `.unverified`, salvo o pareamento presencial,
/// que grava verificado.
@_spi(SealboxInternal) public protocol ContactStore: AnyObject {
    /// A leitura tolerante por CONTATO (G4 KR13): o contato cujo bundle não decodifica fica de fora — o certo para os laços de
    /// leitura (decifrar, os candidatos de sessão, a lista da tela), em que um contato ilegível não pode derrubar os outros. Nenhum
    /// produtor desse estado está provado: só o `insert` e o `adoptRotation` gravam o bundle, de um `KeyBundle` em memória. O
    /// re-pareamento o conserta (§40.1). O GRAFO que não abre (a corrupção de bytes, AES-GCM; o JSON que não decodifica; a sessão
    /// que não abre) LANÇA; o nil do arquivo (ausente ou ilegível) segue dando a lista vazia até a C-0.
    func all() throws -> [Contact]
    /// A leitura estrita, para quem não pode seguir com uma lista parcial (o backup): o grafo que não abre e o bundle que não
    /// decodifica lançam — o `all()` deixa de fora o contato que não decodifica, e o pacote saía sem ele (G4 r23, I10).
    func allStrict() throws -> [Contact]
    /// §32.7 (R8) — o `notAfter` do bundle de cada contato, numa leitura ESTRITA do grafo (o molde do `allStrict()`): o grafo que não
    /// abre e o bundle que não decodifica lançam, sem lista parcial. Quem chama (o aviso dos contatos) não pode pular um contato vencido.
    func certificateValidity() throws -> [UUID: UInt64]
    /// Há grafo PERSISTIDO? Por EXISTÊNCIA de blob, sem decifrar — a parede do boot (12/07)
    /// arma ANTES de qualquer prompt; `all()` aqui promptaria a SUK.
    func hasPersistedData() -> Bool
    /// Cria o contato do PAREAMENTO (bundle já validado: cadeia no import §9; TOFU fixa a raiz
    /// aqui). `origin`/`addedAt` = o histórico R2 (WF 7.1/10.1); nil no restore (não migra).
    /// A mesma raiz já no grafo (o re-pareamento, §40) segue a regra da adoção, contra o gravado sob o lock: a representação mais
    /// velha (época menor; ou a mesma com o `notAfter` do cert, ou do convite, menor) lança `KeyRotationError.staleCertObject`, e a
    /// mesma época com outras chaves — ou o modo trocado — `conflictingCertObject`; nos dois nada muda. Aceito, o bundle, a época, o
    /// convite e as aberturas são os do entrante, e ficam o rótulo (o `name` só vale para o contato novo), a verificação (que
    /// ele nunca desfaz, e o presencial acrescenta), o histórico e o estado de entrega (`isStaleOnMyKeys`, `myEpochKnownToThem`,
    /// `myNotAfterKnownToThem`) e a marca "a confirmar" (§50: só o `importPairing` que dá `.paired` a desliga). `verified` grava a verificação na MESMA gravação; no
    /// re-pareamento ACRESCENTA a verificação e nunca desfaz uma gravada, e `verified: true` pede `addedAt`, que é o carimbo.
    func insert(_ bundle: KeyBundle, name: String, origin: PairingOrigin?, at addedAt: UInt64?, verified: Bool) throws -> Contact
    /// Verificação humana com carimbo (R2): verified=true + verifiedAt na 1ª vez.
    func setVerified(id: UUID, at verifiedAt: UInt64) throws
    func upsert(_ c: Contact) throws
    func bundle(for id: UUID) throws -> KeyBundle
    func rename(id: UUID, to name: String) throws
    func remove(id: UUID) throws

    // --- Sincronização (§11): estado de epoch por contato ---
    /// Adota um cert-object dele (JÁ validado contra a raiz fixada): bundle + theirCertEpoch. A regra N20 é conferida DENTRO
    /// da alteração, contra o que está gravado agora (§20.5): só grava época maior, ou igual com `notAfter` maior (o reissue da
    /// §11); senão não grava e devolve `false`. A conferência de quem chama, fora do lock, é só o gate barato. A decisão é a mesma do
    /// `insert` (§40). O convite e o nome do `newBundle` são IGNORADOS: o bundle gravado leva os do gravado de agora (a adoção não toca
    /// convite, e um re-pareamento que ganhou a corrida deixou o dele).
    @discardableResult
    func adoptRotation(for id: UUID, newBundle: KeyBundle, certEpoch: UInt32) throws -> Bool
    /// O registro do recebimento da mensagem de época (§20.5), numa alteração só sob o lock: `myEpochKnownToThem = max(gravado, recipientEpoch)`
    /// e `isStaleOnMyKeys = recipientEpoch < myEpoch`, sem tocar nome, verificação nem a época do contato.
    func recordReceipt(from id: UUID, recipientEpoch: UInt32, myEpoch: UInt32) throws

    /// A marca do rearme do anexo pela sessão (§48): grava `isStaleOnMyKeys` (`true`: a mensagem do contato abriu numa chave minha
    /// retida; `false`: abriu numa chave corrente introduzida na minha época atual), numa alteração só sob o lock. Não toca
    /// `myEpochKnownToThem`, e só grava se o valor mudou.
    func recordSessionReceipt(from id: UUID, staleOnMyKeys: Bool) throws
    /// Registra o estado (epoch + notAfter) ENTREGUE ao contato — escrito pela FACADE nos 2
    /// momentos em que a entrega é provada: primeiro pareamento (`.paired` com pacote emitido) e envio-com-anexo
    /// (exceto confirmação `.pairingCode`, D3(a)). A época nunca baixa; na mesma época ou em época maior, grava a validade
    /// recebida mesmo que menor (AT104-01, V3/D15); em época menor, não muda nada.
    func recordMyStateDelivered(to id: UUID, epoch: UInt32, notAfter: UInt64) throws
    /// O notAfter do MEU cert que o contato conhece (0 = nunca entregue — tratado como vencido).
    func myNotAfterKnown(by id: UUID) throws -> UInt64

    /// Hook do observador de backup automático (§12): TODA mutação do grafo notifica, e diz o que mudou (§27.2): o apagar de um
    /// contato é destrutivo — o re-selo sai na hora, sem o debounce.
    var onChange: ((StoreChange) -> Void)? { get set }
    /// §50: a marca "a confirmar" (o restore a liga em todo contato do pacote, menos o "Eu mesmo"; só o `importPairing` que dá `.paired` a
    /// desliga), numa alteração só sob o lock, explícita nos dois sentidos — o `upsert` não a toca. Id ausente lança como os irmãos.
    func setAwaitingConfirmation(_ awaiting: Bool, for id: UUID) throws

    // --- Aberturas do contato (§19.12/§19.15): material público, vai no backup ---
    /// O estado das aberturas do contato (`.empty` se nunca gravado).
    func openingState(for id: UUID) throws -> ContactOpeningState
    /// Grava o estado inteiro (o restore do backup).
    func setOpeningState(_ state: ContactOpeningState, for id: UUID) throws
    /// A próxima abertura do contato a gastar naquele modo: a conhecida (convite ∪ repostas) de MENOR série ainda
    /// não usada; `nil` se não há.
    func nextOpening(for id: UUID, mode: UInt8) throws -> InviteOpening?
    /// As aberturas conhecidas do contato naquele modo — o convite gravado dele ∪ as repostas, usadas ou não (§19.15): é contra elas que
    /// o envio decide se a minha sessão em INÍCIO pendente ainda serve (SPEC-172). Contato desconhecido ou grafo ilegível LANÇAM.
    func knownOpenings(for id: UUID, mode: UInt8) throws -> [InviteOpening]
    /// Marca (modo, série) como gasta — idempotente.
    func markOpeningUsed(for id: UUID, mode: UInt8, series: UInt32) throws
    /// Reposição recebida in-band: aceita sse a série é MAIOR que a última conhecida daquele (contato, modo);
    /// recusada ⇒ `false`, nada gravado.
    func acceptRepostedOpening(for id: UUID, _ opening: InviteOpening) throws -> Bool
    /// A maior série que EU emiti para o contato naquele modo (0 = nunca).
    func issuedHighWater(for id: UUID, mode: UInt8) throws -> UInt32
    func setIssuedHighWater(for id: UUID, mode: UInt8, series: UInt32) throws
}

extension ContactStore {
    /// Conveniência sem histórico (call-sites pré-R2 e o RESTORE — histórico não migra).
    @_spi(SealboxInternal) public func insert(_ bundle: KeyBundle, name: String) throws -> Contact {
        try insert(bundle, name: name, origin: nil, at: nil, verified: false)
    }
}
