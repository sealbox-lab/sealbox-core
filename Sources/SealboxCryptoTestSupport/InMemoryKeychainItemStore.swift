@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto
import CryptoKit
import Foundation
import Security

/// Dublê em memória do boundary 1:1 (`KeychainItemStore`) — emula a semântica do SecItem* que o
/// `KeychainEnclaveKeyStore` usa (e SÓ ela, documentada): itens `kSecClassGenericPassword`
/// identificados por (service, account); `add` rejeita duplicata (`errSecDuplicateItem`);
/// `copyMatching` devolve `kSecValueData` quando `kSecReturnData`; `update` muta o valor;
/// `delete`/`copy` de ausente = `errSecItemNotFound`; `delete` SEM account varre o service
/// inteiro (a semântica do SecItemDelete real — o wipe F5.9 usa). O SecItem* REAL não roda no runner de sim
/// (-34018, probe F3.0) — o real é exercitado no app da Fase 5 e formalizado na F7 (aparelho de conta paga; o SecItem real só roda no aparelho).
/// Thread-safe COMO O REAL (SecItem* é sincronizado pelo OS): fluxos de teste concorrem com o
/// dublê (AutoBackup em Task ‖ main) — as 6 races do TSan da §R.13 eram deste Dictionary sem lock.
/// O valor guardado fica MASCARADO (G4, 28/09): o Keychain real guarda os itens em outro processo (`securityd`), e um dublê que os
/// guardasse em claro na memória do teste esconderia do oráculo de memória (`ProcessMemoryOracle`) a cópia que o kit deixasse. A
/// leitura devolve um `CFData` novo, como o real: o buffer que a plataforma entrega ao nosso processo — se ele sobra, o oráculo vê.
@_spi(TestSupport) public final class InMemoryKeychainItemStore: KeychainItemStore {
    /// §22.1 — o relógio da data de criação de cada item (o real é o `kSecAttrCreationDate` do Keychain); o padrão é o
    /// sistema, para quem não mede o passo de destruição sem SUK não precisar injetar nada.
    private let clock: () -> Date
    public init(clock: @escaping () -> Date = { Date() }) { self.clock = clock }
    /// O oráculo de memória (G4, 28/09) que recebe cada segredo guardado — o valor dos itens com controle de acesso e o claro dos
    /// embrulhados pela SUK (G4, C2) — no instante em que chega: daí em diante, a varredura o procura (a vigília não precisa dele:
    /// confere todo bloco, qualquer que seja o conteúdo).
    public var oracle: ProcessMemoryOracle?
    /// A janela do pânico (G4, 4.3): entre a passada 1 (que apaga a SUK do Keychain) e o `lockSession`, o processo ainda tem a SUK no cache e
    /// uma operação em voo grava um item embrulhado por ela. O dublê não tem como abri-lo (a SUK saiu de `items`) e, ligado, deixa o claro
    /// dele FORA da busca em vez de derrubar o teste (e guarda o nome em `itensSemBusca`); o dono liga na passada 1 e desliga depois da 2. Desligado
    /// (o padrão), a falha alta fica.
    public var toleraEmbrulhadoSemSUK: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _toleraEmbrulhadoSemSUK }
        set { lock.lock(); defer { lock.unlock() }; _toleraEmbrulhadoSemSUK = newValue }
    }
    private var _toleraEmbrulhadoSemSUK = false
    /// Os nomes dos itens embrulhados que passaram SEM serem procurados enquanto o `toleraEmbrulhadoSemSUK` esteve ligado (o rótulo do oráculo,
    /// `keychain-wrapped <serviço>/<conta>`, na ordem da gravação). É o buraco declarado do dublê, em voz alta: quem liga a tolerância afirma
    /// a lista, e item novo que escape da busca muda o teste.
    public var itensSemBusca: [String] {
        lock.lock(); defer { lock.unlock() }
        return _itensSemBusca
    }
    private var _itensSemBusca: [String] = []
    private struct ItemKey: Hashable {
        let service: String
        let account: String
    }
    private let lock = NSLock()
    /// A máscara (XOR) do valor guardado — não é segredo; só tira o valor em claro da memória do teste. `var` só para o `clone`, que leva a
    /// do original: o valor mascarado copiado só se lê com a mesma máscara.
    private var mask: [UInt8] = (0..<64).map { _ in UInt8.random(in: 0...255) }
    private var items: [ItemKey: Data] = [:]
    private var creationDates: [ItemKey: Date] = [:]
    /// Os itens gravados com controle de acesso: os segredos em claro (as privadas, a SUK) — o bundle e o índice são públicos.
    private var guarded: Set<ItemKey> = []
    private var _addedAttributes: [[String: Any]] = []
    private var _copyQueries: [[String: Any]] = []
    private var _copySerials: [UInt64?] = []
    private var _quietQueries: [[String: Any]] = []
    private var _faceIDGate: FaceIDGate?
    private var _wouldPrompt = 0
    /// §30 (G-lista) — quantas listagens (`kSecMatchLimitAll`) SEM `kSecUseAuthenticationUI = kSecUseAuthenticationUISkip` incluíram um item com controle
    /// de acesso: cada uma pediria Face ID no aparelho (medido 24/09). Com o `UISkip`, o item com controle não vem na listagem (medido pela F37, V1, §22.14.11): o dublê pula esses itens e não conta.
    /// §55.7 (D1, D3) — conta também a consulta só de atributos por conta exata, SEM `UISkip` e sem contexto, e o `update` sem contexto, de um item com controle de acesso
    /// (A8 c1 e d: pedem Face ID no aparelho); sob um passe presente, o `update` não conta (A8 d2).
    public var wouldPrompt: Int {
        lock.lock(); defer { lock.unlock() }
        return _wouldPrompt
    }
    /// Os serviços com algum item vivo, em ordem (o teste comportamental do triturador, §21.8: vazio depois do pânico).
    public var liveServices: [String] {
        lock.lock(); defer { lock.unlock() }
        return Set(items.keys.map(\.service)).sorted()
    }
    /// Atributos completos de cada `add` — os testes inspecionam (ex.: o AC presente nos segredos).
    /// Leitura TAMBÉM sob o lock (R.16 reconciliação W3: ler concorrente com um fluxo async que
    /// escreve era a race residual que o lock só nas mutações não cobria).
    public var addedAttributes: [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return _addedAttributes
    }
    /// Queries de cada `copyMatching` — o N36-c ordem-inversa afirma o que NÃO foi lido. O passe não vai no dicionário (TASK-134): o número de série
    /// de cada consulta está em `copySerials`, no mesmo índice.
    public var copyQueries: [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return _copyQueries
    }
    /// O número de série do passe de cada `copyMatching`, no MESMO índice de `copyQueries` (`nil` = passe ausente) — o teste da atenção-1 (10/06)
    /// afirma o ato único por ele.
    public var copySerials: [UInt64?] {
        lock.lock(); defer { lock.unlock() }
        return _copySerials
    }
    /// §55.7.1 (Q1) — as queries de cada `copyMatchingQuiet` (a existência quieta), À PARTE de `copyQueries`: os testes que contam `copyQueries` e `wouldPrompt` não se alteram, e quem afirma que a existência
    /// é consultada (R55-3, `existsIsPromptFree`) lê este registro.
    public var quietQueries: [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return _quietQueries
    }
    /// §55.7.1 (Q2) — o gate do Face ID (opt-in): registra, em ordem, o que a A8 e a T22 mediram sobre o item com controle de acesso e recusa o que o usuário não aprova (`FaceIDGate`). `nil`, o padrão: o dublê
    /// responde exatamente como antes. O clone não o leva (nasce limpo, como os registros).
    public var faceIDGate: FaceIDGate? {
        get { lock.lock(); defer { lock.unlock() }; return _faceIDGate }
        set { lock.lock(); defer { lock.unlock() }; _faceIDGate = newValue }
    }

    /// Um item do inventário: o par (serviço, conta) e se foi gravado COM controle de acesso (`guarded`: a SUK, as sementes, os `op.*`).
    public struct InventoryEntry: Hashable, Comparable, Sendable {
        public let service: String
        public let account: String
        public let guarded: Bool
        public static func < (a: InventoryEntry, b: InventoryEntry) -> Bool {
            (a.service, a.account, a.guarded ? 1 : 0) < (b.service, b.account, b.guarded ? 1 : 0)
        }
    }

    /// G4, etapa 4.1 (§5 item 1) — TODOS os itens, ordenados, guardados inclusive. NÃO passa pelo `copyMatching`: a listagem do kit
    /// (`serviceListQuery`) leva `UISkip`, e este dublê pula os `guarded` com ele; o inventário da queda precisa dos guardados, e não
    /// conta `wouldPrompt` nem `copyQueries`.
    public var inventory: [InventoryEntry] {
        lock.lock(); defer { lock.unlock() }
        return items.keys.map { InventoryEntry(service: $0.service, account: $0.account, guarded: guarded.contains($0)) }.sorted()
    }

    /// G4, etapa 4.1 (§2.4) — a fotografia: um dublê novo com os mesmos itens (valor mascarado e máscara, data de criação, guarda), e o
    /// `clock` que o chamador dá. INDEPENDENTE: o que muda num não muda no outro. Os registros (`addedAttributes`, `copyQueries`,
    /// `wouldPrompt`) e o oráculo de memória não vão: o clone nasce limpo.
    public func clone(clock: @escaping () -> Date) -> InMemoryKeychainItemStore {
        lock.lock(); defer { lock.unlock() }
        let copy = InMemoryKeychainItemStore(clock: clock)
        copy.mask = mask
        copy.items = items
        copy.creationDates = creationDates
        copy.guarded = guarded
        return copy
    }

    private func key(_ dict: [String: Any]) -> ItemKey {
        ItemKey(service: dict[kSecAttrService as String] as? String ?? "",
                account: dict[kSecAttrAccount as String] as? String ?? "")
    }

    public func add(_ attributes: [String: Any]) -> OSStatus {
        lock.lock(); defer { lock.unlock() }
        let status = addLocked(attributes)
        // §55.7.1 (Q2) — o `add` COM controle de acesso é o evento que cria o item, seja qual for o status (o `errSecDuplicateItem` inclusive: o R55-12 o lê); sem controle, não é do gate.
        if attributes[kSecAttrAccessControl as String] != nil {
            let k = key(attributes)
            _faceIDGate?.note(.add, service: k.service, account: k.account, status: status)
        }
        return status
    }

    private func addLocked(_ attributes: [String: Any]) -> OSStatus {
        let k = key(attributes)
        guard items[k] == nil else { return errSecDuplicateItem }
        guard let data = attributes[kSecValueData as String] as? Data else { return errSecParam }
        items[k] = masked(data)
        creationDates[k] = clock()   // §22.1 — a data que a consulta de atributos devolve
        if attributes[kSecAttrAccessControl as String] != nil {
            guarded.insert(k)
            register(k, data)
        } else {
            registerWrapped(k, data)
        }
        var kept = attributes
        kept[kSecValueData as String] = masked(data)
        _addedAttributes.append(kept)
        return errSecSuccess
    }

    public func copyMatching(_ query: [String: Any], under context: borrowing AuthGrant) -> (status: OSStatus, result: KeychainResult) {
        let (status, platform) = platformCopy(query, serial: context.serial)
        return (status, KeychainResult(platform))
    }

    /// O que o `SecItemCopyMatching` real devolveria: o `CFTypeRef` que o adaptador fecha no `KeychainResult`.
    private func platformCopy(_ query: [String: Any], serial: UInt64?) -> (status: OSStatus, result: CFTypeRef?) {
        lock.lock(); defer { lock.unlock() }
        _copyQueries.append(query)
        _copySerials.append(serial)
        // Muitos itens (kSecMatchLimitAll), sem conta: os ATRIBUTOS de cada item do service, nunca o dado (a semântica do
        // SecItemCopyMatching real com kSecReturnAttributes; a reconciliação dos órfãos, §20.7, lista assim).
        if query[kSecAttrAccount as String] == nil,
           (query[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String) {
            guard let service = query[kSecAttrService as String] as? String,
                  (query[kSecReturnAttributes as String] as? Bool) == true,
                  (query[kSecReturnData as String] as? Bool) != true else { return (errSecParam, nil) }
            // O item com controle de acesso: com o UISkip ele não vem (a F37, V1: `contas=["probe.public", "probe.wrapped"]`, §22.14.11), e o dublê o pula; sem ele, entra e pediria Face ID (o `wouldPrompt`).
            let skipsGuarded = usesUISkip(query)
            var matching = items.keys.filter { $0.service == service }
            if skipsGuarded { matching = matching.filter { !guarded.contains($0) } }
            else if matching.contains(where: { guarded.contains($0) }) { _wouldPrompt += 1 }
            let found: [[String: Any]] = matching
                .map { [kSecAttrService as String: $0.service, kSecAttrAccount as String: $0.account] }
            guard !found.isEmpty else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, found as CFArray)
        }
        let k = key(query)
        // R27-V, V1b-1 — o SecItemCopyMatching real exige ALGUM return key (o incidente de 11/07, d45c54e2: a consulta de existência sem nenhum
        // devolvia sucesso aqui e falhava no aparelho). A checagem vem ANTES do lookup: a ausência sem return key também é erro de parâmetro.
        // O código exato que o Keychain real devolve NÃO foi medido: o `errSecParam` é a escolha deste dublê.
        guard returnsAValue(query) else { return (errSecParam, nil) }
        guard let data = items[k] else { return (errSecItemNotFound, nil) }
        guard (query[kSecReturnData as String] as? Bool) == true else {
            // §22.14.5 — com o `UISkip`, o item com controle de acesso não responde à consulta de atributos por conta exata: o aparelho devolve
            // `errSecItemNotFound` (a F37, H4: "V4 conta exata UISkip — retained: status=-25300"). Sem o `UISkip` e sem contexto, o item com controle PEDE Face ID (A8 c1, §55.7 D1): conta no `wouldPrompt` e devolve os atributos, como depois de o usuário autenticar.
            if guarded.contains(k), usesUISkip(query) {
                return (errSecItemNotFound, nil)
            }
            notePromptIfNoContext(k, serial)   // D1
            let attributesStatus = gated(.attributes, k, serial)   // Q2: o gate, se armado, também recusa o que o usuário não aprova
            guard attributesStatus == errSecSuccess else { return (attributesStatus, nil) }
            // §22.1 — a consulta de atributos (kSecReturnAttributes sem kSecReturnData): devolve os atributos, NUNCA o segredo —
            // a mesma forma da existência de hoje (que só olha o status), enriquecida com a data de criação.
            var attrs: [String: Any] = [kSecAttrService as String: k.service, kSecAttrAccount as String: k.account]
            if let created = creationDates[k] { attrs[kSecAttrCreationDate as String] = created }
            return (errSecSuccess, attrs as CFDictionary)
        }
        let readStatus = gated(.read, k, serial)   // Q2: a leitura com dado é a que o gate prende (a que pede e a que avalia o contexto)
        guard readStatus == errSecSuccess else { return (readStatus, nil) }
        return (errSecSuccess, unmaskedCFData(data))
    }

    /// §55.7.1 (Q1) — a existência QUIETA (`copyMatchingQuiet`, §55.4.1): só o status, sem passe (o contexto quieto do adaptador real nasce e morre lá). Ausente `-25300`; item com controle de acesso
    /// `-25308` (M3: presente, ilegível sem Face ID); sem controle sucesso; sem nenhum return key `errSecParam`; item com controle com `UISkip` na query `-25300` (P-c). Registrada em `quietQueries`, nunca
    /// em `copyQueries`, e no gate (`.quiet`, que nunca pede).
    public func copyMatchingQuiet(_ query: [String: Any]) -> OSStatus {
        lock.lock(); defer { lock.unlock() }
        _quietQueries.append(query)
        let status = quietStatus(query)
        let k = key(query)
        _faceIDGate?.note(.quiet, service: k.service, account: k.account, status: status)
        return status
    }

    /// Sem conta (a consulta de SERVIÇO, `SecretItemAttributes.serviceQuery`; TASK-114, U3, o `PanicResidueProbe.isPresent`): algum item do serviço sem controle,
    /// sucesso; só com controle, o status deles (`-25308`, ou `-25300` com `UISkip`); nenhum, `-25300`. O que o Keychain real devolve aqui é o gate
    /// G-114-quieta (spec da TASK-114, §9): NÃO medido; este dublê segue o esperado dele (presente ≠ `-25300`).
    private func quietStatus(_ query: [String: Any]) -> OSStatus {
        guard returnsAValue(query) else { return errSecParam }
        guard query[kSecAttrAccount as String] == nil else { return quietStatus(of: key(query), query) }
        guard let service = query[kSecAttrService as String] as? String else { return errSecParam }
        let statuses = items.keys.filter { $0.service == service }.map { quietStatus(of: $0, query) }
        if statuses.contains(errSecSuccess) { return errSecSuccess }
        return statuses.contains(errSecInteractionNotAllowed) ? errSecInteractionNotAllowed : errSecItemNotFound
    }

    private func quietStatus(of k: ItemKey, _ query: [String: Any]) -> OSStatus {
        guard items[k] != nil else { return errSecItemNotFound }
        guard guarded.contains(k) else { return errSecSuccess }
        return usesUISkip(query) ? errSecItemNotFound : errSecInteractionNotAllowed
    }

    public func update(_ query: [String: Any], _ attributesToUpdate: [String: Any], under context: borrowing AuthGrant) -> OSStatus {
        let serial = context.serial
        lock.lock(); defer { lock.unlock() }
        let k = key(query)
        guard items[k] != nil else { return errSecItemNotFound }
        guard let data = attributesToUpdate[kSecValueData as String] as? Data else { return errSecParam }
        notePromptIfNoContext(k, serial)   // D3
        let promptStatus = gated(.update, k, serial)   // Q2: o `update` que o usuário não aprova não muda o valor
        guard promptStatus == errSecSuccess else { return promptStatus }
        items[k] = masked(data)
        // o mesmo critério do `add`: com controle de acesso, o claro vai ao oráculo; sem ele, o embrulhado pela SUK (G4 r24, V1-3)
        if guarded.contains(k) { register(k, data) } else { registerWrapped(k, data) }
        return errSecSuccess
    }

    public func delete(_ query: [String: Any]) -> OSStatus {
        lock.lock(); defer { lock.unlock() }
        // Sem account: varre o SERVICE inteiro (SecItemDelete real; a varredura do wipe F5.9).
        guard query[kSecAttrAccount as String] != nil else {
            guard let service = query[kSecAttrService as String] as? String else { return errSecParam }
            let matching = items.keys.filter { $0.service == service }
            guard !matching.isEmpty else { return errSecItemNotFound }
            for k in matching { items.removeValue(forKey: k); creationDates.removeValue(forKey: k); guarded.remove(k) }
            return errSecSuccess
        }
        let k = key(query)
        let wasGuarded = guarded.contains(k)
        creationDates.removeValue(forKey: k)
        guarded.remove(k)
        let status = items.removeValue(forKey: k) == nil ? errSecItemNotFound : errSecSuccess
        // Q2 (P-e) — o `delete` de item COM controle de acesso é evento e não pede; o de ausente e o de item sem controle não são do gate. O `delete` de serviço (acima) não é registrado.
        if wasGuarded { _faceIDGate?.note(.delete, service: k.service, account: k.account, status: status) }
        return status
    }
}

extension InMemoryKeychainItemStore {
    /// §55.7 (D1, D3) — o item com controle de acesso tocado com o passe AUSENTE pede Face ID (A8 c1 e d); com o passe presente, o `update` não conta (A8 d2) e a consulta de
    /// atributos também não (a condição da D1; esse caso com contexto não foi medido). Uma regra só para os dois: se ela mudar, mudam juntos. Sob o `lock`.
    private func notePromptIfNoContext(_ k: ItemKey, _ serial: UInt64?) {
        guard guarded.contains(k), serial == nil else { return }
        _wouldPrompt += 1
    }

    /// §55.7.1 (Q2) — o gate do Face ID, quando armado, sobre um item `guarded` tocado por uma leitura com dado, uma consulta de atributos ou um `update`: o status que a operação deve ter (sucesso, ou
    /// `errSecUserCanceled` se o usuário não aprova). Sem gate (o padrão) ou com item sem controle de acesso: sucesso, nada registrado. Sob o `lock`.
    private func gated(_ kind: FaceIDGate.Kind, _ k: ItemKey, _ serial: UInt64?) -> OSStatus {
        guard let gate = _faceIDGate, guarded.contains(k) else { return errSecSuccess }
        return gate.touch(kind, service: k.service, account: k.account, serial: serial)
    }

    /// A query tem `kSecUseAuthenticationUI = kSecUseAuthenticationUISkip`: o item com controle de acesso não responde (P-c, F37 H4). Uma regra só para a consulta de atributos, a listagem e a existência quieta.
    private func usesUISkip(_ query: [String: Any]) -> Bool {
        (query[kSecUseAuthenticationUI as String] as? String) == (kSecUseAuthenticationUISkip as String)
    }

    /// O `SecItemCopyMatching` real exige ALGUM return key com o valor `true` (o incidente de 11/07, d45c54e2): `kSecReturnData = false` sozinho não conta. Uma regra para a consulta exata e a existência quieta.
    private func returnsAValue(_ query: [String: Any]) -> Bool {
        [kSecReturnData, kSecReturnAttributes, kSecReturnRef].contains { (query[$0 as String] as? Bool) == true }
    }

    private func masked(_ d: Data) -> Data {
        var out = Data(count: d.count)
        out.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) in
            d.withUnsafeBytes { (src: UnsafeRawBufferPointer) in for i in 0..<src.count { dst[i] = src[i] ^ mask[i % mask.count] } }
        }
        return out
    }

    /// Um `CFData` novo com o valor em claro (o que o `SecItemCopyMatching` real entrega); o transiente do desmascarar se zera.
    private func unmaskedCFData(_ stored: Data) -> CFData {
        var plain = Data(count: stored.count)
        defer { plain.secureScrub() }
        plain.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) in
            stored.withUnsafeBytes { (src: UnsafeRawBufferPointer) in for i in 0..<src.count { dst[i] = src[i] ^ mask[i % mask.count] } }
        }
        return plain.withUnsafeBytes { CFDataCreate(nil, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }

    /// O valor de um item com controle de acesso, registrado no oráculo (copiado direto para a página dele). A K do backup automático (§55, a conta `v2`) é a exceção: só a fatia da K.
    private func register(_ k: ItemKey, _ data: Data) {
        guard let oracle, data.count >= 8 else { return }
        let name = "keychain \(k.service)/\(k.account)"
        switch (k.service, k.account) {
        case ("io.sealbox.backup.v1", "backup.cachedkey.v2"):
            // sal 16 ‖ K 32 ‖ commitment 32 (`BackupService`): só a K — o sal e o commitment aparecem legitimamente no pacote (G4, C2; é o que o `case` da conta embrulhada antiga fazia)
            precondition(data.count == 80, "o blob da K do backup tem \(data.count) B, não 80: \(name)")
            oracle.add(name, count: 32) { dst in data.withUnsafeBytes { dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: $0[16..<48])) } }
        default:
            oracle.add(name, count: data.count) { dst in _ = data.copyBytes(to: dst) }
        }
    }

    /// O item gravado SEM controle de acesso (G4, C2), classificado pelo (service, conta), sem tentar-e-ver: o PÚBLICO da identidade
    /// (o bundle e o índice) não tem o que procurar; o EMBRULHADO pela SUK (a chave de dados `.wrapped` e as por gravação `.rot.` da
    /// sessão) é segredo — o dublê o abre com a SUK que ele mesmo guarda e registra o claro. Só com oráculo
    /// ligado. Um serviço que nenhum destes nomeia derruba o teste: um item novo não passa sem ser procurado.
    private func registerWrapped(_ k: ItemKey, _ blob: Data) {
        guard let oracle else { return }
        let name = "keychain-wrapped \(k.service)/\(k.account)"
        switch (k.service, k.account) {
        case (SessionUnlock.service, _):
            // a `.wrapped` é embrulhada com a conta SEM o sufixo (`SessionKeyProvider.persistWrapped`); a por gravação, com a própria conta
            let aad = k.account.hasSuffix(".wrapped") ? String(k.account.dropLast(".wrapped".count)) : k.account
            addOpened(oracle, name, blob, aad: aad, clearCount: blob.count - 28, from: 0, count: blob.count - 28)   // nonce 12 B + tag 16 B
        // (§55.7.1 Q4: o `case` da K embrulhada, `backup.cachedkey.wrapped`, SAIU — nada mais a grava; a K viva é a `v2`, com controle de acesso, no `register`. A `wrapped` migrada plantada à mão com o oráculo ligado cai no `default`.)
        case (KeychainEnclaveKeyStore.service, _):
            return
        default:
            preconditionFailure("item sem controle de acesso de um serviço que o dublê não classifica: \(k.service)/\(k.account)")
        }
    }

    /// Abre `blob` com a SUK que o dublê guarda e registra no oráculo `count` bytes do claro, a partir de `offset`. Tudo dentro do `fill`
    /// (no fio do oráculo, como o `OracleRegisteringSessionStateStore`): a SUK desmascarada e o claro aberto se zeram ali. SUK ausente, item
    /// que não abre ou claro fora do tamanho ou todo zero ⇒ falha alta, nunca um item que passou sem ser procurado — com UMA exceção declarada: a SUK
    /// ausente com o `toleraEmbrulhadoSemSUK` ligado (a janela do pânico) deixa o item passar sem busca, e o nome fica em `itensSemBusca`. A SUK se lê direto
    /// do `items` (o `lock` já está tomado: o `copyMatching` o tomaria de novo) e a conta dela duplica o literal (`SessionUnlock.account` é privado).
    /// O formato é o do `SessionUnlock.wrap` (AES-GCM sob a SUK, AAD = a conta em UTF-8), aberto aqui sem construir uma `SessionUnlock`: a régua
    /// de lugares de chamada (§22.10b) só deixa a porta da SUK nascer no grafo e no init de teste do provider.
    private func addOpened(_ oracle: ProcessMemoryOracle, _ name: String, _ blob: Data, aad: String, clearCount: Int, from offset: Int,
                           count: Int) {
        guard let maskedSUK = items[ItemKey(service: SessionUnlock.service, account: "session.unlock")] else {
            if _toleraEmbrulhadoSemSUK { _itensSemBusca.append(name); return }
            preconditionFailure("item embrulhado sem a SUK no dublê: \(name)")
        }
        let mask = self.mask
        oracle.add(name, count: count) { dst in
            var suk = Data(count: maskedSUK.count)
            defer { suk.secureScrub() }
            suk.withUnsafeMutableBytes { (out: UnsafeMutableRawBufferPointer) in
                maskedSUK.withUnsafeBytes { (src: UnsafeRawBufferPointer) in for i in 0..<src.count { out[i] = src[i] ^ mask[i % mask.count] } }
            }
            var clear: Data
            do { clear = try AES.GCM.open(AES.GCM.SealedBox(combined: blob), using: SymmetricKey(data: suk), authenticating: Data(aad.utf8)) }
            catch { preconditionFailure("o item embrulhado não abre com a SUK do dublê: \(name)") }
            defer { clear.secureScrub() }
            precondition(clear.count == clearCount, "o claro do item embrulhado tem \(clear.count) B, não \(clearCount): \(name)")
            clear.withUnsafeBytes { dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: $0[offset..<offset + count])) }
            precondition(dst.contains { $0 != 0 }, "o claro registrado do item embrulhado é todo zero: \(name)")
        }
    }
}

extension InMemoryKeychainItemStore {
    /// As contas `atrest.*` vivas no serviço da sessão — a listagem SEM o `UISkip`, que no dublê enxerga também os itens com controle
    /// de acesso (o do selo o tem). É um `copyMatching`: quem conta as buscas à SUK lê `copyQueries` antes de chamá-la.
    @_spi(TestSupport) public var atRestAccounts: [String] {
        var query = SecretItemAttributes.serviceQuery(service: SessionUnlock.service)
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        let (status, result) = copyMatching(query, under: .absent)
        guard status == errSecSuccess, let list = result.attributeList() else { return [] }
        return list.compactMap { $0[kSecAttrAccount as String] as? String }.filter { $0.hasPrefix("atrest.") }
    }
}
