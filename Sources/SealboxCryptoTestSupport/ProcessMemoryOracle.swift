import Darwin
import MachO
import Foundation
import Synchronization
@_spi(SealboxInternal) @_spi(TestSupport) import SealboxCrypto

/// O ORÁCULO de memória (G4, 28/09 — o dono do projeto: "como eu posso saber que você de fato eliminou todos?"). Não pergunta por onde um
/// segredo passou (a lista de caminhos lida no código é o que falhou), só se ele ficou: é o que faz quem extrai a memória do aparelho.
/// Um caminho esquecido, um fio, um buffer da plataforma aparecem do mesmo jeito. Duas lentes:
///
/// 1. **A vigília do alocador** (`startWatching`/`stopWatching`): o observador da zeragem no alocador (`ZeroingAllocator.observer`)
///    recebe todo bloco que o processo solta — em qualquer zona, em qualquer fio, de qualquer tipo, de qualquer biblioteca, desta suíte
///    ou de outra que rode junto — logo depois da zeragem, no instante em que ele voltaria ao alocador, e o bloco tem de chegar
///    zerado. O que chega com um byte que não é zero é achado ("solto sem zerar"), com a pilha do `free`. A regra não olha o
///    conteúdo nem quem soltou (o dono do projeto, 28/09: "qualquer não zeragem passa a se tornar uma falha"). E o gancho `malloc_logger` do
///    libmalloc (o do registro de pilhas do Instruments) confere a cobertura: o bloco solto por uma zona que a zeragem não cobre é
///    achado ("solto fora da zona zeradora"). `follow`/`arrival` acompanham um bloco escolhido até o alocador, sem a
///    vigília nem o gancho: o caminho do `free` como na produção. Com o gancho instalado, o libmalloc toma o caminho LENTO do
///    `free()` (`_malloc_has_logger()` no `_free`, `libmalloc-812.100.31`, `src/malloc.c`, 2771–2790): na vigília, as solturas passam
///    pela tabela; o caminho rápido (`try_free_default`), o da produção, se confere sem o gancho, pelo `follow`
///    (`ZeroingAllocatorTests.fastPathArrivesZeroed` e `everySizeArrivesZeroed`) — G4, rodada 17.
/// 2. **A varredura** (`scan`): lê a memória gravável do processo — as pilhas de todos os fios, INTEIRAS, a de quem mede inclusive,
///    o heap, as áreas de dados — e acha o segredo que ficou vivo ou na pilha morta. Só as páginas tocadas (`mincore`).
///
/// Os segredos moram numa página PRÓPRIA (`mmap`, fora do heap, que a varredura pula), junto com as tabelas de busca, que também
/// têm os bytes deles. E todo trabalho que toca esses bytes — escrevê-los na página, montar a tabela, varrer — roda no fio do
/// oráculo (`OracleThread`), cuja pilha mora num mapeamento só dele, que a varredura também pula: o oráculo não deixa pedaço de
/// segredo em pilha nenhuma que ela leia, e por isso não precisa pular nem limpar a pilha de quem mede. O teste entrega o segredo ao kit sem cópia própria (`data(_:)` é um `Data` sobre a página); o dublê do Keychain
/// registra cada segredo guardado no instante em que o recebe. Cada segredo se procura por todas as suas janelas de 8 bytes, e a busca
/// olha TODO deslocamento da memória: qualquer cópia de `minimumRun` bytes seguidos conta (G4, rodada 20; antes, as janelas eram de
/// 8 em 8, e só uma cópia de 15 bytes tinha uma inteira com certeza).
@_spi(TestSupport) public final class ProcessMemoryOracle: @unchecked Sendable {
    /// Um achado: na varredura, um pedaço de segredo fora da página do oráculo (`secret` é o nome dele); na vigília, um bloco solto
    /// (`secret` diz qual das duas regras ele feriu, e `region`, o detalhe).
    public struct Hit: CustomStringConvertible {
        public let secret: String
        public let address: UInt
        public let region: String
        /// Na vigília: as funções que soltaram o bloco (a pilha do `free`, de dentro para fora).
        public let frames: [String]
        /// Na varredura, o achado numa pilha: de quem era o quadro (`StackSite`); nil fora da pilha.
        public internal(set) var stack: StackSite? = nil
        public var description: String { "\(secret) em 0x\(String(address, radix: 16)) (\(region))" }
    }

    private let page: UnsafeMutableRawPointer
    private let capacity: Int
    private let memory: MemoryAccess
    private let worker = OracleThread()
    private var used = 0
    private var secrets: [(name: String, offset: Int, count: Int, minimumRun: Int, publicPrefix: Int)] = []
    private let lock = NSLock()
    /// Se quem chama é o fio do oráculo — o que a guarda de reentrância (`enter`) confere: dentro de um trabalho dele (o `fill` de um
    /// segredo), sim; fora, não.
    public var isOnOracleThread: Bool { worker.isCurrent }

    /// A trava, tomada fora do fio do oráculo: um método chamado de dentro de um trabalho do fio (o `fill` de um segredo) travaria
    /// para sempre — quem pediu o trabalho segura a trava e espera o fio (G4, rodada 15, achado 4); falha na hora, com o motivo.
    private func enter() {
        precondition(!isOnOracleThread, "o oráculo chamado de dentro do fio dele (o fill de um segredo): travaria")
        lock.lock()
    }
    private var watching = false
    private var hitAt = 0
    private static let hitCap = 4096
    private static let scratchSize = 1 << 20
    /// O nome do achado do que a varredura não leu.
    public static let unreadName = "não lido pela varredura"
    /// O mais que uma palavra de 8 bytes pode se repetir na tabela de busca (em todos os segredos juntos) e ainda identificar alguma coisa.
    /// A palavra que passa disso (um segredo que ficou zerado, ou um grampo repetido) não é procurada: uma cópia dela é qualquer trecho
    /// igual da memória, e a varredura chamava o achado uma vez por entrada igual da tabela, a cada posição que batia (TASK-129 A8: 6,7 GB
    /// em 20 s, o caso nunca terminava). Cada segredo dono de uma delas em que não resta, fora delas, um trecho seguido de `minimumRun` bytes sai da
    /// varredura como achado nomeado (`degenerateName`), e o caso reprova; restando, é procurado pelo resto (`remainder`, `searchedByTheRest`).
    /// 16: o PCM do microfone do oráculo repete no máximo 8 (300 rodadas do programa de reprodução do diagnóstico) e os segredos de texto do
    /// app, no máximo 6 (3 000 rodadas de um oráculo cheio, simuladas a partir dos geradores do `AppMemoryOracleTests`): mais que o dobro de folga.
    public static let maxRepeats = 16
    /// O nome do achado de um segredo cuja palavra se repete mais que `maxRepeats` (`times`: a maior repetição dele).
    private static func degenerateName(_ secret: String, times: Int) -> String {
        "segredo sem identidade (janela repetida \(times) vezes): \(secret)"
    }
    /// O que a medida pede de um segredo degenerado (TASK-129 A8, a medida): a janela mais repetida dele (8 bytes, a que mais se repete na tabela),
    /// os deslocamentos da 1ª e da última ocorrência dela dentro do segredo e quantas janelas DISTINTAS dele passam de `maxRepeats`. A janela é
    /// de um dado que a própria ferramenta já classificou como sem identidade (repetida demais para identificar alguma coisa: é por isso que
    /// saiu da tabela), e o relato não traz o resto do segredo.
    private struct Degenerate {
        var window: UInt64 = 0, times = 0, first = 0, last = 0, distinct = 0
        private var lastGroup = -1, bestGroup = -1
        /// Uma ocorrência (`at`: o deslocamento no segredo) da janela `word`, que se repete `times` vezes na tabela e abre o grupo `group`.
        mutating func note(group: Int, word: UInt64, times: Int, at: Int) {
            if group != lastGroup { lastGroup = group; distinct += 1 }
            if times > self.times {
                (self.times, bestGroup, window, first, last) = (times, group, word, at, at)
            } else if group == bestGroup {
                (first, last) = (min(first, at), max(last, at))
            }
        }
    }
    /// O resto de um segredo fora das janelas que saíram da tabela (TASK-129 A8: a faixa de zeros do 1º pacote AAC, o de priming, estrutura do formato e
    /// igual em todo áudio, tirava 97 janelas de um áudio selado de 4 495 bytes, e ele inteiro virava «sem identidade»). `removed`: as posições, no segredo, das
    /// janelas de 8 bytes que saíram. Devolve quantos bytes do segredo (sem o prefixo público, que ninguém procura) caem numa delas e se resta, fora delas,
    /// um trecho seguido de ao menos `minimumRun` bytes: toda janela dele segue na tabela, e uma cópia dele é achada como qualquer outra (`runs`).
    public static func remainder(removed: [Int], count: Int, publicPrefix: Int, minimumRun: Int) -> (leftOut: Int, identifies: Bool) {
        var covered = [Bool](repeating: false, count: count)
        for at in removed where at >= 0 && at + 8 <= count {
            for i in at..<(at + 8) { covered[i] = true }
        }
        var leftOut = 0, run = 0, longest = 0
        for i in max(0, publicPrefix)..<count {
            if covered[i] { leftOut += 1; run = 0 } else { run += 1; longest = max(longest, run) }
        }
        return (leftOut, longest >= minimumRun)
    }
    /// Os segredos que a última varredura procurou só pelo resto (`remainder`): o nome, quantos bytes dele ficaram de fora da busca e o tamanho dele.
    public var searchedByTheRest: [(secret: String, leftOut: Int, count: Int)] {
        enter(); defer { lock.unlock() }
        return lastSearchedByTheRest
    }
    private var lastSearchedByTheRest: [(secret: String, leftOut: Int, count: Int)] = []
    /// O teto do que a busca pelo resto deixa de fora (TASK-129 A8, revisão de 17/11, achado 6): os procurados pelo resto com mais de `ceiling` bytes de fora,
    /// um relato por segredo (o nome, os bytes de fora e o tamanho). Sem teto, um segredo com muita repetição passaria «verificado» por um trecho mínimo.
    public static func restOverCeiling(_ searched: [(secret: String, leftOut: Int, count: Int)], ceiling: Int) -> [String] {
        searched.filter { $0.leftOut > ceiling }.map { "\($0.secret): \($0.leftOut) B de fora, de \($0.count) B (o teto é \(ceiling) B)" }
    }
    /// A região do achado de um segredo degenerado: o que o relato do teste do app mostra depois do nome (`size`: o tamanho do segredo).
    private static func degenerateRegion(_ d: Degenerate, size: Int) -> String {
        let hex = (0..<8).map { i -> String in
            let byte = String(UInt8(truncatingIfNeeded: d.window >> UInt64(8 * i)), radix: 16)
            return byte.count == 1 ? "0" + byte : byte
        }.joined()
        return "tabela de busca; janela \(hex) (\(d.times) vezes na tabela); no segredo, 1ª em +\(d.first) e última em +\(d.last), de \(size) bytes; "
            + "janelas distintas acima do limite de \(maxRepeats): \(d.distinct)"
    }
    /// Os quadros guardados de cada achado da vigília: o dono, o endereço, o detalhe e a pilha do `free`.
    fileprivate static let hitSlots = 3 + FreeWatch.depth

    /// O acesso à memória do processo que a varredura usa — as regiões, as páginas residentes de cada uma e a leitura —, os de produção
    /// por padrão (`live`). O teste injeta o que falha, para provar que o não lido aparece em cada um (a leitura: G4, rodada 20, achado
    /// 2; as páginas e a enumeração: rodada 21, achado 4).
    public struct MemoryAccess {
        /// Um passo da enumeração das regiões (`vm_region_recurse_64`): a primeira a partir de `address`, com o tamanho e a proteção.
        public var region: (_ address: inout vm_address_t, _ size: inout vm_size_t, _ depth: inout natural_t,
                            _ info: inout vm_region_submap_info_data_64_t) -> kern_return_t
        /// As páginas residentes de um trecho (`mincore`): 0, com o vetor preenchido, ou -1, se falhou.
        public var residency: (_ start: UInt, _ length: Int, _ vec: UnsafeMutablePointer<CChar>) -> Int32
        /// A leitura de um trecho para o rascunho da varredura: quantos bytes leu (0, se a leitura falhou).
        public var read: (_ address: UInt, _ count: Int, _ into: UnsafeMutableRawPointer) -> Int

        public static var live: MemoryAccess { MemoryAccess(
            region: { address, size, depth, info in
                var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_submap_info_data_64_t>.size / MemoryLayout<natural_t>.size)
                return withUnsafeMutablePointer(to: &info) {
                    $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) {
                        vm_region_recurse_64(mach_task_self_, &address, &size, &depth, $0, &infoCount)
                    }
                }
            },
            residency: { start, length, vec in mincore(UnsafeRawPointer(bitPattern: start), length, vec) },
            read: ProcessMemoryOracle.readProcessMemory) }
    }

    /// `capacity`: o espaço da página para os segredos, as tabelas de busca e os achados da vigília.
    public init(capacity: Int = 8 << 20, memory: MemoryAccess = .live) {
        let p = mmap(nil, capacity, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        precondition(p != MAP_FAILED, "mmap do oráculo")
        page = p!
        self.capacity = capacity
        self.memory = memory
    }

    /// A leitura pelo `vm_read_overwrite`: outro fio pode desmapear a região entre o `mincore` e a leitura, e a leitura direta
    /// derrubaria o processo (medido 28/09).
    public static func readProcessMemory(_ address: UInt, _ count: Int, _ into: UnsafeMutableRawPointer) -> Int {
        var got: vm_size_t = 0
        let kr = vm_read_overwrite(mach_task_self_, vm_address_t(address), vm_size_t(count), vm_address_t(UInt(bitPattern: into)), &got)
        return kr == KERN_SUCCESS ? Int(got) : 0
    }

    deinit {
        if watching { FreeWatch.watching = false; FreeWatch.uninstallLogger() }
        worker.finish()
        _ = memset_s(page, capacity, 0, capacity)
        munmap(page, capacity)
    }

    private func reserve(_ n: Int) -> Int {
        let at = (used + 15) & ~15
        precondition(at + n <= capacity, "a página do oráculo encheu")
        used = at + n
        return at
    }

    // MARK: - Os segredos

    /// Um segredo novo, aleatório, de `count` bytes, na página do oráculo.
    @discardableResult
    public func random(_ name: String, count: Int) -> UnsafeRawBufferPointer {
        add(name, count: count) { precondition(SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) == errSecSuccess) }
    }

    /// Um segredo de `count` bytes escrito por `fill` direto na página (o valor de um item guardado, sem cópia em claro no teste).
    /// `fill` roda no fio do oráculo: o que ele deixar na pilha fica na dele. `minimumRun`: o menor trecho seguido do segredo que conta
    /// como achado — um pedaço (8 bytes) para o segredo aleatório e o texto em UTF-8 (8 letras); 16 para o texto em UTF-16, em que
    /// um pedaço são 4 letras, e 4 letras soltas batem por acaso com o texto que já está na memória (medido 28/09: um "pedaço" num
    /// endereço ímpar, onde nenhuma cópia em UTF-16 mora). Assim as duas lentes do texto pedem as mesmas 8 letras (G4, rodada 17).
    /// `publicPrefix` (TASK-129, K9b): os primeiros bytes do valor que são PÚBLICOS (o cabeçalho e o cookie do áudio selado, que moram no
    /// binário): ficam no valor que o teste entrega ao kit, mas não entram na busca (nenhuma janela deles se procura), e o trecho que conta
    /// vem só do que sobra (`minimumRun` ≤ `count − publicPrefix`). Sem isso, o cookie em qualquer cópia da memória seria achado.
    @discardableResult
    public func add(_ name: String, count: Int, minimumRun: Int = 8, publicPrefix: Int = 0,
                    fill: (UnsafeMutableRawBufferPointer) -> Void) -> UnsafeRawBufferPointer {
        precondition(count >= 8, "segredo de menos de 8 bytes não se procura")
        precondition(publicPrefix >= 0 && count - publicPrefix >= 8, "o prefixo público deixa ao menos um pedaço (8 bytes) de segredo")
        precondition(minimumRun >= 8 && minimumRun <= count - publicPrefix, "o trecho mínimo vai de um pedaço ao segredo inteiro (sem o prefixo público)")
        enter(); defer { lock.unlock() }
        let at = reserve(count)
        let dst = UnsafeMutableRawBufferPointer(start: page + at, count: count)
        worker.run { fill(dst) }
        secrets.append((name, at, count, minimumRun, publicPrefix))
        return UnsafeRawBufferPointer(dst)
    }

    /// Os nomes dos segredos procurados (o cenário confere que o que ele quer provar está entre eles — senão passaria no vazio).
    public var names: [String] {
        enter(); defer { lock.unlock() }
        return secrets.map(\.name)
    }

    /// O segredo como `Data` sobre a própria página (sem cópia). Só acima de 14 bytes: até isso o `Data` o copiaria para o valor.
    public func data(_ name: String) -> Data {
        enter(); defer { lock.unlock() }
        let s = secrets.first { $0.name == name }!
        precondition(s.count > 14, "até 14 bytes o Data copia para o próprio valor")
        return Data(bytesNoCopy: page + s.offset, count: s.count, deallocator: .none)
    }

    // MARK: - As tabelas de busca

    /// A tabela de busca, montada DIRETO na página (num array do heap as palavras ficariam no buffer solto, e o oráculo acharia a si
    /// mesmo): o cabeçalho (n, filtro, palavras, donos), o filtro pelos 2 primeiros bytes (65.536 bits) e as palavras de 8 bytes
    /// ordenadas com o dono de cada uma — o índice do segredo e a posição da palavra nele (`índice << 32 | posição`: o `runs` junta só
    /// pedaços seguidos no segredo). Toda janela de 8 bytes de cada segredo, em todo deslocamento: com as palavras só de 8 em 8, uma
    /// cópia desalinhada de 16 a 22 bytes podia não ter duas inteiras e não contava (G4, rodada 20, achado 4); assim, toda cópia de
    /// `minimumRun` bytes seguidos conta. Uma tabela nova se monta AO LADO da velha, e o gancho troca de uma para a outra
    /// por um ponteiro só (a escrita de um ponteiro é de uma vez no arm64): nunca fica desligado, nem lê meia tabela.
    /// A palavra que se repete mais de `maxRepeats` vezes SAI da tabela (TASK-129 A8): `degenerate` devolve cada segredo dono de uma
    /// delas em que não resta trecho que identifique (`remainder`), com a maior repetição dele, e a varredura o acusa por nome — o caso reprova, nunca passa
    /// em silêncio; `rest` devolve o que resta e se procura pelo resto, com os bytes de fora.
    private func buildTable() -> (head: UnsafeMutablePointer<UInt>, degenerate: [Int: Int], detail: [Int: Degenerate], rest: [Int: Int]) {
        var n = 0
        for s in secrets { n += s.count - 7 - s.publicPrefix }
        let head = (page + reserve(32)).bindMemory(to: UInt.self, capacity: 4)
        let filter = (page + reserve(8192)).bindMemory(to: UInt64.self, capacity: 1024)
        let words = (page + reserve(max(n, 1) * 8)).bindMemory(to: UInt64.self, capacity: max(n, 1))
        let owners = (page + reserve(max(n, 1) * 8)).bindMemory(to: Int.self, capacity: max(n, 1))
        var k = 0
        for (i, s) in secrets.enumerated() {
            for at in s.publicPrefix...(s.count - 8) {   // o prefixo público não tem janela: ninguém o procura
                words[k] = (page + s.offset + at).loadUnaligned(as: UInt64.self)
                owners[k] = i << 32 | at
                k += 1
            }
        }
        precondition(k == n)
        Self.sort(words, owners, n)
        // as palavras iguais ficam seguidas: a repetida demais sai (a tabela se compacta no lugar), e o dono dela vai a `degenerate`
        var degenerate: [Int: Int] = [:]
        var detail: [Int: Degenerate] = [:]
        var removed: [Int: [Int]] = [:]
        var kept = 0, from = 0
        while from < n {
            var to = from
            while to < n, words[to] == words[from] { to += 1 }
            for e in from..<to {
                if to - from > Self.maxRepeats {
                    degenerate[owners[e] >> 32] = max(degenerate[owners[e] >> 32] ?? 0, to - from)
                    detail[owners[e] >> 32, default: Degenerate()].note(group: from, word: words[from], times: to - from, at: owners[e] & 0xffff_ffff)
                    removed[owners[e] >> 32, default: []].append(owners[e] & 0xffff_ffff)
                } else {
                    (words[kept], owners[kept]) = (words[e], owners[e])
                    kept += 1
                }
            }
            from = to
        }
        n = kept
        // o segredo em que resta, fora das janelas que saíram, um trecho que identifica se procura pelo resto (as janelas dele seguem na tabela)
        var rest: [Int: Int] = [:]
        for owner in degenerate.keys {
            let s = secrets[owner]
            let r = Self.remainder(removed: removed[owner] ?? [], count: s.count, publicPrefix: s.publicPrefix, minimumRun: s.minimumRun)
            if r.identifies { rest[owner] = r.leftOut }
        }
        for owner in rest.keys { degenerate[owner] = nil }
        filter.initialize(repeating: 0, count: 1024)
        for i in 0..<n {
            let lo = UInt16(truncatingIfNeeded: words[i])
            filter[Int(lo >> 6)] |= 1 << UInt64(lo & 63)
        }
        head[0] = UInt(n)
        head[1] = UInt(bitPattern: filter)
        head[2] = UInt(bitPattern: words)
        head[3] = UInt(bitPattern: owners)
        return (head, degenerate, detail, rest)
    }

    /// Ordena as palavras, e os donos junto, no lugar e sem alocar (os valores são bytes dos segredos: num buffer do heap, o oráculo
    /// acharia a si mesmo): um heap sort — a tabela tem uma palavra por janela de cada segredo, milhares, e a inserção era quadrática.
    private static func sort(_ words: UnsafeMutablePointer<UInt64>, _ owners: UnsafeMutablePointer<Int>, _ n: Int) {
        func swapAt(_ x: Int, _ y: Int) {
            (words[x], words[y]) = (words[y], words[x])
            (owners[x], owners[y]) = (owners[y], owners[x])
        }
        func siftDown(_ root: Int, _ end: Int) {
            var parent = root
            while 2 * parent + 1 < end {
                var child = 2 * parent + 1
                if child + 1 < end, words[child] < words[child + 1] { child += 1 }
                guard words[parent] < words[child] else { return }
                swapAt(parent, child)
                parent = child
            }
        }
        var root = n / 2 - 1
        while root >= 0 { siftDown(root, n); root -= 1 }
        var end = n - 1
        while end > 0 { swapAt(0, end); siftDown(0, end); end -= 1 }
    }

    // MARK: - A vigília do alocador

    /// Liga a vigília (ver o tipo): a conferência (ligada uma vez por processo) passa a anotar o bloco que chega ao alocador com
    /// conteúdo, e o gancho do libmalloc, o bloco solto por uma zona que a zeragem não cobre.
    public func startWatching() {
        enter(); defer { lock.unlock() }
        precondition(!watching, "já vigiando")
        _ = FreeWatch.ready
        hitAt = reserve(Self.hitCap * Self.hitSlots * 8)
        FreeWatch.hits = (page + hitAt).bindMemory(to: UInt.self, capacity: Self.hitCap * Self.hitSlots)
        FreeWatch.cap = Self.hitCap
        FreeWatch.hitCount.store(0, ordering: .relaxed)
        FreeWatch.installLogger()
        FreeWatch.watching = true
        watching = true
    }

    /// Desliga a vigília e devolve os achados: cada bloco que chegou ao alocador com conteúdo ("solto sem zerar", com o primeiro byte
    /// que não é zero) e cada um solto fora da zona da zeragem ("solto fora da zona zeradora", com o nome da zona que não é coberta).
    public func stopWatching() -> [Hit] {
        enter(); defer { lock.unlock() }
        precondition(watching, "não estava vigiando")
        FreeWatch.watching = false
        FreeWatch.uninstallLogger()
        watching = false
        let hitBuf = (page + hitAt).bindMemory(to: UInt.self, capacity: Self.hitCap * Self.hitSlots)
        let count = min(FreeWatch.hitCount.load(ordering: .relaxed), Self.hitCap)
        return (0..<count).map { h in
            let row = hitBuf + h * Self.hitSlots
            let frames = (0..<FreeWatch.depth).compactMap { f -> String? in
                guard row[3 + f] != 0 else { return nil }
                return Self.symbol(UnsafeRawPointer(bitPattern: row[3 + f])!)
            }
            if row[0] == FreeWatch.dirtyOwner {
                return Hit(secret: "solto sem zerar", address: row[1], region: "byte +\(row[2]) não zero", frames: frames)
            }
            let zone = UnsafePointer<malloc_zone_t>(bitPattern: row[2])
            let name = zone.flatMap { $0.pointee.zone_name.map { String(cString: $0) } } ?? "zona desconhecida"
            return Hit(secret: "solto fora da zona zeradora", address: row[1], region: name, frames: frames)
        }
    }

    /// O que o alocador de verdade recebeu de um bloco acompanhado (`follow`).
    public enum Arrival: Equatable, Sendable { case notYet, zeroed, dirty }

    /// Acompanha o bloco que começa em `block` até o alocador de verdade — a primeira chegada dele à conferência, sem a vigília e
    /// sem o gancho do libmalloc (o caminho do `free` como na produção). Devolve a vaga (até 8 ao mesmo tempo), que `arrival` lê.
    public static func follow(_ block: UnsafeRawPointer) -> Int {
        _ = FreeWatch.ready
        followLock.lock(); defer { followLock.unlock() }
        let f = FreeWatch.followed!
        for k in 0..<FreeWatch.followSlots where f[2 * k] == 0 {
            f[2 * k + 1] = 0
            f[2 * k] = UInt(bitPattern: block)
            return k
        }
        preconditionFailure("as 8 vagas de acompanhamento estão ocupadas")
    }

    /// O que chegou do bloco da vaga `slot`, e a vaga volta a ficar livre.
    public static func arrival(_ slot: Int) -> Arrival {
        followLock.lock(); defer { followLock.unlock() }
        let f = FreeWatch.followed!
        let state = f[2 * slot + 1]
        f[2 * slot] = 0
        f[2 * slot + 1] = 0
        return state == 0 ? .notYet : state == 1 ? .zeroed : .dirty
    }

    private static let followLock = NSLock()

    /// Entrega `block` à conferência como se ele chegasse ao alocador agora (sem soltá-lo): o controle de que ela acha o bloco que
    /// chega com conteúdo — a zeragem sempre zera antes, e só um defeito dela faria um chegar assim.
    public static func arrive(_ block: UnsafeMutableRawPointer, count: Int) {
        _ = FreeWatch.ready
        FreeWatch.arrived(block, count)
    }

    // MARK: - A varredura

    /// Varre a memória gravável do processo e devolve os pedaços de segredo achados fora da página do oráculo. A varredura roda no fio
    /// do oráculo; quem chama só espera, e a pilha dele se lê inteira — com o resíduo da operação que acabou de rodar no mesmo nível.
    /// No fio de quem chama, só o que fazia no `60b39603b` (a trava, a variável do resultado e a entrega ao fio): tudo o que roda ali
    /// antes de bloquear escreve na pilha morta que a varredura lê, e cobre o resíduo que ela existe para achar (TASK-116, 24/11: o
    /// prólogo do `6c1d6267c`, que lia a pilha e o quadro aqui, alargou essa pegada). De quem chama, o fio do oráculo situa a pilha pelo
    /// endereço da variável do resultado (`callerOf`); a pegada se prende contra `referenceScan` (`ProcessMemoryOracleTests`).
    public func scan() -> [Hit] {
        enter(); defer { lock.unlock() }
        var hits: [Hit] = []
        worker.run { hits = self.scanHere(self.callerOf(&hits)) }
        return hits
    }

    /// A régua da pegada (TASK-116, 24/11): a varredura com o lado de quem chama CONGELADO como era no `60b39603b`, a mesma busca. Não
    /// muda junto com `scan()`: o teste da pegada mede as duas na mesma pilha, e a `scan()` não pode escrever mais fundo que esta. Mudar
    /// uma linha da `scan()` no fio de quem chama reprova o teste; mudar esta junto aparece no diff da régua. Só para esse teste.
    public func referenceScan() -> [Hit] {
        enter(); defer { lock.unlock() }
        var hits: [Hit] = []
        worker.run { hits = self.scanHere(self.callerOf(&hits)) }
        return hits
    }

    /// A memória que a varredura lê, entregue trecho a trecho, no fio do oráculo — o mesmo percurso, sem a busca: para o censo da
    /// coincidência do oráculo do app (`ChanceCensus`, G4, rodada 21, achado 7), que conta quantas vezes um segredo de texto bateria
    /// por acaso com o que o processo já tem na memória. Devolve o que não se leu, como a varredura (`scan` o acusa): um censo que
    /// pulou um trecho conta menos do que há (G4, onda 4, C4 (e)).
    @discardableResult
    public func eachScannedChunk(_ body: (UnsafeRawBufferPointer) -> Void) -> [(address: UInt, detail: String)] {
        enter(); defer { lock.unlock() }
        var unread: [(address: UInt, detail: String)] = []
        worker.run {
            let mark = self.used
            defer { self.used = mark }
            unread = self.walk { bytes, count, _, _ in body(UnsafeRawBufferPointer(start: bytes, count: count)) }
        }
        return unread
    }

    /// A varredura, no fio do oráculo: a busca em cada trecho do percurso.
    private func scanHere(_ caller: Caller) -> [Hit] {
        // a tabela e o rascunho desta varredura voltam à página no fim (os achados saem em `Hit`): sem isso, cada varredura gastava
        // mais de 1 MiB da página, e poucas seguidas a enchiam (medido 28/09: o cenário da leitura, com dez varreduras, parou ali)
        let mark = used
        defer { used = mark }
        let (head, degenerate, detail, rest) = buildTable()
        lastSearchedByTheRest = rest.sorted { $0.key < $1.key }.map { (secrets[$0.key].name, $0.value, secrets[$0.key].count) }
        let n = Int(head[0])
        let filter = UnsafePointer<UInt64>(bitPattern: head[1])!, words = UnsafePointer<UInt64>(bitPattern: head[2])!
        let owners = UnsafePointer<Int>(bitPattern: head[3])!
        var found: [(entry: Int, address: UInt, region: String)] = []
        let unread = walk { bytes, count, address, region in
            Self.search(bytes, count, filter, words, owners, n) { found.append(($0, address + ($1 - UInt(bitPattern: bytes)), region)) }
        }
        let kept = runs(found)
        let sites = stackSites(kept.filter { $0.region == "pilha" }, caller)
        return kept.map {
            Hit(secret: secrets[$0.owner].name, address: $0.address, region: $0.region, frames: [], stack: sites[Place(owner: $0.owner, address: $0.address)])
        }
            + unread.map { Hit(secret: Self.unreadName, address: $0.address, region: $0.detail, frames: []) }
            + degenerate.sorted { $0.key < $1.key }.map {
                Hit(secret: Self.degenerateName(secrets[$0.key].name, times: $0.value), address: 0, region: Self.degenerateRegion(detail[$0.key]!, size: secrets[$0.key].count), frames: [])
            }
    }

    /// O percurso da varredura, no fio do oráculo: a memória gravável do processo, região a região, só as páginas tocadas, lidas
    /// para o rascunho e entregues a `visit` (os bytes, quantos, o endereço de onde vieram e a região); pula a página do oráculo e a
    /// pilha desse fio (as duas regiões com os bytes dos segredos). Devolve o que não se leu.
    private func walk(_ visit: (_ bytes: UnsafeRawPointer, _ count: Int, _ address: UInt, _ region: String) -> Void)
        -> [(address: UInt, detail: String)] {
        let scratch = page + reserve(Self.scratchSize)
        let own = [UInt(bitPattern: page)..<(UInt(bitPattern: page) + UInt(capacity)), worker.mapping]
        let vmPage = Int(getpagesize())
        // o que a varredura não leu (a enumeração que parou antes do fim, as páginas que o `mincore` não deu, a leitura que falhou ou
        // veio curta): vira um achado, e o cenário que pede nada sobrando reprova — sem isso, o que não se leu passava por limpo (G4,
        // rodada 20, achado 2, e rodada 21, achado 4). O que outro fio desmapeou no meio da varredura não guarda mais nada, e não conta
        // (`firstMapped`)
        var unread: [(address: UInt, detail: String)] = []
        // um trecho lido para o rascunho e entregue: quantos bytes vieram
        func readAndVisit(_ from: UInt, _ count: UInt, _ region: String) -> UInt {
            let got = UInt(max(0, min(memory.read(from, Int(count), scratch), Int(count))))
            visit(UnsafeRawPointer(scratch), Int(got), from, region)
            return got
        }
        var address: vm_address_t = 0
        var depth: natural_t = 0
        while true {
            var size: vm_size_t = 0
            var info = vm_region_submap_info_data_64_t()
            let kr = memory.region(&address, &size, &depth, &info)
            // o fim do espaço de endereços é o `KERN_INVALID_ADDRESS`; outro código para a enumeração antes dele, e o resto não se leu
            guard kr == KERN_SUCCESS else {
                if kr != KERN_INVALID_ADDRESS { unread.append((UInt(address), "a enumeração das regiões parou (kern_return \(kr))")) }
                break
            }
            if info.is_submap != 0 { depth += 1; continue }
            var advance = true   // a região cujo começo sumiu antes do `mincore` segue do que ficou dela
            defer { if advance { address += size } }
            guard info.protection & VM_PROT_READ != 0, info.protection & VM_PROT_WRITE != 0 else { continue }
            let start = UInt(address), end = UInt(address + size)
            // as regiões do oráculo (a página e a pilha do fio dele), cada uma um `mmap` próprio: uma região que cruze uma delas é dela
            // inteira (medido 28/09: um `mmap` anônimo logo depois da página fica numa região própria — `neighborOfThePage`); uma
            // juntada a um vizinho derruba a varredura, que pularia o vizinho junto
            if let o = own.first(where: { start < $0.upperBound && end > $0.lowerBound }) {
                precondition(start >= o.lowerBound && end <= o.upperBound, "uma região do oráculo juntada a outra: a varredura pularia o vizinho")
                continue
            }
            let region = Self.tagName(info.user_tag)
            let pages = Int((end - start) / UInt(vmPage))
            var vec = [CChar](repeating: 0, count: pages)
            guard memory.residency(start, Int(end - start), &vec) == 0 else {
                if let next = firstMapped(start, end) {   // nil: sumiu toda, e a enumeração segue
                    if next == start {
                        unread.append((start, "\(region), \(end - start) bytes"))
                    } else {
                        address = vm_address_t(next)   // sumiu o começo: a enumeração segue do que ficou (sempre adiante)
                        advance = false
                    }
                }
                continue
            }
            var i = 0
            while i < pages {   // só as páginas tocadas: a nunca tocada é zero, e lê-la a alocaria
                guard Int32(vec[i]) & (MINCORE_INCORE | MINCORE_PAGED_OUT) != 0 else { i += 1; continue }
                var j = i
                while j < pages, Int32(vec[j]) & (MINCORE_INCORE | MINCORE_PAGED_OUT) != 0 { j += 1 }
                // lida pela `memory.read` (a de produção, `readProcessMemory`) para o rascunho da página (pulada), em trechos que se
                // sobrepõem em 8 bytes; o que um trecho não trouxe se relê uma vez, a partir da primeira posição que segue mapeada (7
                // bytes antes dela, para a janela que a cruza), e o que ainda não vem é achado
                var at = start + UInt(i * vmPage)
                let runEnd = start + UInt(j * vmPage)
                while true {
                    let want = min(UInt(Self.scratchSize), runEnd - at), stop = at + want
                    let got = readAndVisit(at, want, region)
                    if got < want, let next = firstMapped(at + got, stop) {
                        let from = next == at + got && got >= 7 ? next - 7 : next
                        let again = readAndVisit(from, stop - from, region)
                        if again < stop - from { unread.append((from + again, "\(region), \(stop - from - again) bytes")) }
                    }
                    if stop >= runEnd { break }
                    at = stop - 8
                }
                i = j
            }
        }
        return unread
    }

    /// A primeira posição mapeada em [from, to), ou nil. O que outro fio desmapeou no meio da varredura — entre a enumeração e o
    /// `mincore`, ou entre o `mincore` e a leitura — não guarda mais nada e não é "não lido"; o que segue mapeado e não se leu, sim.
    /// Medido 29/09: em duas das rodadas do `unreadIsReported` sem este filtro, o controle, com o acesso de produção, achou leituras que
    /// falharam no heap (336 KiB numa; 1 MiB e 352 KiB noutra); pela forma, a corrida com outro fio que solta memória (a causa não foi
    /// verificada). Sem resposta da enumeração (um código que não é o do fim), conta como mapeado: o não lido aparece.
    private func firstMapped(_ from: UInt, _ to: UInt) -> UInt? {
        var probe = vm_address_t(from), size: vm_size_t = 0, depth: natural_t = 0
        var info = vm_region_submap_info_data_64_t()
        let kr = memory.region(&probe, &size, &depth, &info)
        guard kr == KERN_SUCCESS else { return kr == KERN_INVALID_ADDRESS ? nil : from }
        let begin = max(UInt(probe), from)
        return begin < to ? begin : nil
    }

    // MARK: - Onde mora um achado (TASK-129 A8: o relato das sondas do áudio)

    /// Um buffer NOSSO que o teste registrou: o nome, o endereço e o tamanho que ele tinha no registro. O relato diz se um achado cai dentro da
    /// faixa; depois de solto, a mesma faixa pode ser de outro dono: «dentro» quer dizer na faixa registrada, não «ainda vivo».
    public struct OwnBuffer: Equatable, Sendable {
        public let name: String
        public let base: UInt
        public let count: Int
        public init(name: String, base: UInt, count: Int) {
            self.name = name
            self.base = base
            self.count = count
        }
    }

    /// A região da VM que contém um endereço: a base, o tamanho, o `user_tag` e a proteção que o sistema informa (`vm_region_recurse_64`).
    public struct Region: Equatable, Sendable {
        public let base: UInt
        public let size: UInt
        public let tag: UInt32
        public let protection: vm_prot_t
        public init(base: UInt, size: UInt, tag: UInt32, protection: vm_prot_t = 0) {
            self.base = base
            self.size = size
            self.tag = tag
            self.protection = protection
        }
    }

    private var ownBuffers: [OwnBuffer] = []
    private let ownLock = NSLock()

    /// Registra um buffer nosso (só o endereço e o tamanho; o conteúdo não se lê). Não toma a trava do oráculo: chama-se de qualquer fio, também de
    /// dentro de um `fill` (o decodificador do oráculo roda no fio dele). O mesmo endereço não se registra duas vezes (o dublê o vê a cada pacote).
    public func registerOwn(_ name: String, base: UnsafeRawPointer, count: Int) {
        let buffer = OwnBuffer(name: name, base: UInt(bitPattern: base), count: count)
        ownLock.withLock { ownBuffers = Self.appendingOwn(buffer, to: ownBuffers) }
    }

    /// Os buffers nossos registrados, na ordem do registro.
    public var registeredOwn: [OwnBuffer] { ownLock.withLock { ownBuffers } }

    /// Onde um achado cai entre os buffers nossos registrados (`ownership(of:among:)`).
    public func ownership(of address: UInt) -> String { Self.ownership(of: address, among: registeredOwn) }

    /// A lista com o buffer novo no fim; o endereço já registrado fica com o primeiro registro.
    public static func appendingOwn(_ buffer: OwnBuffer, to list: [OwnBuffer]) -> [OwnBuffer] {
        list.contains { $0.base == buffer.base } ? list : list + [buffer]
    }

    /// «dentro do buffer nosso «nome» (+deslocamento de tamanho B)», o primeiro registrado cuja faixa `[base, base + count)` contém o endereço; senão,
    /// «fora de todo buffer nosso registrado (n registrado(s))» — com n = 0, o relato mostra que nada foi registrado.
    public static func ownership(of address: UInt, among buffers: [OwnBuffer]) -> String {
        if let b = buffers.first(where: { address >= $0.base && address - $0.base < UInt(max(0, $0.count)) }) {
            return "dentro do buffer nosso «\(b.name)» (+\(address - b.base) de \(b.count) B)"
        }
        return "fora de todo buffer nosso registrado (\(buffers.count) registrado(s))"
    }

    /// Se o bloco que o `malloc_size` deu (`start`, `size`) cobre o endereço achado E cabe inteiro na região dele. A zona que reivindica o ponteiro
    /// responde `size` também para ponteiros de DENTRO da região dela (medido 17/11 no relato da sonda S4 da TASK-129 A8, a `probePlaybackPathOnly` do
    /// `AppMemoryOracleTests`: blocos de 10¹⁷–10¹⁸ B em `caulk::audio_buffer_resource`; o valor fica no `blockFitsOnlyInsideItsRegion`); o
    /// tamanho que passa da região não é de bloco nenhum.
    public static func blockFits(start: UInt, size: Int, covering address: UInt, in region: Region) -> Bool {
        guard size > 0, start <= address else { return false }
        let (end, past) = start.addingReportingOverflow(UInt(size))
        let (regionEnd, regionPast) = region.base.addingReportingOverflow(region.size)
        guard !past, !regionPast, address < end else { return false }
        return start >= region.base && end <= regionEnd
    }

    /// A região que contém `address` (descendo nos submapas), ou nil se o endereço não está mapeado.
    public static func region(containing address: UInt, memory: MemoryAccess = .live) -> Region? {
        var depth: natural_t = 0
        for _ in 0..<16 {
            var probe = vm_address_t(address), size: vm_size_t = 0
            var info = vm_region_submap_info_data_64_t()
            guard memory.region(&probe, &size, &depth, &info) == KERN_SUCCESS else { return nil }
            if info.is_submap != 0 { depth += 1; continue }
            guard UInt(probe) <= address, address - UInt(probe) < UInt(size) else { return nil }
            return Region(base: UInt(probe), size: UInt(size), tag: info.user_tag, protection: info.protection)
        }
        return nil
    }

    /// A região no relato: a faixa, o tamanho e a tag numérica com o nome que a varredura dá a ela.
    public static func describe(_ r: Region) -> String {
        "região 0x\(String(r.base, radix: 16))–0x\(String(r.base &+ r.size, radix: 16)) (\(r.size) B, user_tag \(r.tag): \(tagName(r.tag)))"
    }

    // MARK: - De quem era o quadro (TASK-116, 24/11: o resíduo na pilha do fio principal sem dono)

    /// Um achado da varredura numa pilha, situado: o trecho seguido da cópia (as janelas do mesmo segredo lado a lado são um achado só), a
    /// pilha que o contém e de quem ela é, a forma do texto e os endereços de código da vizinhança. O quadro de uma função guarda as
    /// variáveis dela, e o quadro de quem ela chamou, logo ABAIXO (a pilha cresce para baixo), guarda o endereço de retorno para DENTRO
    /// dela: o primeiro endereço de código abaixo do trecho aponta a função provável do quadro; o primeiro acima, quem a chamou. É
    /// provável, não certo: um quadro morto pode ter sido coberto em parte, e um ponteiro de função guardado numa variável também cai num
    /// mapeamento executável; por isso a vizinhança vai inteira no relato. Do texto, só a forma e as 2 primeiras letras.
    public struct StackSite: Hashable, Sendable {
        /// Uma palavra de 8 bytes da vizinhança cujo valor cai num mapeamento executável: onde ela mora na pilha e o endereço de código.
        public struct CodeWord: Hashable, Sendable {
            public let at: UInt
            public let target: UInt
        }
        /// O trecho seguido da cópia, [início, fim).
        public let run: Range<UInt>
        /// A pilha que o contém, [base, topo): a do fio de quem varre, ou a região da VM quando é de outro fio.
        public let stack: Range<UInt>
        /// De quem é a pilha.
        public let thread: String
        /// O trecho está abaixo do quadro de quem varre (pilha morta); nil na pilha de outro fio.
        public let dead: Bool?
        /// A forma do texto: «UTF-16» (a do Foundation, do TextKit e do Core Text), «8 bits» (a `String` do Swift guarda UTF-8) ou «mista».
        public let encoding: String
        /// As 2 primeiras letras do trecho: dizem qual pedaço do segredo ficou, e nada mais do texto sai.
        public let prefix: String
        /// Os endereços de código da vizinhança, do mais fundo ao mais alto.
        public let code: [CodeWord]
        /// O primeiro endereço de código abaixo do trecho: o retorno para dentro da função provável do quadro.
        public var frameOwner: CodeWord? { code.filter { $0.at < run.lowerBound }.max { $0.at < $1.at } }
        /// O primeiro acima: o retorno para dentro de quem chamou essa função.
        public var caller: CodeWord? { code.filter { $0.at >= run.upperBound }.min { $0.at < $1.at } }
    }

    /// Quantos bytes de cada lado do trecho a vizinhança lê.
    public static let stackSiteRadius = 2048
    /// Os bits do endereço (o ponteiro assinado do arm64e leva a assinatura acima deles).
    private static let addressBits: UInt = (1 << 47) - 1

    /// A pilha de quem chama a varredura e o quadro dele, situados do fio do oráculo (`callerOf`).
    fileprivate struct Caller {
        let stack: Range<UInt>
        let frame: UInt
        let isMain: Bool
    }

    /// Quem chamou a varredura, situado NO FIO DO ORÁCULO, sem nenhuma chamada a mais no de quem chama (TASK-116, 24/11, a pegada):
    /// `local` é a variável do resultado da `scan()`, que a closure da entrega captura pelo endereço, no quadro de quem chama. O quadro é
    /// esse endereço (a pilha morta, abaixo dele); a pilha é a região da VM que o contém, em qualquer fio (a de um fio criado pelo
    /// `pthread` vai até o `pthread_t`, que mora logo acima da pilha: a distância «do topo» do relato sai maior que a real nesse caso), e
    /// por ela não se sabe se o fio é o principal (`isMain` falso). Sem região, nenhum achado se diz deste fio («outro fio»).
    /// O `pthread_main_thread_np` de antes não é público no SDK do iOS (não compilou no Mac, 24/11). A pilha exata, pelos fios da tarefa,
    /// fica no `#if` abaixo, desligada: `task_threads`, `pthread_from_mach_thread_np`, `mach_port_deallocate` e `vm_deallocate` não têm
    /// uso anterior compilado neste repositório (não provados no SDK). Ligá-la é trocar o `false` por `true`, e o Mac prova.
    private func callerOf(_ local: inout [Hit]) -> Caller {
        let frame = withUnsafeMutablePointer(to: &local) { UInt(bitPattern: $0) }
#if false   // a pilha exata pelos fios da tarefa: o fio cuja faixa contém o quadro; o principal é o primeiro da lista (convenção do sistema, não garantia)
        var threads: thread_act_array_t?
        var count: mach_msg_type_number_t = 0
        if task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads {
            defer {
                for i in 0..<Int(count) { _ = mach_port_deallocate(mach_task_self_, threads[i]) }
                _ = vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: threads)), vm_size_t(Int(count) * MemoryLayout<thread_act_t>.stride))
            }
            for i in 0..<Int(count) {
                guard let thread = pthread_from_mach_thread_np(threads[i]) else { continue }
                let top = UInt(bitPattern: pthread_get_stackaddr_np(thread))
                let stack = (top - UInt(pthread_get_stacksize_np(thread)))..<top
                if stack.contains(frame) { return Caller(stack: stack, frame: frame, isMain: i == 0) }
            }
        }
#endif
        let stack = Self.region(containing: frame, memory: memory).map { $0.base..<($0.base &+ $0.size) } ?? frame..<frame
        return Caller(stack: stack, frame: frame, isMain: false)
    }

    /// Os achados na pilha agrupados em trechos seguidos (do mesmo segredo, janelas a até 8 bytes uma da outra), cada trecho situado uma
    /// vez. No fio do oráculo: a pilha de quem chama está parada como a operação a deixou.
    private func stackSites(_ places: [(owner: Int, address: UInt, region: String)], _ caller: Caller) -> [Place: StackSite] {
        var sites: [Place: StackSite] = [:]
        for (owner, group) in Dictionary(grouping: places, by: { $0.owner }) {
            let addresses = group.map { $0.address }.sorted()
            var start = 0
            while start < addresses.count {
                var end = start
                while end + 1 < addresses.count, addresses[end + 1] - addresses[end] <= 8 { end += 1 }
                let site = stackSite(addresses[start]..<(addresses[end] + 8), caller)
                for address in addresses[start...end] { sites[Place(owner: owner, address: address)] = site }
                start = end + 1
            }
        }
        return sites
    }

    /// Um trecho situado: a vizinhança lida para a página do oráculo (que a varredura pula: os bytes do trecho são do segredo), as palavras
    /// de 8 bytes cujo valor cai num mapeamento executável, e a forma do texto pelos bytes do próprio trecho.
    private func stackSite(_ run: Range<UInt>, _ caller: Caller) -> StackSite {
        let ours = caller.stack.contains(run.lowerBound)
        let stack = ours ? caller.stack : (Self.region(containing: run.lowerBound, memory: memory).map { $0.base..<($0.base &+ $0.size) } ?? run)
        let radius = UInt(Self.stackSiteRadius)
        let from = max(stack.lowerBound, (run.lowerBound & ~7) &- radius)
        let to = min(stack.upperBound, ((run.upperBound + 7) & ~7) &+ radius)
        let buffer = page + reserve(Int(to - from))
        let got = UInt(max(0, min(memory.read(from, Int(to - from), buffer), Int(to - from))))
        var code: [StackSite.CodeWord] = []
        var at = from
        while at + 8 <= from + got {
            defer { at += 8 }
            guard at + 8 <= run.lowerBound || at >= run.upperBound else { continue }   // as palavras do trecho são o texto
            let word = buffer.load(fromByteOffset: Int(at - from), as: UInt.self) & Self.addressBits
            guard word >= 1 << 32, let r = Self.region(containing: word, memory: memory), r.protection & VM_PROT_EXECUTE != 0 else { continue }
            code.append(StackSite.CodeWord(at: at, target: word))
        }
        let form = run.upperBound <= from + got
            ? Self.textForm(UnsafeRawBufferPointer(start: buffer + Int(run.lowerBound - from), count: Int(run.upperBound - run.lowerBound)))
            : (encoding: "não lida", prefix: "")
        let thread = ours ? (caller.isMain ? "o fio de quem varre (o principal)" : "o fio de quem varre") : "outro fio (a região da pilha)"
        return StackSite(run: run, stack: stack, thread: thread, dead: ours ? run.upperBound <= caller.frame : nil,
                         encoding: form.encoding, prefix: form.prefix, code: code)
    }

    /// A forma de um trecho de texto pelos bytes: UTF-16 (de letras ASCII) quando os bytes de uma paridade são todos zero e os da outra,
    /// nenhum; 8 bits quando nenhum é zero; senão, mista. E as 2 primeiras letras («·» fora do ASCII visível). Sem cópia do trecho: o
    /// que se lê fica em duas letras.
    public static func textForm(_ bytes: UnsafeRawBufferPointer) -> (encoding: String, prefix: String) {
        func visible(_ b: UInt8) -> String { (0x21...0x7E).contains(b) ? String(UnicodeScalar(b)) : "·" }
        if bytes.count >= 4 {
            for zero in 0...1 {
                var i = 0
                while i < bytes.count, (bytes[i] == 0) == (i % 2 == zero) { i += 1 }
                if i == bytes.count { return ("UTF-16", visible(bytes[1 - zero]) + visible(bytes[3 - zero])) }
            }
        }
        if bytes.count >= 2, !bytes.contains(0) { return ("8 bits", visible(bytes[0]) + visible(bytes[1])) }
        return ("mista", "")
    }

    /// Um endereço de código pelo `dladdr`: a imagem e o deslocamento nela (o que o `atos` resolve depois, com os símbolos do sistema) e o
    /// símbolo mais próximo, com o deslocamento. No cache compartilhado do sistema o `dladdr` só vê os símbolos exportados: o nome pode ser
    /// o de uma função vizinha; o deslocamento na imagem, não.
    public static func codeName(_ address: UInt) -> String {
        var info = Dl_info()
        guard let p = UnsafeRawPointer(bitPattern: address), dladdr(p, &info) != 0,
              let file = info.dli_fname as UnsafePointer<CChar>?, let base = info.dli_fbase as UnsafeMutableRawPointer? else {
            return "0x\(String(address, radix: 16)) (fora das imagens carregadas)"
        }
        let image = String(cString: file).split(separator: "/").last.map(String.init) ?? "?"
        let start = info.dli_saddr as UnsafeMutableRawPointer?
        let offset = start.map { "+\(address - UInt(bitPattern: $0))" } ?? ""
        return "\(image)+0x\(String(address - UInt(bitPattern: base), radix: 16)) \(symbol(p))\(offset)"
    }

    /// O relato de um trecho situado: onde (o trecho, o tamanho, a forma e as 2 letras; de quem é a pilha, morta ou viva, e as distâncias ao
    /// topo e à base dela), a função provável do quadro e quem a chamou, e a vizinhança (até 8 endereços de código de cada lado).
    public static func describe(_ site: StackSite) -> String {
        func hex(_ v: UInt) -> String { "0x" + String(v, radix: 16) }
        func near(_ w: StackSite.CodeWord) -> String {
            let distance = w.at < site.run.lowerBound ? "−\(site.run.lowerBound - w.at)" : "+\(w.at - site.run.upperBound)"
            return "\(distance) B: \(codeName(w.target))"
        }
        let state = site.dead.map { $0 ? "morta (abaixo do quadro de quem varre)" : "viva (no quadro de quem varre ou acima)" } ?? "de outro fio"
        let below = site.code.filter { $0.at < site.run.lowerBound }.sorted { $0.at > $1.at }.prefix(8).map(near)
        let above = site.code.filter { $0.at >= site.run.upperBound }.sorted { $0.at < $1.at }.prefix(8).map(near)
        let none = "nenhum em \(stackSiteRadius) B"
        return ["pilha \(hex(site.run.lowerBound))–\(hex(site.run.upperBound)) (\(site.run.count) B, \(site.encoding), começa por «\(site.prefix)»): "
                    + "\(site.thread), \(state); a \(site.stack.upperBound &- site.run.upperBound) B do topo e \(site.run.lowerBound &- site.stack.lowerBound) B "
                    + "da base da pilha \(hex(site.stack.lowerBound))–\(hex(site.stack.upperBound))",
                "  a função provável do quadro (o 1º endereço de código abaixo): \(site.frameOwner.map(near) ?? none)",
                "  quem a chamou (o 1º acima): \(site.caller.map(near) ?? none)",
                "  abaixo, do mais perto ao mais longe: \(below.isEmpty ? none : below.joined(separator: " · "))",
                "  acima, do mais perto ao mais longe: \(above.isEmpty ? none : above.joined(separator: " · "))"].joined(separator: "\n")
    }

    /// Uma cópia de um segredo na memória: o segredo e a base (o endereço menos a posição da janela no segredo).
    private struct Copy: Hashable { let owner: Int, base: Int }
    /// Um achado que conta: o segredo e o endereço (duas janelas do mesmo endereço não contam duas vezes).
    private struct Place: Hashable { let owner: Int, address: UInt }

    /// Os achados que formam, com os vizinhos da MESMA cópia, um trecho seguido de pelo menos o `minimumRun` do segredo: as janelas
    /// de uma cópia vêm de byte em byte (e os trechos lidos se sobrepõem em 8 bytes — o mesmo endereço duas vezes não alonga o
    /// trecho). A MESMA cópia: as janelas têm a mesma base — duas janelas do segredo que não são seguidas nele, lado a lado na
    /// memória, têm bases diferentes e não somam (G4, rodada 19: a varredura as somava, e a prosa aleatória casava "docu" e "ment"
    /// com o "document" das frases do UIKit, em UTF-16).
    private func runs(_ found: [(entry: Int, address: UInt, region: String)]) -> [(owner: Int, address: UInt, region: String)] {
        var kept: [Place: (owner: Int, address: UInt, region: String)] = [:]
        let copies = Dictionary(grouping: found) { Copy(owner: $0.entry >> 32, base: Int(bitPattern: $0.address) &- ($0.entry & 0xFFFF_FFFF)) }
        for (copy, hits) in copies {
            let minimum = secrets[copy.owner].minimumRun
            let sorted = hits.sorted { $0.address < $1.address }
            var start = 0
            while start < sorted.count {
                var end = start
                while end + 1 < sorted.count, sorted[end + 1].address - sorted[end].address <= 8 { end += 1 }
                if Int(sorted[end].address - sorted[start].address) + 8 >= minimum {
                    for hit in sorted[start...end] { kept[Place(owner: copy.owner, address: hit.address)] = (copy.owner, hit.address, hit.region) }
                }
                start = end + 1
            }
        }
        return Array(kept.values)
    }

    /// O nome (Swift, demangled quando dá) da função que contém `address`.
    fileprivate static func symbol(_ address: UnsafeRawPointer) -> String {
        var info = Dl_info()
        guard dladdr(address, &info) != 0, let raw = info.dli_sname else { return "?" }
        typealias Demangle = @convention(c) (UnsafePointer<CChar>?, Int, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<Int>?, UInt32)
            -> UnsafeMutablePointer<CChar>?
        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "swift_demangle"),
           let out = unsafeBitCast(sym, to: Demangle.self)(raw, strlen(raw), nil, nil, 0) {
            defer { free(out) }
            return String(cString: out)
        }
        return String(cString: raw)
    }

    /// A busca num trecho: todo deslocamento; o filtro pelos 2 primeiros bytes, depois a palavra de 8 na lista ordenada. Os bytes se
    /// leem por um ponteiro de `UInt8` e se juntam à mão (little-endian, como o `loadUnaligned`): a leitura genérica não é especializada
    /// no Debug e custava minutos por varredura.
    fileprivate static func search(_ base: UnsafeRawPointer, _ len: Int, _ filter: UnsafePointer<UInt64>, _ words: UnsafePointer<UInt64>,
                                   _ owners: UnsafePointer<Int>, _ n: Int, _ found: (Int, UInt) -> Void) {
        guard len >= 8, n > 0 else { return }
        let b = base.assumingMemoryBound(to: UInt8.self)
        var i = 0
        while i <= len - 8 {
            let lo = UInt16(b[i]) | UInt16(b[i + 1]) << 8
            if filter[Int(lo >> 6)] & (1 << UInt64(lo & 63)) != 0 {
                var w: UInt64 = 0
                var k = 7
                while k >= 0 { w = w << 8 | UInt64(b[i + k]); k -= 1 }
                var low = 0, high = n
                while low < high {
                    let m = (low + high) / 2
                    if words[m] < w { low = m + 1 } else { high = m }
                }
                while low < n, words[low] == w {   // a mesma palavra em mais de um lugar dos segredos: cada lugar é uma cópia possível
                    found(owners[low], UInt(bitPattern: base) + UInt(i))
                    low += 1
                }
            }
            i += 1
        }
    }

    private static func tagName(_ tag: UInt32) -> String {
        switch Int32(tag) {
        case VM_MEMORY_MALLOC, VM_MEMORY_MALLOC_SMALL, VM_MEMORY_MALLOC_LARGE, VM_MEMORY_MALLOC_HUGE, VM_MEMORY_MALLOC_TINY,
             VM_MEMORY_MALLOC_NANO, VM_MEMORY_MALLOC_MEDIUM: return "heap"
        case VM_MEMORY_STACK: return "pilha"
        default: return "região \(tag)"
        }
    }
}

/// O fio do oráculo: todo trabalho que toca os bytes dos segredos (escrevê-los na página, montar a tabela, varrer) roda nele, com a
/// pilha num mapeamento só dele, que a varredura pula e que se zera ao fim. Antes a varredura rodava no fio de quem mede: para não
/// achar a si mesma, pulava a página da pilha em que o quadro dela estava e apagava 4 KiB abaixo dele — e assim não via, e apagava,
/// o resíduo de uma operação chamada no mesmo nível (medido 28/09, G4 rodada 14, achado 3: de nove plantios de 1,3 a 19,6 KiB abaixo
/// do ponto da varredura, intactos quando ela começou, ela achou um, e depois dela só esse seguia lá). Quem chama só espera num
/// semáforo: a pilha dele fica como a operação a deixou, fora os poucos quadros da espera. Nasce com o oráculo, antes do que se mede.
private final class OracleThread: @unchecked Sendable {
    /// O mapeamento da pilha do fio, a página de guarda (sem acesso, embaixo) inclusive.
    let mapping: Range<UInt>
    private let base: UnsafeMutableRawPointer
    private let guardSize = Int(getpagesize())
    private static let stackSize = 1 << 20
    private var job: (() -> Void)?
    /// A prioridade de quem chamou, que o fio assume enquanto roda o trabalho dele.
    private var qos = QOS_CLASS_DEFAULT
    private let go = DispatchSemaphore(value: 0)
    private let done = DispatchSemaphore(value: 0)
    private var thread: pthread_t?

    init() {
        let total = guardSize + Self.stackSize
        let p = mmap(nil, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        precondition(p != MAP_FAILED, "mmap da pilha do fio do oráculo")
        base = p!
        mapping = UInt(bitPattern: base)..<(UInt(bitPattern: base) + UInt(total))
        precondition(mprotect(base, guardSize, PROT_NONE) == 0, "a guarda da pilha do fio do oráculo")
        var attr = pthread_attr_t()
        precondition(pthread_attr_init(&attr) == 0)
        defer { pthread_attr_destroy(&attr) }
        precondition(pthread_attr_setstack(&attr, base + guardSize, Self.stackSize) == 0, "a pilha do fio do oráculo")
        // espera na prioridade mais baixa e roda cada trabalho na de quem o pediu (`runJob`): uma prioridade fixa inverte para um
        // lado ou para o outro — quem espera pelo fio pode ser o fio principal do app, e o fio espera quem chama (medido 28/09 pelo
        // Thread Performance Checker, nos dois sentidos)
        precondition(pthread_attr_set_qos_class_np(&attr, QOS_CLASS_BACKGROUND, 0) == 0, "a prioridade do fio do oráculo")
        let me = Unmanaged.passUnretained(self).toOpaque()
        precondition(pthread_create(&thread, &attr, { ctx in
            Unmanaged<OracleThread>.fromOpaque(ctx).takeUnretainedValue().loop()
            return nil
        }, me) == 0, "o fio do oráculo")
    }

    private func loop() {
        while true {
            go.wait()
            guard runJob() else { return }
            done.signal()
            _ = pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0)
        }
    }

    /// Roda o trabalho e solta a referência do fio a ele ANTES do aviso: quem chamou confere, ao sair do `withoutActuallyEscaping`,
    /// que ninguém mais segura a closure (medido 28/09: com a cópia do fio viva até depois do aviso, a conferência derrubava o
    /// processo — `workerHandsBackEveryCall`).
    @inline(never)
    private func runJob() -> Bool {
        guard let job else { return false }
        _ = pthread_set_qos_class_self_np(qos, 0)
        job()
        return true
    }

    /// Se quem chama É o fio do oráculo.
    var isCurrent: Bool { thread.map { pthread_equal($0, pthread_self()) != 0 } ?? false }

    /// Roda `work` no fio do oráculo e espera ele acabar.
    func run(_ work: () -> Void) {
        let mine = qos_class_self()
        qos = mine == QOS_CLASS_UNSPECIFIED ? QOS_CLASS_DEFAULT : mine
        withoutActuallyEscaping(work) { w in
            job = w
            go.signal()
            done.wait()
            job = nil
        }
    }

    /// Encerra o fio, zera a pilha dele e a devolve.
    func finish() {
        job = nil
        go.signal()
        if let thread { pthread_join(thread, nil) }
        precondition(mprotect(base, guardSize, PROT_READ | PROT_WRITE) == 0)
        _ = memset_s(base, guardSize + Self.stackSize, 0, guardSize + Self.stackSize)
        munmap(base, guardSize + Self.stackSize)
    }
}

/// O estado da vigília. As funções C rodam DENTRO do `free`, em qualquer fio, e não podem alocar nem chamar código genérico (a regra
/// das funções trocadas da `ZeroingAllocator`): escrevem os achados num buffer da página do oráculo.
private enum FreeWatch {
    @exclusivity(unchecked) nonisolated(unsafe) static var watching = false
    @exclusivity(unchecked) nonisolated(unsafe) static var hits: UnsafeMutablePointer<UInt>?
    @exclusivity(unchecked) nonisolated(unsafe) static var cap = 0
    /// Os achados da vigília, de vários fios: a vaga de cada um se reserva de uma vez (G4, rodada 20: o contador comum perdia achados).
    static let hitCount = Atomic<Int>(0)
    @exclusivity(unchecked) nonisolated(unsafe) static var slot: UnsafeMutablePointer<UnsafeRawPointer?>?
    /// Os blocos acompanhados (`follow`): o endereço e a primeira chegada (0 nenhuma, 1 zerado, 2 com conteúdo).
    @exclusivity(unchecked) nonisolated(unsafe) static var followed: UnsafeMutablePointer<UInt>?
    static let followSlots = 8
    /// A guarda de reentrada, por fio: o `backtrace` pode alocar e soltar por dentro (o desenrolador, na primeira vez), e cada `free`
    /// dele voltaria à vigília (medido 28/09: estourava a pilha). As vagas do `pthread_setspecific` já existem em cada fio.
    @exclusivity(unchecked) nonisolated(unsafe) static var reentry: pthread_key_t = 0
    static let dirtyOwner = UInt.max
    static let strayOwner = UInt.max - 1
    static let depth = 32

    /// A conferência, ligada UMA vez por processo: o observador da zeragem (`ZeroingAllocator.observer`), que recebe cada bloco logo
    /// depois de zerado, em toda zona, antes de ele voltar ao alocador.
    static let ready: Bool = {
        guard ZeroingAllocator.install() else { preconditionFailure("a zeragem no alocador não ligou") }
        precondition(pthread_key_create(&reentry, nil) == 0)
        let f = UnsafeMutablePointer<UInt>.allocate(capacity: 2 * followSlots)
        f.initialize(repeating: 0, count: 2 * followSlots)
        followed = f
        ZeroingAllocator.observer = { p, n in FreeWatch.arrived(p, n) }
        return true
    }()

    /// Um bloco chegando ao alocador de verdade: tem de estar zerado — INTEIRO, o maior entre o tamanho que a soltura informa e o do
    /// bloco (`malloc_size`: ainda alocado neste instante; não aloca nem solta): a soltura com o tamanho dito pelo chamador
    /// (`free_definite_size`) zerava só o que ele dizia, e a conferência dos mesmos bytes não via o resto (G4, rodada 20, achado 7).
    /// Lido só na vigília ou se acompanhado. Sem código genérico (a regra das funções trocadas da `ZeroingAllocator`).
    static func arrived(_ p: UnsafeMutableRawPointer, _ n: Int) {
        let a = UInt(bitPattern: p)
        var slot = -1
        if let f = followed {
            var k = 0
            while k < followSlots {
                if f[2 * k] == a && f[2 * k + 1] == 0 { slot = k; break }
                k += 1
            }
        }
        guard watching || slot >= 0 else { return }
        let dirtyAt = firstNonZero(p, max(n, malloc_size(p)))
        if slot >= 0, let f = followed { f[2 * slot + 1] = dirtyAt < 0 ? 1 : 2 }
        guard watching, dirtyAt >= 0, pthread_getspecific(reentry) == nil else { return }
        pthread_setspecific(reentry, UnsafeRawPointer(bitPattern: 1))
        defer { pthread_setspecific(reentry, nil) }
        record(dirtyOwner, UInt(bitPattern: p), UInt(dirtyAt))
    }

    /// O primeiro byte que não é zero, ou -1 (o bloco começa alinhado a 16).
    static func firstNonZero(_ p: UnsafeRawPointer, _ n: Int) -> Int {
        let words = p.assumingMemoryBound(to: UInt64.self), bytes = p.assumingMemoryBound(to: UInt8.self)
        var i = 0
        while i + 8 <= n && words[i / 8] == 0 { i += 8 }
        while i < n {
            if bytes[i] != 0 { return i }
            i += 1
        }
        return -1
    }

    typealias MallocHook = @convention(c) (UInt32, UInt, UInt, UInt, UInt, UInt32) -> Void

    /// O gancho `malloc_logger` do libmalloc: o bloco solto por uma zona que a zeragem não cobre (`ZeroingAllocator.covers`).
    static func installLogger() {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "malloc_logger") else {
            preconditionFailure("o gancho malloc_logger não existe neste libmalloc")
        }
        slot = sym.assumingMemoryBound(to: UnsafeRawPointer?.self)
        precondition(slot!.pointee == nil, "outro gancho do alocador já instalado")
        let hook: MallocHook = { type, arg1, arg2, _, _, _ in
            // MALLOC_LOG_TYPE_DEALLOCATE = 4 (o free e o bloco velho do realloc); com HAS_ZONE (8), a zona vem em arg1 e o ponteiro em arg2
            guard type & 4 != 0, FreeWatch.watching else { return }
            let zone = type & 8 != 0 ? arg1 : 0
            let ptr = type & 8 != 0 ? arg2 : arg1
            guard ptr != 0, !ZeroingAllocator.covers(zone), pthread_getspecific(FreeWatch.reentry) == nil else { return }
            pthread_setspecific(FreeWatch.reentry, UnsafeRawPointer(bitPattern: 1))
            defer { pthread_setspecific(FreeWatch.reentry, nil) }
            FreeWatch.record(FreeWatch.strayOwner, ptr, zone)
        }
        slot!.pointee = unsafeBitCast(hook, to: UnsafeRawPointer.self)
    }

    static func uninstallLogger() {
        slot?.pointee = nil
    }

    /// Um achado no buffer da página (o dono, o endereço, o detalhe e a pilha), sem alocar (o `backtrace` anda pelos ponteiros de
    /// quadro).
    static func record(_ owner: UInt, _ at: UInt, _ extra: UInt) {
        guard let hits else { return }
        let h = hitCount.add(1, ordering: .relaxed).oldValue
        if h < cap {
            let row = hits + h * ProcessMemoryOracle.hitSlots
            row[0] = owner
            row[1] = at
            row[2] = extra
            var f = 3
            while f < 3 + depth { row[f] = 0; f += 1 }
            _ = backtrace(UnsafeMutablePointer<UnsafeMutableRawPointer?>(OpaquePointer(row + 3)), Int32(depth))
        }
    }
}
