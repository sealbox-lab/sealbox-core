import Darwin
import Synchronization

/// A zeragem no ALOCADOR, para o processo inteiro (G4, 28/09 — o dono do projeto: "a zeragem independente do tipo, fazendo se tornar um
/// padrão de forma que não precisa discriminar quem deve ser zerado ou não, dado que se aplica a tudo e qualquer não zeragem passa a
/// se tornar uma falha"). Zerar variável por variável depende de lembrar e não alcança as cópias que o CryptoKit, o Foundation, o
/// Security, o runtime do Swift, o SwiftUI e o Core Animation fazem por dentro (medido pelo oráculo de memória). Aqui, TODO bloco que o
/// processo solta, em QUALQUER zona do `malloc`, é zerado antes de voltar ao alocador — qualquer tipo, qualquer biblioteca.
///
/// Só com API pública do `malloc.h` (medida 28/09 no simulador pela sonda `ZeroingProbe` e pelos testes): em cada zona registrada — a
/// padrão, a do SwiftUI ("AttributeGraph graph data"), a do Core Animation ("QuartzCore") e as que vierem —, as funções de soltura
/// da tabela (`free`, `free_definite_size`, `batch_free`, `realloc`, o `realloc` tipado e o `try_free_default`) são trocadas por
/// estas, que zeram o bloco inteiro (`memset_s`, o tamanho pela própria zona) e chamam a original, guardada numa tabela nossa. O
/// `try_free_default` é o caminho rápido do `free()`: o libmalloc o chama na PRIMEIRA zona da lista com qualquer ponteiro, e ela
/// solta o bloco dela sem passar pela tabela (`libmalloc-812.100.31`, `src/malloc.c`, `_free`, linhas 2771–2790; medido: sem trocá-lo,
/// o bloco do `free()` não passava pela zeragem). Com ele trocado em toda zona, a zeragem não depende de qual zona está na frente —
/// antes, uma zona nossa que só repassava ficava na frente pelo vaivém de registro, e uma zona padrão que voltasse à frente soltaria
/// sem zerar; e o vaivém, com o processo em uso, pode derrubar o processo (medido 28/09) — G4, achado 5 da rodada 13. O `realloc`
/// vira alocar, copiar e soltar: o conteúdo antigo nunca fica para trás num crescimento no lugar. Uma zona que se registre depois é
/// coberta pela primeira soltura coberta que, depois do registro, vir o contador de zonas do libmalloc (`malloc_num_zones`) mudar e
/// pegar a trava — a de qualquer fio.
///
/// Nas funções trocadas: nenhuma variável do Swift com a conferência de exclusividade, nenhum código genérico, nenhuma alocação (cada
/// uma estourou a pilha, medido 28/09: a conferência de exclusividade aloca o contexto do fio, e o genérico do Debug aloca por dentro,
/// e a alocação volta à soltura); a tabela se publica sob uma trava, DEPOIS da troca, por um atômico (liberação ao publicar, aquisição
/// ao ler).
/// A pilha não é do alocador: é o `StackScrub`. O que está vivo e em uso não é zerado por ninguém até ser solto.
@_spi(SealboxInternal) public enum ZeroingAllocator {
    /// O observador: o início do bloco e o tamanho, logo depois de zerado, antes de voltar ao alocador.
    public typealias Observer = @convention(c) (UnsafeMutableRawPointer, Int) -> Void
    typealias Free = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?) -> Void

    /// Liga a zeragem no processo — UMA vez, mesmo com vários fios chamando ao mesmo tempo (o `static let` do Swift se inicializa uma
    /// vez só, sob trava). Devolve se ligou: toda zona registrada coberta (uma que não se cobriu — a página da tabela que não abriu —
    /// desliga a promessa, e a fachada não nasce).
    @discardableResult
    @_spi(SealboxInternal) public static func install() -> Bool { once }

    /// A zona padrão de verdade — a primeira da lista quando a zeragem ligou (a `malloc_default_zone()` é a "virtual", que repassa a
    /// ela); nil se não ligou.
    @_spi(SealboxInternal) public static var defaultZone: UnsafeMutablePointer<malloc_zone_t>? { once ? firstAtInstall : nil }

    /// Toda zona registrada, agora, coberta (uma zona que se registra é coberta na primeira soltura coberta depois do registro).
    @_spi(SealboxInternal) public static var coversEveryZone: Bool { once && everyRegisteredCovered() }

    /// O observador dos testes (o oráculo de memória): recebe cada bloco logo depois de zerado, em toda zona. Nil na produção.
    @_spi(TestSupport) @exclusivity(unchecked) nonisolated(unsafe) public static var observer: Observer?

    /// Se a soltura por `zone` passa pela zeragem: a "virtual" do `malloc_default_zone()` (repassa à padrão) e toda zona coberta. Sem
    /// alocar (o oráculo a chama de dentro do `free`).
    @_spi(SealboxInternal) public static func covers(_ zone: UInt) -> Bool {
        zone != 0 && (zone == UInt(bitPattern: virtualDefault) || index(of: zone) >= 0)
    }

    /// A versão mais nova da tabela de zona (`malloc_zone_t`) cujas funções de soltura a zeragem conhece — a 16, a do `realloc`
    /// tipado. Uma zona mais nova pode trazer uma função de soltura que ninguém troca: o teste `everyZoneVersionIsKnown` cai e pede
    /// a revisão (G4, rodada 17).
    @_spi(SealboxInternal) public static let knownZoneVersion: UInt32 = 16

    /// Quantas zonas estão cobertas no lugar.
    @_spi(SealboxInternal) public static var coveredZones: Int { published.load(ordering: .acquiring) }

    nonisolated(unsafe) private static let once: Bool = installNow()

    @exclusivity(unchecked) nonisolated(unsafe) private static var firstAtInstall: UnsafeMutablePointer<malloc_zone_t>?
    @exclusivity(unchecked) nonisolated(unsafe) private static var virtualDefault: UnsafeMutablePointer<malloc_zone_t>?
    /// As zonas cobertas (o ponteiro de cada uma, como número) e, na mesma posição, a tabela original dela.
    @exclusivity(unchecked) nonisolated(unsafe) private static var zones: UnsafeMutablePointer<UInt>?
    @exclusivity(unchecked) nonisolated(unsafe) private static var originals: UnsafeMutablePointer<malloc_zone_t>?
    /// Quantas posições da tabela estão publicadas: uma zona só conta como coberta (`covers`, a busca) depois de a tabela dela estar
    /// trocada (G4, rodada 13, achado 2). Gravado com liberação por quem cobre, sob a trava; lido com aquisição por toda soltura.
    private static let published = Atomic<Int>(0)
    @exclusivity(unchecked) nonisolated(unsafe) private static var lock: UnsafeMutablePointer<os_unfair_lock>?
    /// O contador de zonas do libmalloc e o valor dele na última passada de cobertura.
    @exclusivity(unchecked) nonisolated(unsafe) private static var registered: UnsafePointer<UInt32>?
    /// Lido por toda soltura, fora da trava; gravado sob ela (G4, rodada 20: um `UInt32` comum, ao lado do `published` atômico).
    private static let seen = Atomic<UInt32>(0)
    private static let capacity = 64

    private static func installNow() -> Bool {
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS, count > 0, let addresses,
              let counter = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "malloc_num_zones") else { return false }
        firstAtInstall = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(addresses[0]))
        registered = UnsafePointer(counter.assumingMemoryBound(to: UInt32.self))
        let z = UnsafeMutablePointer<UInt>.allocate(capacity: capacity)
        z.initialize(repeating: 0, count: capacity)
        zones = z
        let o = UnsafeMutablePointer<malloc_zone_t>.allocate(capacity: capacity)
        o.initialize(repeating: malloc_zone_t(), count: capacity)
        originals = o
        let l = UnsafeMutablePointer<os_unfair_lock>.allocate(capacity: 1)
        l.initialize(to: os_unfair_lock())
        lock = l
        virtualDefault = malloc_default_zone()
        os_unfair_lock_lock(l)
        coverRegistered()
        os_unfair_lock_unlock(l)
        return everyRegisteredCovered()
    }

    /// Toda zona da lista do libmalloc, agora, coberta.
    private static func everyRegisteredCovered() -> Bool {
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS, count > 0, let addresses else { return false }
        var i = 0
        while i < Int(count) {
            if index(of: UInt(addresses[i])) < 0 { return false }
            i += 1
        }
        return true
    }

    // MARK: - A cobertura

    /// Cobre, no lugar, toda zona registrada ainda sem cobertura. Sob a trava. Roda de dentro de uma soltura: sem genérico e sem alocar.
    private static func coverRegistered() {
        guard let registered else { return }
        let before = registered.pointee
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var n: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &n) == KERN_SUCCESS, let addresses else { return }
        var i = 0
        while i < Int(n) {
            let z = UInt(addresses[i])
            if z != 0, index(of: z) < 0 { cover(UnsafeMutablePointer(bitPattern: z)!) }
            i += 1
        }
        seen.store(before, ordering: .releasing)
    }

    /// Guarda a tabela original de `z` e troca as funções de soltura dela pelas nossas. A página da tabela se abre para escrita e volta
    /// à proteção de antes. Não abriu ⇒ a zona fica sem cobertura (e o oráculo acusa a soltura por ela).
    private static func cover(_ z: UnsafeMutablePointer<malloc_zone_t>) {
        let i = published.load(ordering: .relaxed)   // só quem cobre grava, sob a trava
        guard i < capacity, let zones, let originals else { return }
        // a cópia registrada de uma zona coberta (o TSan, medido 04/10) já nasceu com a nossa troca: entra com a tabela ORIGINAL da
        // origem e não se troca de novo (a "original" dela seria a própria zeragem, e a soltura recursaria)
        if unsafeBitCast(z.pointee.free, to: UInt.self) == unsafeBitCast(coveredFree, to: UInt.self) {
            let k = copiedFrom(z)
            guard k >= 0 else { return }
            originals[i] = originals[k]
            zones[i] = UInt(bitPattern: z)
            published.store(i + 1, ordering: .releasing)
            return
        }
        let version = z.pointee.version
        // só os campos que a versão da zona tem (a tabela de uma zona antiga é mais curta que o `malloc_zone_t`)
        var o = malloc_zone_t()
        o.version = version
        o.size = z.pointee.size
        o.malloc = z.pointee.malloc
        o.free = z.pointee.free
        o.realloc = z.pointee.realloc
        o.batch_free = z.pointee.batch_free
        if version >= 6 { o.free_definite_size = z.pointee.free_definite_size }
        if version >= 13 { o.try_free_default = z.pointee.try_free_default }
        if version >= 16 {
            o.malloc_type_malloc = z.pointee.malloc_type_malloc
            o.malloc_type_realloc = z.pointee.malloc_type_realloc
        }
        guard o.size != nil, o.malloc != nil, o.free != nil else { return }
        // a tabela original fica na posição i ANTES da troca, mas só é publicada depois dela: uma soltura pela função trocada que
        // ainda não veja a posição espera na trava (que esta passada segura) e a acha em seguida; `covers(z)` nunca diz "coberta"
        // antes de a troca existir
        originals[i] = o
        zones[i] = UInt(bitPattern: z)
        let page = UInt(getpagesize())
        let start = UInt(bitPattern: z) & ~(page - 1)
        let span = Int(((UInt(bitPattern: z) + UInt(MemoryLayout<malloc_zone_t>.size) + page - 1) & ~(page - 1)) - start)
        let before = protection(at: start)
        guard mprotect(UnsafeMutableRawPointer(bitPattern: start), span, PROT_READ | PROT_WRITE) == 0 else {
            zones[i] = 0
            return
        }
        z.pointee.free = coveredFree
        if o.realloc != nil { z.pointee.realloc = coveredRealloc }
        if o.batch_free != nil { z.pointee.batch_free = coveredBatchFree }
        if version >= 6, o.free_definite_size != nil { z.pointee.free_definite_size = coveredFreeDefiniteSize }
        if version >= 13, o.try_free_default != nil { z.pointee.try_free_default = coveredTryFreeDefault }
        if version >= 16, o.malloc_type_realloc != nil, o.malloc_type_malloc != nil { z.pointee.malloc_type_realloc = coveredTypedRealloc }
        if before & VM_PROT_WRITE == 0 { _ = mprotect(UnsafeMutableRawPointer(bitPattern: start), span, before) }
        published.store(i + 1, ordering: .releasing)
    }

    /// A proteção atual da página em `address` (leitura e escrita, se não der para saber: não se fecha o que não se sabe se estava
    /// fechado).
    private static func protection(at address: UInt) -> vm_prot_t {
        var region = vm_address_t(address)
        var size: vm_size_t = 0
        var info = vm_region_basic_info_data_64_t()
        var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size)
        var object: mach_port_t = 0
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) {
                vm_region_64(mach_task_self_, &region, &size, VM_REGION_BASIC_INFO_64, $0, &infoCount, &object)
            }
        }
        return kr == KERN_SUCCESS && region <= address ? info.protection : PROT_READ | PROT_WRITE
    }

    // MARK: - As funções trocadas

    /// A posição de uma zona coberta na tabela, ou -1.
    @inline(__always)
    private static func index(of zone: UInt) -> Int {
        guard let zones else { return -1 }
        let n = published.load(ordering: .acquiring)
        var i = 0
        while i < n {
            if zones[i] == zone { return i }
            i += 1
        }
        return -1
    }

    /// A tabela original de uma zona coberta. A busca lê a publicação com aquisição (pareia com a liberação da `cover`); uma função
    /// trocada que rode antes de a posição dela ser publicada não a acha, e a trava — que a passada de cobertura segura até publicar
    /// — a faz esperar. A cópia bit a bit de uma zona coberta (o TSan a entrega pelo `malloc_create_zone`, medido 04/10: já com a
    /// nossa troca e sem registro) não está na tabela e se resolve pela origem; a zona sem origem para (antes, `originals[-1]`).
    private static func original(_ zone: UnsafeMutablePointer<malloc_zone_t>?) -> UnsafeMutablePointer<malloc_zone_t> {
        let key = UInt(bitPattern: zone)
        var i = index(of: key)
        if i < 0 {
            os_unfair_lock_lock(lock!)
            i = index(of: key)
            os_unfair_lock_unlock(lock!)
        }
        if i < 0, let zone { i = copiedFrom(zone) }
        guard i >= 0 else { preconditionFailure("zona sem tabela original") }
        return originals! + i
    }

    /// A posição da zona coberta de que `zone` é cópia bit a bit, ou -1: o `free` dela é o nosso e a posição tem a mesma versão, o
    /// mesmo `size` e o mesmo `malloc` (os campos que a zeragem não troca). Sem alocar, sem genérico.
    private static func copiedFrom(_ zone: UnsafeMutablePointer<malloc_zone_t>) -> Int {
        guard let originals, unsafeBitCast(zone.pointee.free, to: UInt.self) == unsafeBitCast(coveredFree, to: UInt.self) else { return -1 }
        let n = published.load(ordering: .acquiring)
        var i = 0
        while i < n {
            if originals[i].version == zone.pointee.version,
               unsafeBitCast(originals[i].size, to: UInt.self) == unsafeBitCast(zone.pointee.size, to: UInt.self),
               unsafeBitCast(originals[i].malloc, to: UInt.self) == unsafeBitCast(zone.pointee.malloc, to: UInt.self) { return i }
            i += 1
        }
        return -1
    }

    /// Se uma zona nova se registrou desde o último `seen`, cobre-a. Com `blocking == false` (o caminho após zerar), usa trava tentada:
    /// quem já a segura está cobrindo. Com `blocking == true` (`coveredTryFreeDefault` em `n == 0`), espera a cobertura em curso terminar
    /// antes de despachar o bloco para a zona dona, evitando soltura sem cobertura sob concorrência. Sem alocação nem genéricos.
    @inline(__always)
    private static func coverIfNeeded(blocking: Bool = false) {
        guard let registered, registered.pointee != seen.load(ordering: .acquiring), let lock else { return }
        if blocking {
            os_unfair_lock_lock(lock)
        } else {
            guard os_unfair_lock_trylock(lock) else { return }
        }
        coverRegistered()
        os_unfair_lock_unlock(lock)
    }

    /// O que toda soltura coberta faz antes de entregar o bloco à original: zera, avisa o observador e, se uma zona nova se registrou,
    /// cobre-a (a trava tentada: quem a segura já está cobrindo).
    @inline(__always)
    private static func release(_ p: UnsafeMutableRawPointer, _ n: Int) {
        if n > 0 { _ = memset_s(p, n, 0, n) }
        if let observe = observer { observe(p, n) }
        coverIfNeeded()
    }

    private static let coveredFree: Free = { zone, p in
        guard let p else { return }
        let o = ZeroingAllocator.original(zone)
        ZeroingAllocator.release(p, o.pointee.size!(zone, p))
        o.pointee.free!(zone, p)
    }

    /// O caminho rápido do `free()`: a primeira zona da lista o recebe com QUALQUER ponteiro — o bloco dela ela solta direto, sem passar
    /// pela tabela (medido 28/09: a função `free` trocada não via bloco nenhum); o de outra zona ela manda à dona. O bloco dela se zera
    /// aqui; o de outra, na soltura (trocada) da dona. Assim a zeragem não depende de qual zona está na frente (G4, achado 5 da
    /// rodada 13).
    private static let coveredTryFreeDefault: Free = { zone, p in
        guard let p else { return }
        let o = ZeroingAllocator.original(zone)
        let n = o.pointee.size!(zone, p)
        // RF2-F4-02: quando `n == 0` (bloco de outra zona), `coverIfNeeded(blocking: true)` cobre (ou espera concluir a cobertura em curso de) uma zona recém-registrada ANTES de `try_free_default` despachar para a dona.
        if n > 0 { ZeroingAllocator.release(p, n) } else { ZeroingAllocator.coverIfNeeded(blocking: true) }
        o.pointee.try_free_default!(zone, p)
    }

    private static let coveredFreeDefiniteSize: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?, Int)
        -> Void = { zone, p, n in
        guard let p else { return }
        let o = ZeroingAllocator.original(zone)
        // o tamanho é o que o chamador diz; zera-se o do bloco pela zona, se maior (G4, rodada 20, achado 7: zerava só o dito)
        let size = o.pointee.size!(zone, p)
        ZeroingAllocator.release(p, size > n ? size : n)
        o.pointee.free_definite_size!(zone, p, n)
    }

    private static let coveredBatchFree: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?,
                                                         UnsafeMutablePointer<UnsafeMutableRawPointer?>?, UInt32) -> Void = {
        zone, ptrs, count in
        guard let ptrs else { return }
        let o = ZeroingAllocator.original(zone)
        var k = 0
        while k < Int(count) {
            if let p = ptrs[k] { ZeroingAllocator.release(p, o.pointee.size!(zone, p)) }
            k += 1
        }
        o.pointee.batch_free!(zone, ptrs, count)
    }

    private static let coveredRealloc: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?, Int)
        -> UnsafeMutableRawPointer? = { zone, p, n in
        ZeroingAllocator.moving(zone, p, n, typed: false, 0)
    }

    private static let coveredTypedRealloc: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?, Int,
                                                            malloc_type_id_t) -> UnsafeMutableRawPointer? = { zone, p, n, t in
        ZeroingAllocator.moving(zone, p, n, typed: true, t)
    }

    /// O `realloc` que nunca deixa o conteúdo antigo: bloco novo pela original, cópia, o velho zerado e solto pela original.
    /// F4-02 (TASK-35): o tamanho é `size_t` no C e chega aqui como `Int`; acima de `Int.max` ele é negativo, e virava o bloco de 1 B com a
    /// cópia do tamanho pedido. O negativo falha como o bloco novo que a original não aloca (o `guard let fresh` abaixo): nil, com o bloco velho
    /// intacto. Sem bloco velho, o tamanho vai inteiro à original, como antes. B-07 (F7 do Lote B): o nil do negativo vem com o `errno =
    /// ENOMEM` do `realloc(3)` que não aloca, que a original poria se recebesse o pedido; o chamador C que lê o `errno` depois do NULL não
    /// recebe um valor velho.
    private static func moving(_ zone: UnsafeMutablePointer<malloc_zone_t>?, _ p: UnsafeMutableRawPointer?, _ n: Int, typed: Bool,
                               _ type: malloc_type_id_t) -> UnsafeMutableRawPointer? {
        let o = original(zone)
        guard let p else { return typed ? o.pointee.malloc_type_malloc!(zone, n, type) : o.pointee.malloc!(zone, n) }
        guard n >= 0 else { errno = ENOMEM; return nil }
        let size = n > 1 ? n : 1
        guard let fresh = typed ? o.pointee.malloc_type_malloc!(zone, size, type) : o.pointee.malloc!(zone, size) else { return nil }
        let old = o.pointee.size!(zone, p)
        memcpy(fresh, p, old < n ? old : n)
        release(p, old)
        o.pointee.free!(zone, p)
        return fresh
    }
}
