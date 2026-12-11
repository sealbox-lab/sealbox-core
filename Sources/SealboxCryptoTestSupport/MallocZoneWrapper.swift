import Darwin

/// Uma zona de `malloc` que só repassa a outra, pela tabela dela: cada função chama a da zona de baixo (`inner`) com a própria de
/// baixo — nos testes da zeragem, o dublê de OUTRO alocador que se põe na frente da lista pelo vaivém de registro (`registerFirst`, a
/// técnica do jemalloc e do mimalloc) e a zona sem cobertura do controle do oráculo. Ela não define `try_free_default` (nasce
/// zerada): na frente, todo `free()` vai por uma tabela (`libmalloc-812.100.31`, `src/malloc.c`, `_free`, linhas 2771–2790).
///
/// Até a G4 de 28/09 (achado 5 da rodada 13) esta era a zona da frente da própria zeragem, na produção: o `free()` pulava a tabela da
/// zona padrão pelo caminho rápido (`try_free_default`), e só a zona da frente o fazia passar por uma. A zeragem passou a trocar o
/// caminho rápido de toda zona, e a zona da frente saiu da produção — com ela o vaivém, que, com o processo em uso, pode derrubar o
/// processo (medido 28/09).
///
/// A de baixo mora no próprio bloco da zona, logo depois do `malloc_zone_t`, e cada função a lê pelo ponteiro da zona que o `malloc`
/// lhe passa: nenhuma variável global no caminho de uma alocação (a conferência de exclusividade de uma variável do Swift, num fio
/// novo, aloca o contexto por fio do runtime — um `malloc` que volta à zona, confere de novo e estoura a pilha; medido 28/09 com o
/// lldb: `swift_beginAccess` → `SwiftTLSContext::get` → `swift_slowAlloc` → a zona). Nem código genérico: no Debug ele não é
/// especializado, e o da biblioteca aloca e solta por dentro (medido 28/09: um `for … in 0..<n` chamava `IndexingIterator.next()`, que
/// soltava um bloco, que voltava à zona, até estourar a pilha) — laço com `while`.
///
/// A zona não tem bloco próprio — tudo mora na de baixo, que continua registrada e responde por si na lista: a introspecção que trava,
/// destrava e enumera é vazia (repassar travaria a de baixo duas vezes no `fork` e contaria duas vezes os blocos dela); a que só lê
/// (o bom tamanho, a conferência, as estatísticas, se está travada) repassa.
@_spi(TestSupport) public enum MallocZoneWrapper {
    private static var innerOffset: Int { MemoryLayout<malloc_zone_t>.stride }
    private static var tableOffset: Int { innerOffset + MemoryLayout<UnsafeMutablePointer<malloc_zone_t>>.stride }

    @inline(__always)
    private static func below(_ zone: UnsafeMutablePointer<malloc_zone_t>?) -> UnsafeMutablePointer<malloc_zone_t> {
        UnsafeMutableRawPointer(zone!).advanced(by: innerOffset).assumingMemoryBound(to: UnsafeMutablePointer<malloc_zone_t>.self).pointee
    }

    /// Uma zona nova sobre `inner`, que repassa tudo a ela. Não fica registrada (`registerFirst` a põe na frente).
    public static func wrap(_ inner: UnsafeMutablePointer<malloc_zone_t>, name: String) -> UnsafeMutablePointer<malloc_zone_t> {
        let block = UnsafeMutableRawPointer.allocate(byteCount: tableOffset + MemoryLayout<malloc_introspection_t>.stride,
                                                     alignment: 16)
        (block + innerOffset).bindMemory(to: UnsafeMutablePointer<malloc_zone_t>.self, capacity: 1).initialize(to: inner)
        let table = (block + tableOffset).bindMemory(to: malloc_introspection_t.self, capacity: 1)
        table.initialize(to: introspection(over: inner))
        let zone = block.bindMemory(to: malloc_zone_t.self, capacity: 1)
        zone.initialize(to: functions(over: inner, name: name, table: table))
        return zone
    }

    /// A zona de baixo de `zone` (uma zona desta enum).
    public static func inner(of zone: UnsafeMutablePointer<malloc_zone_t>) -> UnsafeMutablePointer<malloc_zone_t> { below(zone) }

    /// A primeira zona registrada (a de verdade: o `malloc_default_zone()` pode ser a "virtual", que repassa para a primeira, e
    /// embrulhá-la faria a zona chamar a si mesma).
    public static func firstZone() -> UnsafeMutablePointer<malloc_zone_t>? {
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS, count > 0, let addresses else { return nil }
        return UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(addresses[0]))
    }

    /// Registra `zone` e a põe na frente da lista — a que o `malloc` e o `free` usam — pelo vaivém da primeira
    /// (`malloc_zone_unregister`/`malloc_zone_register`: tirar uma zona põe a última no lugar dela), a técnica pública com que o
    /// jemalloc e o mimalloc substituem o alocador no macOS e no iOS. Não chegou à frente ⇒ sai da lista e devolve falso.
    public static func registerFirst(_ zone: UnsafeMutablePointer<malloc_zone_t>) -> Bool {
        malloc_zone_register(zone)
        for _ in 0..<16 {
            guard let first = firstZone(), first != zone else { break }
            malloc_zone_unregister(first)
            malloc_zone_register(first)
        }
        guard firstZone() == zone else {
            malloc_zone_unregister(zone)
            return false
        }
        return true
    }

    private static func functions(over inner: UnsafeMutablePointer<malloc_zone_t>, name: String,
                                  table: UnsafeMutablePointer<malloc_introspection_t>) -> malloc_zone_t {
        var z = malloc_zone_t()
        z.version = min(inner.pointee.version, 16)
        z.zone_name = UnsafePointer(strdup(name))
        z.introspect = table
        z.size = { zone, p in let i = MallocZoneWrapper.below(zone); return i.pointee.size!(i, p) }
        z.malloc = { zone, n in let i = MallocZoneWrapper.below(zone); return i.pointee.malloc!(i, n) }
        z.calloc = { zone, c, n in let i = MallocZoneWrapper.below(zone); return i.pointee.calloc!(i, c, n) }
        z.valloc = { zone, n in let i = MallocZoneWrapper.below(zone); return i.pointee.valloc!(i, n) }
        z.free = { zone, p in let i = MallocZoneWrapper.below(zone); i.pointee.free!(i, p) }
        z.realloc = { zone, p, n in let i = MallocZoneWrapper.below(zone); return i.pointee.realloc!(i, p, n) }
        z.destroy = { _ in }
        if inner.pointee.batch_malloc != nil {
            z.batch_malloc = { zone, n, results, count in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.batch_malloc!(i, n, results, count)
            }
        }
        z.batch_free = { zone, ptrs, count in
            let i = MallocZoneWrapper.below(zone)
            if let f = i.pointee.batch_free { f(i, ptrs, count); return }
            guard let ptrs else { return }
            var k = 0
            while k < Int(count) {
                i.pointee.free!(i, ptrs[k])
                k += 1
            }
        }
        z.memalign = { zone, a, n in let i = MallocZoneWrapper.below(zone); return i.pointee.memalign!(i, a, n) }
        z.free_definite_size = { zone, p, n in
            let i = MallocZoneWrapper.below(zone)
            if let f = i.pointee.free_definite_size { f(i, p, n) } else { i.pointee.free!(i, p) }
        }
        if inner.pointee.pressure_relief != nil {
            z.pressure_relief = { zone, goal in let i = MallocZoneWrapper.below(zone); return i.pointee.pressure_relief!(i, goal) }
        }
        if inner.pointee.claimed_address != nil {
            z.claimed_address = { zone, p in let i = MallocZoneWrapper.below(zone); return i.pointee.claimed_address!(i, p) }
        }
        if inner.pointee.version >= 15, inner.pointee.malloc_with_options != nil {
            z.malloc_with_options = { zone, a, n, opt in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.malloc_with_options!(i, a, n, opt)
            }
        }
        if inner.pointee.version >= 16 {
            z.malloc_type_malloc = { zone, n, t in let i = MallocZoneWrapper.below(zone); return i.pointee.malloc_type_malloc!(i, n, t) }
            z.malloc_type_calloc = { zone, c, n, t in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.malloc_type_calloc!(i, c, n, t)
            }
            z.malloc_type_realloc = { zone, p, n, t in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.malloc_type_realloc!(i, p, n, t)
            }
            z.malloc_type_memalign = { zone, a, n, t in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.malloc_type_memalign!(i, a, n, t)
            }
            z.malloc_type_malloc_with_options = { zone, a, n, opt, t in
                let i = MallocZoneWrapper.below(zone)
                return i.pointee.malloc_type_malloc_with_options!(i, a, n, opt, t)
            }
        }
        return z
    }

    /// A introspecção: vazia no que trava, destrava ou enumera (a zona não tem bloco próprio; a de baixo responde por si na lista),
    /// repassada no que só lê.
    private static func introspection(over inner: UnsafeMutablePointer<malloc_zone_t>) -> malloc_introspection_t {
        var t = malloc_introspection_t()
        t.enumerator = { _, _, _, _, _, _ in KERN_SUCCESS }
        t.good_size = { zone, n in let i = MallocZoneWrapper.below(zone); return i.pointee.introspect!.pointee.good_size!(i, n) }
        t.check = { zone in let i = MallocZoneWrapper.below(zone); return i.pointee.introspect!.pointee.check!(i) }
        t.print = { _, _ in }
        t.log = { _, _ in }
        t.force_lock = { _ in }
        t.force_unlock = { _ in }
        t.statistics = { zone, s in
            let i = MallocZoneWrapper.below(zone)
            i.pointee.introspect!.pointee.statistics!(i, s)
        }
        t.zone_locked = { zone in let i = MallocZoneWrapper.below(zone); return i.pointee.introspect!.pointee.zone_locked!(i) }
        if inner.pointee.introspect!.pointee.reinit_lock != nil { t.reinit_lock = { _ in } }
        return t
    }
}
