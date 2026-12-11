import Foundation
import Synchronization
import Testing
@_spi(SealboxInternal) @_spi(TestSupport) @testable import SealboxCrypto
@_spi(TestSupport) import SealboxCryptoTestSupport
@_spi(TestSupport) @testable import SealboxArgon2id

/// A zeragem no alocador (`ZeroingAllocator`, G4 28/09): ligada, todo bloco que o processo solta chega ZERADO ao alocador de verdade,
/// em qualquer tamanho, por qualquer caminho de soltura e em qualquer zona — conferido pelo observador do oráculo
/// (`ProcessMemoryOracle.follow`), no instante da chegada, antes de o alocador reusar o bloco. Sem ela, o alocador do iOS 26 zera o
/// bloco pequeno na soltura por conta própria, mas de 4 KiB para cima o conteúdo inteiro ficava (medido 28/09). A suíte inteira do kit
/// roda com ela ligada (os dublês a ligam, como as fábricas).
@Suite("ZeroingAllocator — todo bloco solto chega zerado ao alocador", .serialized)
struct ZeroingAllocatorTests {
    /// Um bloco de `n` bytes que não são zero, acompanhado até o alocador de verdade.
    private func dirty(_ n: Int) -> (block: UnsafeMutableRawPointer, slot: Int) {
        let p = malloc(n)!
        memset(p, 0x5A, n)
        return (p, ProcessMemoryOracle.follow(p))
    }

    @Test("controles: o bloco ainda não solto não chegou; o entregue à conferência sem passar pela zeragem chega com conteúdo")
    func controls() {
        #expect(ZeroingAllocator.install())
        let kept = dirty(64)
        #expect(ProcessMemoryOracle.arrival(kept.slot) == .notYet)
        free(kept.block)
        let raw = dirty(64)
        ProcessMemoryOracle.arrive(raw.block, count: 64)
        #expect(ProcessMemoryOracle.arrival(raw.slot) == .dirty)
        free(raw.block)
        // o bloco que chega sujo só DEPOIS dos n bytes informados (G4 r29, V1b-1): os 8 primeiros zerados, os 56 seguintes não;
        // a conferência do bloco inteiro (`max(n, malloc_size)`) o acha, a dos `n` bytes não
        let tail = dirty(64)
        _ = memset_s(tail.block, 8, 0, 8)
        ProcessMemoryOracle.arrive(tail.block, count: 8)
        #expect(ProcessMemoryOracle.arrival(tail.slot) == .dirty)
        free(tail.block)
    }

    @Test("todo tamanho, de 16 B a 1 MiB, pelo free e pelo malloc_zone_free da zona padrão, chega zerado")
    func everySizeArrivesZeroed() {
        #expect(ZeroingAllocator.install() && ZeroingAllocator.coversEveryZone)
        for n in [16, 48, 128, 1024, 4096, 40_000, 1 << 20] {
            let a = dirty(n)
            free(a.block)
            #expect(ProcessMemoryOracle.arrival(a.slot) == .zeroed, "free de \(n) B")
            let b = dirty(n)
            malloc_zone_free(malloc_default_zone(), b.block)
            #expect(ProcessMemoryOracle.arrival(b.slot) == .zeroed, "malloc_zone_free da zona padrão, \(n) B")
        }
    }

    @Test("o caminho rápido do free() — o try_free_default da zona padrão, que não passa pela tabela — chega zerado, em todo tamanho: a zeragem não depende de qual zona está na frente (G4, achado 5 da rodada 13)")
    func fastPathArrivesZeroed() throws {
        #expect(ZeroingAllocator.install())
        for n in [16, 48, 4096, 40_000, 1 << 20] {
            let a = dirty(n)
            let zone = try #require(fastPathOwner(of: a.block), "nenhuma zona registrada com o caminho rápido é dona do bloco de \(n) B")
            zone.pointee.try_free_default!(zone, a.block)
            #expect(ProcessMemoryOracle.arrival(a.slot) == .zeroed, "try_free_default de \(n) B")
        }
    }

    /// A zona registrada dona do bloco que tem o caminho rápido (o `try_free_default`, versão 13 em diante): a padrão de verdade — o
    /// `malloc_zone_from_ptr` devolve a "virtual" (medido 28/09: versão 10, sem o caminho rápido).
    private func fastPathOwner(of p: UnsafeRawPointer) -> UnsafeMutablePointer<malloc_zone_t>? {
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS, let addresses else { return nil }
        for i in 0..<Int(count) {
            let z = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(addresses[i]))!
            if z.pointee.version >= 13, z.pointee.try_free_default != nil, z.pointee.size!(z, p) > 0 { return z }
        }
        return nil
    }

    @Test("toda zona registrada é de uma versão da tabela que a zeragem conhece: uma mais nova pode trazer uma função de soltura que ninguém troca — o teste cai e pede a revisão (G4, rodada 17)")
    func everyZoneVersionIsKnown() throws {
        #expect(ZeroingAllocator.install())
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        #expect(malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS)
        let list = try #require(addresses)
        let zones = (0..<Int(count)).compactMap { UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(list[$0])) }
        #expect(zones.count == Int(count))
        let unknown = zones.filter { $0.pointee.version > ZeroingAllocator.knownZoneVersion }
            .map { "\($0.pointee.zone_name.map { String(cString: $0) } ?? "?") v\($0.pointee.version)" }
        #expect(unknown.isEmpty, "zona de versão que a zeragem não conhece: \(unknown)")
    }

    @Test("o lote, o bloco velho do realloc, o buffer do Data e o armazenamento do [UInt8] chegam zerados")
    func everyReleasePathArrivesZeroed() {
        #expect(ZeroingAllocator.install())
        let batch = [dirty(48), dirty(4096), dirty(40_000)]
        var pointers: [UnsafeMutableRawPointer?] = batch.map(\.block)
        pointers.withUnsafeMutableBufferPointer { malloc_zone_batch_free(malloc_default_zone(), $0.baseAddress!, UInt32($0.count)) }
        #expect(batch.map { ProcessMemoryOracle.arrival($0.slot) } == [.zeroed, .zeroed, .zeroed], "o lote")
        let old = dirty(64)
        let grown = realloc(old.block, 100_000)!
        #expect(ProcessMemoryOracle.arrival(old.slot) == .zeroed, "o bloco velho do realloc")
        #expect(UnsafeRawBufferPointer(start: grown, count: 64).allSatisfy { $0 == 0x5A }, "o realloc não levou o conteúdo")
        free(grown)
        var slot = -1
        do {
            var d = Data(count: 4096)
            d.withUnsafeMutableBytes {
                memset($0.baseAddress!, 0x5A, $0.count)
                slot = ProcessMemoryOracle.follow($0.baseAddress!)
            }
            withExtendedLifetime(d) {}
        }
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "o buffer do Data")
        do {
            var a = [UInt8](repeating: 0x5A, count: 4096)
            a.withUnsafeMutableBufferPointer {
                // o armazenamento começa 32 bytes antes do primeiro elemento (o cabeçalho do array)
                slot = ProcessMemoryOracle.follow(UnsafeRawPointer($0.baseAddress!).advanced(by: -32))
            }
            withExtendedLifetime(a) {}
        }
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "o armazenamento do [UInt8]")
    }

    @Test("a soltura com o tamanho dito pelo chamador (free_definite_size) zera o bloco inteiro, mesmo com um tamanho menor que o dele; e o bloco velho do realloc tipado (malloc_type_realloc) chega zerado (G4, rodada 20, achados 7 e 8)")
    func definiteSizeAndTypedReallocArriveZeroed() throws {
        #expect(ZeroingAllocator.install())
        let zone = try #require(malloc_default_zone())
        let small = dirty(64)
        zone.pointee.free_definite_size!(zone, small.block, 8)   // o chamador diz 8; o bloco tem 64
        #expect(ProcessMemoryOracle.arrival(small.slot) == .zeroed, "o free_definite_size com um tamanho menor que o do bloco")
        let old = dirty(64)
        let grown = try #require(malloc_type_realloc(old.block, 100_000, 0))
        #expect(ProcessMemoryOracle.arrival(old.slot) == .zeroed, "o bloco velho do realloc tipado")
        #expect(UnsafeRawBufferPointer(start: grown, count: 64).allSatisfy { $0 == 0x5A }, "o realloc tipado não levou o conteúdo")
        free(grown)
    }

    @Test("F4-02 (TASK-35, Lote B) — o realloc trocado, comum e tipado, com o tamanho acima de Int.max (o size_t que o Swift lê negativo): devolve nil e deixa o bloco velho intacto e liberável, como o realloc que não aloca; nunca o bloco de 1 B com a cópia do tamanho pedido (mutante: a guarda do tamanho negativo tirada do `moving`)")
    func reallocAboveIntMaxFailsClosed() throws {
        #expect(ZeroingAllocator.install())
        let zone = try #require(ZeroingAllocator.defaultZone)
        let huge = Int(bitPattern: UInt(Int.max) + 1)   // o size_t 2^63, que o importador do C entrega ao Swift como Int.min
        let plain = try #require(zone.pointee.realloc)
        let old = dirty(32)
        // B-07 (F7 do Lote B): o NULL vem com o errno = ENOMEM do realloc(3); o errno se zera antes e se lê logo depois da chamada,
        // antes de qualquer #expect (mutante: o `errno = ENOMEM` tirado do `moving`)
        errno = 0
        let plainResult = plain(zone, old.block, huge)
        let plainErrno = errno
        #expect(plainResult == nil, "o realloc acima de Int.max não falhou fechado")
        #expect(plainErrno == ENOMEM, "o realloc acima de Int.max devolveu NULL sem o errno = ENOMEM")
        #expect(UnsafeRawBufferPointer(start: old.block, count: 32).allSatisfy { $0 == 0x5A }, "o realloc que falhou mexeu no bloco velho")
        #expect(ProcessMemoryOracle.arrival(old.slot) == .notYet, "o realloc que falhou soltou o bloco velho")
        let oldFreeSlot = ProcessMemoryOracle.follow(old.block)   // `arrival` libera a vaga: reacompanha para medir a chegada no `free`
        free(old.block)
        #expect(ProcessMemoryOracle.arrival(oldFreeSlot) == .zeroed, "o bloco velho não chegou zerado depois do realloc que falhou")
        try #require(zone.pointee.version >= 16, "a zona padrão sem o realloc tipado: o caso tipado não se mede aqui")
        let typed = try #require(zone.pointee.malloc_type_realloc)
        let oldTyped = dirty(32)
        errno = 0
        let typedResult = typed(zone, oldTyped.block, huge, 0)
        let typedErrno = errno
        #expect(typedResult == nil, "o realloc tipado acima de Int.max não falhou fechado")
        #expect(typedErrno == ENOMEM, "o realloc tipado acima de Int.max devolveu NULL sem o errno = ENOMEM")
        #expect(UnsafeRawBufferPointer(start: oldTyped.block, count: 32).allSatisfy { $0 == 0x5A }, "o realloc tipado que falhou mexeu no bloco velho")
        #expect(ProcessMemoryOracle.arrival(oldTyped.slot) == .notYet, "o realloc tipado que falhou soltou o bloco velho")
        let oldTypedFreeSlot = ProcessMemoryOracle.follow(oldTyped.block)
        free(oldTyped.block)
        #expect(ProcessMemoryOracle.arrival(oldTypedFreeSlot) == .zeroed, "o bloco velho do realloc tipado não chegou zerado")
    }

    @Test("toda zona registrada está coberta, e uma zona criada depois de ligar é coberta na primeira soltura: o bloco dela chega zerado, pelo free da zona e pelo realloc")
    func everyZoneIsCovered() throws {
        #expect(ZeroingAllocator.install())
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        #expect(malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS)
        let listed = (0..<Int(count)).map { UInt(try! #require(addresses)[$0]) }
        #expect(listed.allSatisfy { ZeroingAllocator.covers($0) }, "zona registrada sem cobertura")
        let fresh = try #require(malloc_create_zone(0, 0))
        // a primeira soltura coberta que pegar a trava depois do registro cobre a zona nova (com as outras suítes soltando em
        // paralelo, pode ser a de outro fio, e a posição só é publicada depois da troca): solturas de gatilho até ela aparecer
        let deadline = Date().addingTimeInterval(2)
        while !ZeroingAllocator.covers(UInt(bitPattern: fresh)) && Date() < deadline { free(malloc(32)) }
        #expect(ZeroingAllocator.covers(UInt(bitPattern: fresh)), "a zona nova não foi coberta")
        for n in [48, 4096, 40_000] {
            let p = try #require(malloc_zone_malloc(fresh, n))
            memset(p, 0x5A, n)
            let slot = ProcessMemoryOracle.follow(p)
            malloc_zone_free(fresh, p)
            #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "a zona nova, \(n) B")
        }
        let old = try #require(malloc_zone_malloc(fresh, 64))
        memset(old, 0x5A, 64)
        let slot = ProcessMemoryOracle.follow(old)
        let grown = try #require(malloc_zone_realloc(fresh, old, 100_000))
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "o bloco velho do realloc na zona nova")
        malloc_zone_free(fresh, grown)
    }

    @Test("RF2-F4-02 — coveredTryFreeDefault com n == 0 (bloco de zona recém-registrada) chama coverIfNeeded() antes de despachar para a dona: a zona nova é coberta e o 1º bloco chega zerado")
    func tryFreeDefaultOnFreshZoneCoversAndZeroes() throws {
        #expect(ZeroingAllocator.install())
        let zone0 = try #require(ZeroingAllocator.defaultZone)
        let tryFree = try #require(zone0.pointee.try_free_default)
        let fresh = try #require(malloc_create_zone(0, 0))
        let p = try #require(malloc_zone_malloc(fresh, 65_536))
        memset(p, 0x5A, 65_536)
        let slot = ProcessMemoryOracle.follow(p)
        tryFree(zone0, p)
        #expect(ZeroingAllocator.covers(UInt(bitPattern: fresh)), "coveredTryFreeDefault com n == 0 não cobriu a zona recém-registrada")
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "o 1º bloco da zona recém-registrada solto via try_free_default não chegou zerado")
    }

    @Test("outra zona que entra na frente (a técnica de outro alocador) e depois sai: a soltura segue chegando zerada com a outra na frente e com a padrão de volta à frente — a zeragem não depende da ordem das zonas (G4, achado 5 da rodada 13)")
    func anotherFrontZone() throws {
        #expect(ZeroingAllocator.install())
        let base = try #require(ZeroingAllocator.defaultZone)
        let other = MallocZoneWrapper.wrap(base, name: "outra da frente")
        #expect(MallocZoneWrapper.registerFirst(other), "a outra não chegou à frente")
        let a = dirty(65_536)
        free(a.block)
        #expect(ProcessMemoryOracle.arrival(a.slot) == .zeroed, "com a outra na frente")
        malloc_zone_unregister(other)
        #expect(MallocZoneWrapper.firstZone() != other, "a outra não saiu da frente")
        let b = dirty(65_536)
        free(b.block)
        #expect(ProcessMemoryOracle.arrival(b.slot) == .zeroed, "depois de a outra sair")
        #expect(ZeroingAllocator.coversEveryZone, "uma zona registrada ficou sem cobertura")
    }

    /// Uma `MallocZoneWrapper` coberta, registrada e já vista pela zeragem (`covers`): a origem das cópias dos dois testes abaixo.
    private func coveredWrapper(named name: String) throws -> UnsafeMutablePointer<malloc_zone_t> {
        let w = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: name)
        malloc_zone_register(w)
        let deadline = Date().addingTimeInterval(2)
        while !ZeroingAllocator.covers(UInt(bitPattern: w)) && Date() < deadline { free(malloc(32)) }
        try #require(ZeroingAllocator.covers(UInt(bitPattern: w)), "a origem não foi coberta")
        return w
    }

    /// A cópia bit a bit do bloco inteiro do wrapper (o `malloc_zone_t`, a de baixo e a introspecção: o leiaute `innerOffset` e
    /// `tableOffset` do `MallocZoneWrapper`) — o que o `malloc_create_zone` do TSan faz com a zona dele (medido 04/10).
    private func bitwiseCopy(of w: UnsafeMutablePointer<malloc_zone_t>) throws -> UnsafeMutablePointer<malloc_zone_t> {
        let size = MemoryLayout<malloc_zone_t>.stride + MemoryLayout<UnsafeMutablePointer<malloc_zone_t>>.stride
            + MemoryLayout<malloc_introspection_t>.stride
        let raw = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
        raw.copyMemory(from: UnsafeRawPointer(w), byteCount: size)
        let copy = raw.bindMemory(to: malloc_zone_t.self, capacity: 1)
        #expect(MallocZoneWrapper.inner(of: copy) == MallocZoneWrapper.inner(of: w))
        #expect(unsafeBitCast(copy.pointee.free, to: UInt.self) == unsafeBitCast(w.pointee.free, to: UInt.self))
        return copy
    }

    @Test("a cópia bit a bit de uma zona coberta, que ninguém registrou (o TSan a entrega pelo malloc_create_zone, medido 04/10), zera o bloco ao soltar: a tabela original se resolve pela origem (G4 r32, V1b-2)")
    func unregisteredCopyOfACoveredZoneZeroes() throws {
        #expect(ZeroingAllocator.install())
        let w = try coveredWrapper(named: "origem da cópia solta")   // a `w` não se solta: a cópia aponta o `introspect` para o bloco dela
        let copy = try bitwiseCopy(of: w)
        defer { UnsafeMutableRawPointer(copy).deallocate() }
        #expect(!ZeroingAllocator.covers(UInt(bitPattern: copy)))
        let p = try #require(malloc_zone_malloc(copy, 4096))
        memset(p, 0x5A, 4096)
        let slot = ProcessMemoryOracle.follow(p)
        malloc_zone_free(copy, p)
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "a soltura pela cópia")
        malloc_zone_unregister(w)
    }

    @Test("a cópia REGISTRADA de uma zona coberta entra na cobertura sem recursar: o bloco chega zerado e toda zona registrada segue coberta (G4 r32, V1b-2)")
    func registeredCopyOfACoveredZoneZeroes() throws {
        #expect(ZeroingAllocator.install())
        let w = try coveredWrapper(named: "origem da cópia registrada")   // nem a `w` nem a cópia se soltam: ficam na tabela, que não remove
        let copy = try bitwiseCopy(of: w)
        malloc_zone_register(copy)
        defer {
            malloc_zone_unregister(copy)
            malloc_zone_unregister(w)
        }
        let deadline = Date().addingTimeInterval(2)
        while !ZeroingAllocator.covers(UInt(bitPattern: copy)) && Date() < deadline { free(malloc(32)) }
        #expect(ZeroingAllocator.covers(UInt(bitPattern: copy)), "a cópia registrada não foi coberta")
        let p = try #require(malloc_zone_malloc(copy, 4096))
        memset(p, 0x5A, 4096)
        let slot = ProcessMemoryOracle.follow(p)
        malloc_zone_free(copy, p)
        #expect(ProcessMemoryOracle.arrival(slot) == .zeroed, "a soltura pela cópia registrada")
        // outras suítes registram zonas em paralelo: solturas de gatilho com prazo até todas estarem cobertas
        let again = Date().addingTimeInterval(2)
        while !ZeroingAllocator.coversEveryZone && Date() < again { free(malloc(32)) }
        #expect(ZeroingAllocator.coversEveryZone, "uma zona registrada ficou sem cobertura")
    }

    @Test("ligada, aguenta carga em oito fios (cifra, decifra, Data que cresce) e o Argon2id de 64 MiB")
    func holdsUnderLoad() throws {
        #expect(ZeroingAllocator.install())
        let store = InMemoryKeyStore()
        let bundle = try store.generateIdentity(name: "A", hardwareMode: .software)
        let cipher = MessageCipher(keyStore: store, myBundle: bundle, clock: { Date(timeIntervalSince1970: 1_800_000_000) })
        let id = Contact.deterministicID(forEncodedRoot: CanonicalBundleSerializer().encodeIdentity(bundle.identityRoot))
        DispatchQueue.concurrentPerform(iterations: 8) { t in
            for mode in [CryptoMode.classic, .compact, .quantum] {
                for i in 0..<10 {
                    if let p = try? cipher.encrypt(Data("carga \(t) \(i) \(String(repeating: "x", count: i * 200))".utf8), to: bundle, mode: mode),
                       var opened = try? cipher.open(p) {
                        _ = try? opened.authenticate(expecting: id, bundle: bundle, fixedRoot: bundle.identityRoot)
                        opened.scrub()
                    }
                    var d = Data(count: 5000 * (i + 1))
                    d.append(contentsOf: [1, 2, 3])
                    _ = d.base64EncodedString()
                }
            }
        }
        let tag = try Argon2id().deriveKey(password: Data(repeating: 7, count: 32), salt: Data(repeating: 9, count: 16),
                                           iterations: SBXKCodec.kdfIterations, memoryKiB: SBXKCodec.kdfMemoryKiB, tagLength: 64)
        #expect(tag.withUnsafeBytes { $0.count } == 64)
    }

    /// O observador que estava instalado antes do teste, e o maior bloco que chegou ao alocador enquanto o do teste esteve no lugar.
    /// O observador roda DENTRO do `free` (sem captura, sem alocar, sem variável checada: `ZeroingAllocator.swift`, "Nas funções
    /// trocadas"), por isso o estado dele é estático e atômico.
    @exclusivity(unchecked) nonisolated(unsafe) private static var previous: ZeroingAllocator.Observer?
    private static let largest = Atomic<Int>(0)

    // R33-Z2 — os contadores das iscas do `copiedFrom` (G4 r33 V1b-4): cada função tem um contador atômico estático,
    // zerado no início de cada fase; o bloco alvo é um ponteiro estático gravado antes da soltura.
    private static let nSizeW = Atomic<Int>(0)
    private static let nMallocW = Atomic<Int>(0)
    private static let nFreeW = Atomic<Int>(0)
    private static let nSizeIs = Atomic<Int>(0)
    private static let nMallocIm = Atomic<Int>(0)
    private static let nFreeIv = Atomic<Int>(0)
    private static let nFreeIs = Atomic<Int>(0)
    private static let nFreeIm = Atomic<Int>(0)
    @exclusivity(unchecked) nonisolated(unsafe) private static var targetBlock: UnsafeMutableRawPointer?

    // R33-Z2 — as funções das iscas (closures literais sem captura, `@convention(c)`): cada uma soma 1 no seu contador
    // e delega à função de baixo; só contam quando `p` é o bloco alvo da fase.
    private static let sizeW: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeRawPointer?) -> Int = { zone, p in
        if let rawP = p, UnsafeMutableRawPointer(mutating: rawP) == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nSizeW.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nSizeW.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        guard let zone else { return 0 }
        let i = MallocZoneWrapper.inner(of: zone)
        return i.pointee.size!(i, p)
    }
    private static let mallocW: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int) -> UnsafeMutableRawPointer? = { zone, n in
        var seen = ZeroingAllocatorTests.nMallocW.load(ordering: .relaxed)
        while true {
            let r = ZeroingAllocatorTests.nMallocW.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
            if r.exchanged { break }
            seen = r.original
        }
        guard let zone else { return nil }
        let i = MallocZoneWrapper.inner(of: zone)
        return i.pointee.malloc!(i, n)
    }
    private static let freeW: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?) -> Void = { zone, p in
        if p == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nFreeW.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nFreeW.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        guard let zone else { return }
        let i = MallocZoneWrapper.inner(of: zone)
        i.pointee.free!(i, p)
    }
    private static let sizeIs: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeRawPointer?) -> Int = { _, p in
        if let rawP = p, UnsafeMutableRawPointer(mutating: rawP) == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nSizeIs.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nSizeIs.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        return 0
    }
    private static let mallocIm: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int) -> UnsafeMutableRawPointer? = { zone, n in
        var seen = ZeroingAllocatorTests.nMallocIm.load(ordering: .relaxed)
        while true {
            let r = ZeroingAllocatorTests.nMallocIm.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
            if r.exchanged { break }
            seen = r.original
        }
        guard let zone else { return nil }
        let i = MallocZoneWrapper.inner(of: zone)
        return i.pointee.malloc!(i, n)
    }
    private static let freeIv: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?) -> Void = { zone, p in
        if p == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nFreeIv.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nFreeIv.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        guard let zone else { return }
        let i = MallocZoneWrapper.inner(of: zone)
        i.pointee.free!(i, p)
    }
    private static let freeIs: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?) -> Void = { zone, p in
        if p == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nFreeIs.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nFreeIs.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        guard let zone else { return }
        let i = MallocZoneWrapper.inner(of: zone)
        i.pointee.free!(i, p)
    }
    private static let freeIm: @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?) -> Void = { zone, p in
        if p == ZeroingAllocatorTests.targetBlock {
            var seen = ZeroingAllocatorTests.nFreeIm.load(ordering: .relaxed)
            while true {
                let r = ZeroingAllocatorTests.nFreeIm.compareExchange(expected: seen, desired: seen + 1, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
        }
        guard let zone else { return }
        let i = MallocZoneWrapper.inner(of: zone)
        i.pointee.free!(i, p)
    }

    /// R33-Z2 — registra a zona e espera o `covers` com o mesmo prazo do `coveredWrapper` (2 s).
    private static func registerAndAwaitCover(_ z: UnsafeMutablePointer<malloc_zone_t>) throws {
        malloc_zone_register(z)
        let deadline = Date().addingTimeInterval(2)
        while !ZeroingAllocator.covers(UInt(bitPattern: z)) && Date() < deadline { free(malloc(32)) }
        try #require(ZeroingAllocator.covers(UInt(bitPattern: z)), "a zona não foi coberta")
    }

    @Test("a isca do `copiedFrom` (R33-Z2): as conferências de `version`, `size` e `malloc` escolhem a origem certa — a cópia zera com a função da origem (G4 r33 V1b-4)")
    func copiedFromDiscriminatesTheOrigin() throws {
        #expect(ZeroingAllocator.install())

        // Montar e registrar, NESTA ordem, cada um esperando o `covers` antes do seguinte: `Iv`, `Is`, `Im`, `W`.
        let w = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: "origem da isca")
        let iv = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: "isca Iv")
        let isz = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: "isca Is")
        let im = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: "isca Im")

        // Regravar os campos ANTES do registro (o `malloc_zone_t` devolvido é memória do teste, gravável).
        w.pointee.size = Self.sizeW
        w.pointee.malloc = Self.mallocW
        w.pointee.free = Self.freeW

        iv.pointee.version = w.pointee.version - 1
        iv.pointee.size = Self.sizeW
        iv.pointee.malloc = Self.mallocW
        iv.pointee.free = Self.freeIv

        isz.pointee.version = w.pointee.version
        isz.pointee.size = Self.sizeIs
        isz.pointee.malloc = Self.mallocW
        isz.pointee.free = Self.freeIs

        im.pointee.version = w.pointee.version
        im.pointee.size = Self.sizeW
        im.pointee.malloc = Self.mallocIm
        im.pointee.free = Self.freeIm

        // ANTES do registro, a matriz asserida por `unsafeBitCast(…, to: UInt.self)`:
        #expect(unsafeBitCast(iv.pointee.size, to: UInt.self) == unsafeBitCast(w.pointee.size, to: UInt.self), "Iv e W iguais em size")
        #expect(unsafeBitCast(iv.pointee.malloc, to: UInt.self) == unsafeBitCast(w.pointee.malloc, to: UInt.self), "Iv e W iguais em malloc")
        #expect(iv.pointee.version != w.pointee.version, "Iv e W diferentes em version")

        #expect(isz.pointee.version == w.pointee.version, "Is e W iguais em version")
        #expect(unsafeBitCast(isz.pointee.malloc, to: UInt.self) == unsafeBitCast(w.pointee.malloc, to: UInt.self), "Is e W iguais em malloc")
        #expect(unsafeBitCast(isz.pointee.size, to: UInt.self) != unsafeBitCast(w.pointee.size, to: UInt.self), "Is e W diferentes em size")

        #expect(im.pointee.version == w.pointee.version, "Im e W iguais em version")
        #expect(unsafeBitCast(im.pointee.size, to: UInt.self) == unsafeBitCast(w.pointee.size, to: UInt.self), "Im e W iguais em size")
        #expect(unsafeBitCast(im.pointee.malloc, to: UInt.self) != unsafeBitCast(w.pointee.malloc, to: UInt.self), "Im e W diferentes em malloc")

        // E `sizeW`, `mallocW`, `freeW` DIFERENTES dos campos de um `wrap` simples (as funções genéricas do wrapper).
        let plain = MallocZoneWrapper.wrap(try #require(ZeroingAllocator.defaultZone), name: "wrap simples")
        // RF2-F4-03: `plain` nunca foi registrada (`MallocZoneWrapper.wrap` não registra); liberar sem chamar `malloc_zone_unregister`.
        defer {
            free(UnsafeMutableRawPointer(mutating: plain.pointee.zone_name))
            UnsafeMutableRawPointer(plain).deallocate()
        }
        #expect(unsafeBitCast(w.pointee.size, to: UInt.self) != unsafeBitCast(plain.pointee.size, to: UInt.self), "sizeW diferente do wrap simples")
        #expect(unsafeBitCast(w.pointee.malloc, to: UInt.self) != unsafeBitCast(plain.pointee.malloc, to: UInt.self), "mallocW diferente do wrap simples")
        #expect(unsafeBitCast(w.pointee.free, to: UInt.self) != unsafeBitCast(plain.pointee.free, to: UInt.self), "freeW diferente do wrap simples")

        // Registrar cada um esperando o `covers` antes do seguinte.
        try Self.registerAndAwaitCover(iv)
        defer { malloc_zone_unregister(iv) }
        try Self.registerAndAwaitCover(isz)
        defer { malloc_zone_unregister(isz) }
        try Self.registerAndAwaitCover(im)
        defer { malloc_zone_unregister(im) }
        try Self.registerAndAwaitCover(w)
        defer { malloc_zone_unregister(w) }

        // Zerar os contadores e gravar o bloco alvo.
        Self.nSizeW.store(0, ordering: .relaxed)
        Self.nMallocW.store(0, ordering: .relaxed)
        Self.nFreeW.store(0, ordering: .relaxed)
        Self.nSizeIs.store(0, ordering: .relaxed)
        Self.nMallocIm.store(0, ordering: .relaxed)
        Self.nFreeIv.store(0, ordering: .relaxed)
        Self.nFreeIs.store(0, ordering: .relaxed)
        Self.nFreeIm.store(0, ordering: .relaxed)

        // FASE 1 — a cópia NÃO registrada (o caminho do `original`, ~:231).
        let c1 = try bitwiseCopy(of: w)
        defer { UnsafeMutableRawPointer(c1).deallocate() }
        #expect(!ZeroingAllocator.covers(UInt(bitPattern: c1)), "a cópia não registrada")

        let p1 = try #require(malloc_zone_malloc(c1, 4096))
        memset(p1, 0x5A, 4096)
        Self.targetBlock = p1
        let slot1 = ProcessMemoryOracle.follow(p1)
        malloc_zone_free(c1, p1)
        let chegada1 = ProcessMemoryOracle.arrival(slot1)

        #expect(chegada1 == .zeroed, "Fase 1: o bloco zerado")
        #expect(Self.nFreeW.load(ordering: .relaxed) == 1, "Fase 1: nFreeW == 1 (a cópia zera com freeW)")
        #expect(Self.nFreeIv.load(ordering: .relaxed) == 0, "Fase 1: nFreeIv == 0")
        #expect(Self.nFreeIs.load(ordering: .relaxed) == 0, "Fase 1: nFreeIs == 0")
        #expect(Self.nFreeIm.load(ordering: .relaxed) == 0, "Fase 1: nFreeIm == 0")
        #expect(Self.nSizeIs.load(ordering: .relaxed) == 0, "Fase 1: nSizeIs == 0")

        // FASE 2 — a cópia REGISTRADA (o caminho do `cover`, ~:139-148).
        Self.nSizeW.store(0, ordering: .relaxed)
        Self.nMallocW.store(0, ordering: .relaxed)
        Self.nFreeW.store(0, ordering: .relaxed)
        Self.nSizeIs.store(0, ordering: .relaxed)
        Self.nMallocIm.store(0, ordering: .relaxed)
        Self.nFreeIv.store(0, ordering: .relaxed)
        Self.nFreeIs.store(0, ordering: .relaxed)
        Self.nFreeIm.store(0, ordering: .relaxed)

        let c2 = try bitwiseCopy(of: w)
        // RF2-F4-03: `c2` registrada permanece na tabela permanente `ZeroingAllocator.zones[]` (mesma regra de `:260`); não desalocar.
        try Self.registerAndAwaitCover(c2)
        defer { malloc_zone_unregister(c2) }

        let p2 = try #require(malloc_zone_malloc(c2, 4096))
        memset(p2, 0x5A, 4096)
        Self.targetBlock = p2
        let slot2 = ProcessMemoryOracle.follow(p2)
        malloc_zone_free(c2, p2)
        let chegada2 = ProcessMemoryOracle.arrival(slot2)

        #expect(chegada2 == .zeroed, "Fase 2: o bloco zerado")
        #expect(Self.nFreeW.load(ordering: .relaxed) == 1, "Fase 2: nFreeW == 1 (a cópia registrada zera com freeW)")
        #expect(Self.nFreeIv.load(ordering: .relaxed) == 0, "Fase 2: nFreeIv == 0")
        #expect(Self.nFreeIs.load(ordering: .relaxed) == 0, "Fase 2: nFreeIs == 0")
        #expect(Self.nFreeIm.load(ordering: .relaxed) == 0, "Fase 2: nFreeIm == 0")
        #expect(Self.nSizeIs.load(ordering: .relaxed) == 0, "Fase 2: nSizeIs == 0")

        Self.targetBlock = nil
    }

    @Test("o bloco de 64 MiB do Argon2id de produção chega ao alocador (o mmap não o levaria: HAVE_MMAP não é definido) — o maior bloco visto no deriveKey tem o tamanho da memória do KDF")
    func argon2RegionArrivesAtTheAllocator() throws {
        #expect(ZeroingAllocator.install())
        let warm = malloc(16)!
        let warmSlot = ProcessMemoryOracle.follow(warm)   // liga a conferência do oráculo, que instala o observador dele
        free(warm)
        _ = ProcessMemoryOracle.arrival(warmSlot)   // a vaga volta (G4 C7: sem isto, cada rodada prendia uma, e a 7ª repetição esgotava as 8)
        try #require(ZeroingAllocator.observer != nil)
        Self.previous = ZeroingAllocator.observer
        Self.largest.store(0, ordering: .relaxed)
        ZeroingAllocator.observer = { p, n in
            var seen = ZeroingAllocatorTests.largest.load(ordering: .relaxed)
            while n > seen {
                let r = ZeroingAllocatorTests.largest.compareExchange(expected: seen, desired: n, ordering: .relaxed)
                if r.exchanged { break }
                seen = r.original
            }
            ZeroingAllocatorTests.previous?(p, n)
        }
        defer { ZeroingAllocator.observer = Self.previous }
        let tag = try Argon2id().deriveKey(password: Data(repeating: 7, count: 32), salt: Data(repeating: 9, count: 16),
                                           iterations: SBXKCodec.kdfIterations, memoryKiB: SBXKCodec.kdfMemoryKiB, tagLength: 64)
        let biggest = Self.largest.load(ordering: .relaxed)
        #expect(biggest >= SBXKCodec.kdfMemoryKiB * 1024, "o maior bloco que chegou ao alocador foi de \(biggest) B: a região do Argon2id não passou por ele")
        #expect(tag.withUnsafeBytes { $0.count } == 64)
    }
}
