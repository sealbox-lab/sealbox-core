import Darwin
import Foundation

/// O dono ÚNICO da leitura de um valor do Keychain (G4, 28/09). O `SecItemCopyMatching` entrega um `CFData` novo, da plataforma, no
/// nosso processo; o `result as? Data` de antes copiava os bytes para um `Data` nosso (que se zerava) e soltava o `CFData` com o
/// segredo em claro, sem zerar — medido pelo oráculo de memória (`ProcessMemoryOracle`, a vigília do alocador): cada leitura de chave
/// deixava um bloco assim. Aqui o valor sai numa cópia com buffer próprio, e o buffer do `CFData` se zera antes de ser solto.
///
/// O buffer do `CFData` só se escreve se mora num bloco do alocador (`inAllocatorBlock`). O `CFData` que o Keychain devolve (medido
/// 28/09 no simulador) é alocado pelo alocador do Security (a soltura é a `SecCFAllocatorDeallocate`), e o CF guarda a referência de
/// um alocador que não é o padrão nos 16 bytes ANTES do objeto: o bloco do `malloc` começa 16 bytes antes, e os bytes moram dentro do
/// objeto. Um buffer fora do alocador — mapeado, possivelmente só de leitura — não se toca, e o
/// oráculo o acusaria. Provado em `KeychainSecretTests` (os três tipos de `CFData`) e, no Keychain real, em `KeychainSecretRealTests`
/// (no alvo do app, que tem o Keychain).
@_spi(SealboxInternal) public enum KeychainSecret {
    /// O valor de um resultado do `copyMatching` (um `CFData`), numa cópia com buffer próprio — que quem recebe zera —, com o buffer
    /// da plataforma zerado. `nil` se o resultado não é dado.
    @_spi(SealboxInternal) public static func take(_ result: CFTypeRef?) -> Data? {
        guard let result, CFGetTypeID(result) == CFDataGetTypeID() else { return nil }
        let cf = unsafeDowncast(result, to: CFData.self)
        let n = CFDataGetLength(cf)
        var out = Data(count: n)
        guard n > 0, let src = CFDataGetBytePtr(cf) else { return out }
        out.withUnsafeMutableBytes { $0.copyMemory(from: UnsafeRawBufferPointer(start: src, count: n)) }
        scrub(cf)
        return out
    }

    /// Zera, sem copiar, todo VALOR que um resultado do `copyMatching` alcança: ele mesmo, se é o valor (um `CFData`); o
    /// `kSecValueData` de um item (um dicionário), e não os outros atributos, que se entregam; e cada elemento de uma lista.
    static func scrubValues(in result: CFTypeRef?) {
        guard let result else { return }
        switch CFGetTypeID(result) {
        case CFDataGetTypeID():
            scrub(unsafeDowncast(result, to: CFData.self))
        case CFDictionaryGetTypeID():
            let item = unsafeDowncast(result, to: CFDictionary.self)
            if let value = CFDictionaryGetValue(item, Unmanaged.passUnretained(kSecValueData).toOpaque()) {
                scrubValues(in: Unmanaged<AnyObject>.fromOpaque(value).takeUnretainedValue())
            }
        case CFArrayGetTypeID():
            let list = unsafeDowncast(result, to: CFArray.self)
            for index in 0..<CFArrayGetCount(list) {
                scrubValues(in: Unmanaged<AnyObject>.fromOpaque(CFArrayGetValueAtIndex(list, index)).takeUnretainedValue())
            }
        default:
            break
        }
    }

    /// Zera o buffer de um `CFData`, se ele mora num bloco do alocador (`inAllocatorBlock`).
    private static func scrub(_ cf: CFData) {
        let n = CFDataGetLength(cf)
        guard n > 0, let src = CFDataGetBytePtr(cf), inAllocatorBlock(src, n, owner: cf) else { return }
        _ = memset_s(UnsafeMutableRawPointer(mutating: src), n, 0, n)
    }

    /// Os `n` bytes em `src` moram num bloco do alocador — o do próprio objeto (que começa no objeto, com o alocador padrão do CF,
    /// ou 16 bytes antes, com outro alocador) ou um bloco só deles —, e não numa memória mapeada que pode ser só de leitura.
    static func inAllocatorBlock(_ src: UnsafePointer<UInt8>, _ n: Int, owner: CFData) -> Bool {
        let bytes = UInt(bitPattern: src)
        let object = UnsafeRawPointer(Unmanaged.passUnretained(owner).toOpaque())
        for start in [object, object - 16] {
            let size = malloc_size(start)
            let from = UInt(bitPattern: start)
            if size > 0 && bytes >= from && bytes + UInt(n) <= from + UInt(size) { return true }
        }
        return malloc_size(UnsafeRawPointer(src)) >= n
    }
}

/// O resultado de um `copyMatching`, FECHADO (G4, rodada 17, achado 5): não há como pegar o `CFTypeRef` que o Keychain devolve. O valor
/// (um `CFData` da plataforma) só sai pelo `take()`, pelo `KeychainSecret`; os atributos, só sem o valor. A regra de antes acusava o cast
/// só no arquivo que consultava: um leitor que passasse o resultado cru a outro arquivo, e ali o castasse para `Data` (que copia o valor
/// e solta o `CFData` com ele, sem zerar), escapava. Agora o cast não tem de onde partir; e a consulta ao Keychain só existe no
/// adaptador (`SystemKeychainItemStore`, conferido pelo `verify callsites`).
///
/// E o valor que ele não entrega sai zerado: na hora, no acessor que o recusa, e — em todo formato, aberto por qualquer acessor ou por
/// nenhum — quando o resultado morre (G4, rodada 18, achado 2: o resultado que ninguém abria, ou aberto pelo acessor de outro formato,
/// soltava o `CFData` sem zerar).
@_spi(TestSupport) public final class KeychainResult {
    private var platform: CFTypeRef?

    /// O que o `SecItemCopyMatching` (ou um dublê dele) devolveu.
    @_spi(TestSupport) public init(_ platform: CFTypeRef?) { self.platform = platform }

    deinit { KeychainSecret.scrubValues(in: platform) }

    /// O valor, numa cópia com buffer próprio — que quem recebe zera —, com o buffer do `CFData` da plataforma zerado. `nil` se o
    /// resultado não é o valor (atributos, lista, nada), e no segundo `take()`: o `CFData` zerado mantém o comprimento, e entregá-lo
    /// seria um valor de zeros (G4, rodada 19, achado 5) — o resultado o solta.
    @_spi(TestSupport) public func take() -> Data? {
        guard let value = KeychainSecret.take(platform) else { return refuse() }
        platform = nil
        return value
    }

    /// Os atributos de UM item (o dicionário que a consulta de um só devolve). `nil` se o resultado não é um dicionário, ou se ele traz
    /// o valor (`kSecValueData`).
    @_spi(TestSupport) public func attributes() -> [String: Any]? {
        guard let platform, CFGetTypeID(platform) == CFDictionaryGetTypeID() else { return refuse() }
        return Self.withoutValue(unsafeDowncast(platform, to: CFDictionary.self)) ?? refuse()
    }

    /// Os atributos de MUITOS itens (a lista que a consulta de todos devolve). `nil` se o resultado não é uma lista só de dicionários, ou
    /// se algum deles traz o valor.
    @_spi(TestSupport) public func attributeList() -> [[String: Any]]? {
        guard let platform, CFGetTypeID(platform) == CFArrayGetTypeID() else { return refuse() }
        let array = unsafeDowncast(platform, to: CFArray.self)
        var items: [[String: Any]] = []
        for index in 0..<CFArrayGetCount(array) {
            let element = Unmanaged<AnyObject>.fromOpaque(CFArrayGetValueAtIndex(array, index)).takeUnretainedValue()
            guard CFGetTypeID(element) == CFDictionaryGetTypeID(),
                  let item = Self.withoutValue(unsafeDowncast(element, to: CFDictionary.self)) else { return refuse() }
            items.append(item)
        }
        return items
    }

    /// A recusa: o que o resultado traz de valor sai zerado agora, e nada se entrega.
    private func refuse<T>() -> T? {
        KeychainSecret.scrubValues(in: platform)
        return nil
    }

    /// O dicionário, se ele não traz o valor.
    private static func withoutValue(_ item: CFDictionary) -> [String: Any]? {
        guard CFDictionaryGetValue(item, Unmanaged.passUnretained(kSecValueData).toOpaque()) == nil else { return nil }
        return item as? [String: Any]
    }
}
