import Testing
import Clibsodium

/// Smoke do vendor do libsodium (source C compilado pelo SPM, não o xcframework binário).
/// Confirma que o target `Clibsodium` linka e roda em runtime no alvo iOS 26. O KAT byte-equal
/// do Argon2id é o N6 (com o wrapper `Argon2id`/`KeyDerivation`, passo seguinte).
@Suite("Clibsodium vendor — smoke")
struct ClibsodiumSmokeTests {

    @Test("sodium_init() inicializa (rc >= 0)")
    func sodiumInit() {
        // 0 = inicializou; 1 = já inicializado; -1 = falha.
        #expect(sodium_init() >= 0)
    }

    @Test("versão vendorizada == 1.0.22")
    func version() {
        #expect(String(cString: sodium_version_string()) == "1.0.22")
    }
}
