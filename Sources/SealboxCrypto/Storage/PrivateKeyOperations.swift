/// Marker (ISP): as operações de chave privada vão pelos subprotocolos focados
/// (`HPKEDecrypting`, `Signing`). A abstração pertence ao consumidor — o kit quer
/// assinar/decifrar, nunca materializar a chave. Material de chave nunca sobe à app.
@_spi(TestSupport) public protocol PrivateKeyOperations {}
