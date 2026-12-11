# Vendor — libsodium (source C)

O Sealbox vendoriza o **source C do libsodium** e o compila pelo SwiftPM (target `Clibsodium`).
**Nunca** consumimos o `Clibsodium.xcframework` binário do `swift-sodium` (blob opaco commitado no
repo dele) — a régua de supply-chain exige **fonte auditável, nunca binário opaco**
(`estrutura-projeto-xcode.md` §6/§7; `criptografia.md` §12).

## Proveniência (pin)

- **Upstream:** https://github.com/jedisct1/libsodium (Frank Denis, autor do libsodium)
- **Tag:** `1.0.22-RELEASE`
- **Commit:** `77e1ce5d6dee871c49ef211222ba18ef0c486bda`
  (objeto da tag anotada: `bc5892beb87c388e123baa7c8f4862f30d9206a7`)
- **Autoria:** a tag `1.0.22-RELEASE` é **PGP-assinada por Frank Denis `<github@pureftpd.org>`**
  (GitHub: verified ✓) e aponta exatamente para o commit acima — fecha a cadeia de **autoria**,
  não só a integridade de bytes do hash. Verificável com `git verify-tag` (ver "Re-verificar").
- **Origem:** `src/libsodium/` do commit acima.
- **SHA-256 do source vendorizado** (todos os arquivos em `Sources/Clibsodium/`, exceto este `VENDORING.md`):
  ```
  5240022b073b64ae1ebdfef7d84a8c8d0e68ab4f3dd34e08c378d68dc1e791f2
  ```
  Recomputar:
  ```
  find Sources/Clibsodium -type f -not -name VENDORING.md | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
  ```

## Modificações ao vendorizar (todas auditáveis no `git log`)

1. **Removidos** `Makefile.am`/`Makefile.in` (build autotools — não usado; o SPM compila).
2. **Removidos** os `*.S` (assembly x86; o alvo é arm64).
3. **`include/sodium/version.h` gerado** de `version.h.in` (substitui o passo do `./configure`):
   `SODIUM_VERSION_STRING "1.0.22"`, lib `26.4`, modo **FULL** (sem `SODIUM_LIBRARY_MINIMAL`).
4. **`include/sodium/private/` → `internal/private/`**: movido para fora do `publicHeadersPath`,
   pra o *module build* público só enxergar `sodium.h`; os `.c` acham os internos via
   `cSettings.headerSearchPath("internal")`.
5. **`include/module.modulemap`** adicionado (expõe só `sodium.h`).

Nada do código C upstream foi editado — só removidos arquivos inaplicáveis ao alvo (autotools/ASM)
e gerado o `version.h` (que o `./configure` geraria).

## Compilação

- Compilado pelo Clang do SwiftPM como impl **portável** (sem SIMD/ASM x86): sem `config.h`, os
  guards `#ifdef HAVE_*` do libsodium caem na implementação de referência. **Correto por
  construção** — o KAT N6 valida o Argon2id byte-a-byte. Em arm64 é mais lento que com SIMD;
  calibrar `t` na Fase 2.
- O `Package.swift` define `HAVE_SAFE_ARC4RANDOM=1` e exclui `randombytes/internal/randombytes_internal_random.c`: o
  `randombytes` do libsodium usa o `arc4random` do Darwin (sem `fstat`/`open`/`read` de arquivo de aleatório no binário).
  Só configuração de build; o source vendorizado (e o hash acima) não muda.
- `sodium_init()` + versão `1.0.22` confirmados em runtime no simulador iOS 26 (`ClibsodiumSmokeTests`).

## Re-verificar a proveniência (auditoria)

**Fingerprint ESPERADO da chave do Frank Denis** (confirme ANTES de confiar no `verify-tag`):
```
54A2 B889 2CC3 D6A5 97B9  2B6C 2106 27AA BA70 9FE1
```
Web-of-trust fechado por DUAS FONTES INDEPENDENTES (auditoria 10/07, §R.16 P7 + reconciliação W6):
o key block publicado na página oficial de instalação (`libsodium.gitbook.io/doc/installation`) e o
publicado no keyserver público (`keyserver.ubuntu.com`, lookup pelo fingerprint) importam exatamente
este fingerprint — o MESMO que assina a tag `1.0.22-RELEASE`. Não é mais `[unknown]` do web-of-trust.
(O `keys.openpgp.org` NÃO tem a chave — "No key found"; registrado para não re-tentar às cegas.)

```
# 1. AUTORIA — cadeia PGP (não só o hash). Após importar a chave pública do Frank Denis
#    (da página oficial acima) e CONFERIR o fingerprint == o esperado:
git clone --branch 1.0.22-RELEASE https://github.com/jedisct1/libsodium /tmp/ls
git -C /tmp/ls verify-tag 1.0.22-RELEASE   # → Good signature from "Frank Denis <github@pureftpd.org>"

# 2. CONTEÚDO — o source vendorizado == upstream da tag (descontando as 5 modificações de
#    empacotamento acima): comparar /tmp/ls/src/libsodium/ com Sources/Clibsodium/.
```
