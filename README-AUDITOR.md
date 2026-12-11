# Sealbox — the cryptographic core (source-available, not open source)

This repository contains the cryptographic core of the Sealbox iOS app, published for one purpose: so that anyone can
read it, compile it and run the tests for noncommercial purposes, and check that the cryptography does what the documentation says. It is not open
source: the license (LICENSE) is the PolyForm Strict License 1.0.0, which allows any noncommercial use of the software,
such as reading and compiling it and running the tests, and does not allow distributing it or making changes or new works
based on it. The text of LICENSE is what governs. For any other use, contact contact@sealbox.io. See also NOTICE (owner, trademarks, no contributions) and
THIRD_PARTY (notices for the libsodium source, the EFF and BIP-39 word lists and the test vectors from IETF documents, Wycheproof, NIST, python-mnemonic and the Argon2 reference implementation).

## What is here

- `Sources/SealboxCrypto` — the message formats, the seal, the composite identity (Ed25519 + ML-DSA-65), the session,
  the backup and the codecs. The primitives come from Apple's CryptoKit (HPKE, AES-GCM, ChaCha20-Poly1305, HKDF, X-Wing,
  ML-DSA-65); the composition is ours.
- `Sources/SealboxArgon2id` — Argon2id for the backup password, on top of libsodium.
- `Sources/Clibsodium` — the libsodium C source, vendored (version, commit and digest in `VENDORING.md`).
- `Sources/SealboxCryptoTestSupport` and `Tests/` — the test suites: official vectors (KATs), regressions and
  properties.
- `docs/` — the cryptographic specification and the security model (written in Portuguese).
- `SHA256SUMS` — the digest of every file in this release.

## Build and test

Requires Xcode with the iOS 26 SDK and an iOS 26 simulator:

```
xcodebuild test -scheme SealboxCrypto-Package -destination 'platform=iOS Simulator,name=<an iOS 26 simulator>'
```

The suites use Swift Testing: the result of each test appears on the `✔ Test`/`✘ Test` lines of the output.

## What this proves, and what it does not

- **It proves** that this code does what the specification in `docs/` describes, in the tests you run yourself.
- **It does not prove that the App Store app was built from this code.** On iOS, the correspondence between the
  distributed binary and the source cannot be demonstrated: builds are not reproducible and Apple re-signs the binary.
  What can be checked from outside is this core and the absence of an observable server on the device's network.
- The product layer (interface, storage, composition) is not here.

## Provenance

Each version is published as a clean tree, with a signed tag; the SHA-256 of the artifacts is also published at
sealbox.io. Check both before trusting a copy.

## Security reports

See `SECURITY.md`.
