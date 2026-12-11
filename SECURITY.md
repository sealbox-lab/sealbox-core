# Security

Reports of vulnerabilities are welcome: write to security@sealbox.io.

This repository does not accept code contributions, but reports of flaws are welcome:
in the cryptographic core, in the specification under `docs/`, or in the gap between the two.

When reporting, include the version (the tag), the steps to reproduce, and the impact you see. Please do not publish the
flaw before a fix is available or before we have agreed on a date.

## Scope

What is published here is the cryptographic core only: `Sources/SealboxCrypto`, `Sources/SealboxArgon2id`, the vendored
libsodium source in `Sources/Clibsodium`, the test suites, and the documents in `docs/`. The app's product layer
(interface, storage, composition) is not in this repository.

This repository cannot show that the app on the App Store was built from this code: on iOS, builds are not reproducible
and Apple re-signs the binary (see `README-AUDITOR.md`).
