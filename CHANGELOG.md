# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added
- `onetime-verify` command and `onetime_verifier` Python package: offline verification of
  photos (JPEG) and videos (MP4) captured with OneTime, and of the OneTime app's share ZIP.
- Checks: C2PA hard binding and assertion hashes (through c2pa-rs), ES256 claim signature
  re-verified independently, signer pinned to OneTime's root and signing certificates,
  certificate validity, ML-DSA-65 post-quantum countersignature (RFC 9338), signed
  identity-disclosure consistency.
- Long-term proof packages (`onetime.proof-package/2`): commitment, RFC 6962 Merkle inclusion
  and Hedera anchor verification, with optional online corroboration through a public mirror
  node. OneTime does not issue these packages in production yet.
- Built-in production trust material; TEST-ONLY trust and test vectors.
- Human, verbose and JSON output; documented exit codes.
- Specifications for every structure the verifier checks.
