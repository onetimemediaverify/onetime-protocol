<p align="center">
  <img src="docs/assets/onetime-logo.png" alt="OneTime Verify" width="480">
</p>

<h1 align="center">OneTime Protocol</h1>

<p align="center"><strong>Don't just trust us. Verify it yourself.</strong></p>

<p align="center">
Open cryptographic protocol and independent verification tools for establishing and verifying
the capture-time provenance and integrity of digital media.
</p>

---

OneTime signs photos and videos at the moment they are captured with the OneTime app. This
repository publishes exactly how that signature works and a verifier anyone can run, offline,
without an account and without contacting OneTime. Your file never leaves your computer.

```sh
python verify.py photo.jpg
```

This is the verifier's real output for one of the repository's synthetic test vectors. It was
signed with TEST-ONLY keys, so it is checked against the test trust material, and the verifier
says so:

```text
$ python verify.py --trust test-vectors/trust test-vectors/media/valid/jpeg-v5-identity-omitted.jpg
OneTime Verifier 0.1.0 (offline)
WARNING: Using TEST trust material from test-vectors/trust, not OneTime's built-in production trust. A result here says nothing about real OneTime files.
File:    jpeg-v5-identity-omitted.jpg (image/jpeg, 36,205 bytes)
SHA-256: 1c99750cdecb35ea1abdc0aeb3068a36f6a2ced620889d49a64ad0ff8385903a

VERIFIED -- Signed by OneTime, unchanged since capture.

  PASS           Media unchanged since signing
  PASS           Classical signature (ES256)
  PASS           Signed statements unchanged
  PASS           Signer is OneTime
  PASS           Signing certificate valid now
  PASS           Post-quantum signature (ML-DSA-65)
  PASS           Identity disclosure consistent
  NOT AVAILABLE  Device attestation evidence
  NOT AVAILABLE  Trusted timestamp

What OneTime signed about this capture:
  os_version: TestOS 1.0 (synthetic) [SYSTEM_DERIVED]
  app_version: 0.0.0-test [SYSTEM_DERIVED]
  Device key assurance: REGISTERED_KEY [SYSTEM_DERIVED]
  Platform integrity: NOT_CONFIGURED [SYSTEM_DERIVED]
  Verification started: 2026-01-01T00:00:00Z [SYSTEM_DERIVED]
  Device-reported capture time: 2026-01-01T00:00:00.000Z [DEVICE_REPORTED]
  Location assurance: NOT_DISCLOSED [SYSTEM_DERIVED]
  Creator: Test Creator (synthetic)

OneTime verifies where a file came from and that it is unchanged; it does not judge what the file shows.
```

`NOT AVAILABLE` is not a failure: it marks evidence that a file does not carry. See
[docs/limitations.md](docs/limitations.md).

## What a result means

| Result | Exit code | Meaning |
|---|---|---|
| `VERIFIED` | 0 | Signed by OneTime, unchanged since capture. |
| `ALTERED_OR_DAMAGED` | 1 | Changed after OneTime signed it, or damaged. |
| `OTHER_SIGNER` | 2 | Signed by someone other than OneTime. Says nothing about alteration. |
| `NO_CREDENTIALS` | 3 | No OneTime signature. This does **not** mean the file is fake: many apps and websites remove Content Credentials. |
| `UNSUPPORTED_FORMAT` | 3 | Not a file type OneTime signs (JPEG photos, MP4 videos). |
| `INDETERMINATE` | 4 | The evidence does not allow a conclusion; the report says which check could not be completed. |
| `UNREADABLE` | 5 | The Content Credentials could not be read. |

Every individual check ends in one of `PASS`, `FAIL`, `NOT AVAILABLE`, `NOT CHECKED`,
`UNSUPPORTED` or `INDETERMINATE`. A check that could not be completed is never shown as `PASS`,
and `VERIFIED` requires every mandatory check to pass.

OneTime verifies where a file came from and that it is unchanged. It does not judge whether
what the file shows is true.

## What is checked

1. **The file itself.** The C2PA manifest is located and parsed strictly; the Content
   Authenticity Initiative's open-source validator ([c2pa-rs](https://github.com/contentauth/c2pa-rs))
   checks the hash over the media bytes and every signed statement.
2. **The signer.** The signing certificate must be one of OneTime's pinned signing
   certificates, issued by OneTime's pinned root. Nothing inside a file can add trust.
3. **The classical signature.** ES256 (ECDSA P-256) over the C2PA claim, re-verified
   independently from the embedded bytes.
4. **The post-quantum signature.** An ML-DSA-65 (FIPS 204) countersignature over the claim and
   its classical signature, carried as an RFC 9338 COSE countersignature. Required for every
   file OneTime signs today; it cannot be stripped without detection.
5. **Consistency of what OneTime signed,** such as the creator's choice to include or omit
   connected accounts.
6. **Optionally, a long-term proof package:** a salted commitment to the manifest, its RFC 6962
   Merkle inclusion and the Hedera Consensus Service anchor of the tree head. With `--online`,
   the anchor is compared with a public Hedera mirror node -- corroboration by a third party,
   not a proof by itself.

What cannot be checked from a file is stated plainly in [docs/limitations.md](docs/limitations.md):
for example, the platform's device-attestation evidence is checked by OneTime at capture and
is not in the file.

## Status

| Component | Status |
|---|---|
| C2PA manifest, ES256 signature, pinned OneTime signer | Deployed in production |
| ML-DSA-65 post-quantum countersignature | Deployed in production |
| Signed identity-disclosure statement (provenance v5) | Deployed in production |
| Long-term proof packages (`onetime.proof-package/2`) | Implemented, not deployed: OneTime does not issue them in production yet, so the built-in production trust has no long-term-proof section |
| Trusted timestamps (RFC 3161) | Not used in production: OneTime files carry no timestamp token, and the verifier trusts no timestamp authority |

## Install

Python 3.11 or later.

```sh
git clone https://github.com/onetimemediaverify/onetime-protocol.git
cd onetime-protocol
python -m pip install .
onetime-verify photo.jpg
```

Or run it from the checkout without installing: `python -m pip install -r requirements.txt`,
then `python verify.py photo.jpg`. The verifier is not published to PyPI.

## Usage

```text
onetime-verify FILE [PROOF_PACKAGE] [--json | --verbose] [--offline | --online] [--trust DIR]
```

- `FILE` -- a JPEG or MP4, or the ZIP the OneTime app shares (the media file and a README).
- `PROOF_PACKAGE` -- an optional long-term proof package (JSON).
- `--json` -- the full report as JSON (`onetime.verifier-report/1`); `--verbose` -- every check.
- `--offline` (default) opens no network connection. `--online` allows reading a public Hedera
  mirror node for the long-term proof check.
- `--trust DIR` -- use other trust material, such as the TEST-ONLY material that signs the test
  vectors. The verifier warns whenever it is not using OneTime's built-in production trust.

See [docs/cli.md](docs/cli.md) and [docs/library-usage.md](docs/library-usage.md).

## Repository

| Path | Contents |
|---|---|
| [`specification/`](specification/) | The protocol: algorithms, serialization, manifests, signatures, post-quantum policy, trust, historical validity, long-term proofs, verification procedure, versioning |
| [`src/onetime_verifier/`](src/onetime_verifier/) | The reference verifier |
| [`src/onetime_verifier/trust/production/`](src/onetime_verifier/trust/production/) | OneTime's production root certificate, signing certificate and post-quantum public keys |
| [`test-vectors/`](test-vectors/) | Valid and invalid files signed with TEST-ONLY keys, with expected results |
| [`tools/`](tools/) | The generators for the test vectors |
| [`docs/`](docs/) | Trust model, threat model, limitations, CLI and library usage |
| [`tests/`](tests/) | Unit, integration, security and interoperability tests (all offline) |

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Licence and trademarks

Apache License 2.0 -- see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 OneTime
Verify, Inc. "OneTime", "OneTime Verify", "OneTime Verified" and the OneTime logos are
trademarks of OneTime Verify, Inc.; the licence does not grant permission to use them.
