# Command line: `onetime-verify`

`onetime-verify` checks a photo or video captured with OneTime, on your own computer. It needs no
account and no network connection, and it never uploads anything.

## Running it

From a checkout of this repository, without installing:

    python verify.py FILE [PROOF_PACKAGE]

Installed (`pip install .` in the checkout), the same command is:

    onetime-verify FILE [PROOF_PACKAGE]
    python -m onetime_verifier FILE [PROOF_PACKAGE]

Python 3.11 or later is required. The post-quantum check needs the `cryptography` package,
version 48 or later, built with OpenSSL 3.5 or later; without it that check is reported as
`NOT CHECKED` and the result is `INDETERMINATE`, never `VERIFIED`.

## Usage

    usage: onetime-verify [-h] [--json | -v] [--offline | --online] [--trust DIR]
                          [--version]
                          file [proof]

| Argument | Meaning |
|---|---|
| `file` | A JPEG or MP4 file, or the OneTime app's share ZIP. The type is identified from the file's bytes, not its name. |
| `proof` | Optional. A long-term proof package (JSON, `specification/17-proof-package.md`). OneTime does not issue these in production yet. |
| `--json` | Print the full report as JSON (format `onetime.verifier-report/1`). |
| `-v`, `--verbose` | Show every check, its code, its summary and its details. |
| `--offline` | Never use the network. This is the default. |
| `--online` | Let the proof-package check read a public Hedera mirror node. Without a proof package it changes nothing but the reported mode. |
| `--trust DIR` | Use this trust directory instead of OneTime's built-in production trust. |
| `--version` | Print the version and exit. |
| `-h`, `--help` | Print the help and exit. |

`--json` and `--verbose` cannot be combined; neither can `--offline` and `--online`.

## Exit codes

| Code | Verdict | Meaning |
|---|---|---|
| 0 | `VERIFIED` | Signed by OneTime, unchanged since capture. |
| 1 | `ALTERED_OR_DAMAGED` | Changed after OneTime signed it, or damaged. |
| 2 | `OTHER_SIGNER` | Signed by someone other than OneTime. Says nothing about alteration. |
| 3 | `NO_CREDENTIALS` | No OneTime signature found. This does not mean the file is fake. |
| 3 | `UNSUPPORTED_FORMAT` | Not a file type OneTime signs (OneTime signs JPEG and MP4). |
| 4 | `INDETERMINATE` | The available evidence does not allow a conclusion. |
| 5 | `UNREADABLE` | The file's Content Credentials could not be read. |
| 64 | -- | Usage error (bad or conflicting arguments). |
| 70 | `ERROR` | The verifier could not complete, or the trust material cannot be used. Nothing was concluded about the file. |

How each verdict is reached is specified in `specification/11-verification-procedure.md`.

## Output modes

### Default

A header, the verdict sentence, a summary of the checks, and what OneTime signed about the
capture. The checks listed are the signature, integrity, signer and evidence checks, any
long-term proof checks, and any other check that failed. For `NO_CREDENTIALS`,
`UNSUPPORTED_FORMAT` and `UNREADABLE`, only the checks that were performed are listed. While the
signing certificate is valid and no proof package was given, the historical-validity check is
left out, because it only matters once the certificate is no longer valid. The summary of a
check is printed when it is `FAIL`, `UNSUPPORTED` or `INDETERMINATE`. The signed statements are
listed only when the signer, the classical signature and the signed statements all passed. Each signed statement is followed by its class in brackets (see
`specification/03-c2pa-manifest.md`). The last line is always:

    OneTime verifies where a file came from and that it is unchanged; it does not judge what the file shows.

Any text that comes from the file is printed with control characters replaced by `?`, so a file
cannot drive your terminal.

### `--verbose`

Every check, with its summary, `code` and every detail.

### `--json`

The full report on standard output, ASCII-escaped. Warnings are also written to standard error.
The report's fields are specified in `specification/11-verification-procedure.md`.

## Examples

The examples below were produced with this repository's TEST-ONLY test vectors and their
TEST-ONLY trust directory, passed with `--trust`. They are not OneTime files and say nothing
about real OneTime files; the verifier says so in its warning. With the built-in production trust
(no `--trust`), no warning is printed. File digests and paths are shortened here.

### A file that verifies

    $ onetime-verify --trust test-trust photo.jpg
    OneTime Verifier 0.1.0 (offline)
    WARNING: Using TEST trust material from test-trust, not OneTime's built-in production trust. A result here says nothing about real OneTime files.
    File:    photo.jpg (image/jpeg, 36,205 bytes)
    SHA-256: ae7fff3b...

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
    $ echo $?
    0

`NOT AVAILABLE` for device attestation and the timestamp is expected for every OneTime file
today: the attestation evidence is not in the file, and OneTime files carry no
timestamp-authority token. Neither prevents `VERIFIED`.

### A changed photo

    $ onetime-verify --trust test-trust photo.jpg
    ...
    NOT VERIFIED -- This file was changed after OneTime signed it, or it is damaged.

      FAIL           Media unchanged since signing
                       The media bytes are not the bytes OneTime signed.
      PASS           Classical signature (ES256)
      PASS           Signed statements unchanged
      PASS           Signer is OneTime
      ...
    $ echo $?
    1

### The share ZIP

    $ onetime-verify --trust test-trust share.zip
    ...
    File:    share.zip (image/jpeg, 36,102 bytes)
             from the share ZIP entry onetime_1767225600000.jpg
    SHA-256: da790ffa...

    VERIFIED -- Signed by OneTime, unchanged since capture.
    ...

### A file without Content Credentials

    $ onetime-verify photo.jpg
    OneTime Verifier 0.1.0 (offline)
    File:    photo.jpg (image/jpeg, 10,322 bytes)
    SHA-256: 1d0a453b...

    NOT VERIFIED -- No OneTime signature found. This does not mean the file is fake, altered or AI-generated: many apps and websites remove Content Credentials.

      PASS           File type
      NOT AVAILABLE  Content Credentials present

    OneTime verifies where a file came from and that it is unchanged; it does not judge what the file shows.
    $ echo $?
    3

### A file signed by someone else

A TEST-ONLY file checked against the built-in production trust:

    $ onetime-verify photo.jpg
    ...
    NOT VERIFIED -- Signed by someone other than OneTime. This says nothing about whether the file was altered.

      PASS           Media unchanged since signing
      PASS           Classical signature (ES256)
      PASS           Signed statements unchanged
      FAIL           Signer is OneTime
                       The signing certificate was not issued by a OneTime root in this verifier's trust material.
      PASS           Signing certificate valid now
      NOT CHECKED    Post-quantum signature (ML-DSA-65)
      NOT CHECKED    Identity disclosure consistent
      NOT AVAILABLE  Device attestation evidence
      NOT AVAILABLE  Trusted timestamp
      NOT CHECKED    Signed while the certificate was valid
    ...
    $ echo $?
    2

### A ZIP the verifier refuses

    $ onetime-verify --trust test-trust share.zip
    ...
    NOT VERIFIED -- This file's Content Credentials could not be read.

      FAIL           File type
                       The ZIP is not a OneTime share archive this verifier will open: entry name '../onetime_1767225600000.jpg' is not a plain file name
    ...
    $ echo $?
    5

### JSON

    $ onetime-verify --json --trust test-trust photo.jpg
    {
      "format": "onetime.verifier-report/1",
      "verifier": {"name": "onetime-verify", "version": "0.1.0", "c2pa_sdk": "0.91.0"},
      "mode": "offline",
      "media": {"input": "photo.jpg", "media_type": "image/jpeg", "size": 36205,
                "sha256": "sha256:ae7fff3b..."},
      "trust": {"profile": "test", "environment": "test", "builtin": false, "path": "test-trust",
                "digest": "sha256:...", "pq_bundle_id": "test-vectors-1",
                "roots": ["sha256:..."], "signers": ["sha256:...", "sha256:..."], "n1p": false},
      "verdict": "VERIFIED",
      "verdict_text": "VERIFIED -- Signed by OneTime, unchanged since capture.",
      "exit_code": 0,
      "checks": [
        {"id": "input.format", "title": "File type", "status": "PASS",
         "code": "input.supported", "summary": "image/jpeg, identified from its bytes.",
         "details": {}},
        ...
        {"id": "signature.post_quantum", "title": "Post-quantum signature (ML-DSA-65)",
         "status": "PASS", "code": "pq.signature_valid",
         "summary": "The ML-DSA-65 countersignature by a trusted OneTime provenance key verifies over the claim and its classical signature.",
         "details": {"required": true, "kid": "sha256:...", "key_status": "active",
                     "signer_generation": "pq", "algorithm": "ML-DSA-65"}},
        ...
      ],
      "statements": {"provenance": {...}, "claims": [...], "capture": {...}, "identity": {...}},
      "warnings": ["Using TEST trust material from test-trust, not OneTime's built-in production trust. A result here says nothing about real OneTime files."]
    }

(The JSON above is reformatted and shortened; the tool prints it with an indent of two spaces.)

## Errors

| Situation | Output | Exit code |
|---|---|---|
| No file given, unknown option, or conflicting options | the usage line and an error, on standard error | 64 |
| The trust directory cannot be used | `onetime-verify: the trust material cannot be used: <reason>` on standard error | 70 |
| The file does not exist or cannot be read | a report with `File type` FAIL (`input.unreadable`) | 5 |
