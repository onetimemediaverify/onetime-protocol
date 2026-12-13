# 11 -- Verification procedure

This document specifies the complete, ordered procedure the reference verifier runs on one
file, every check identifier with its statuses and codes, how the verdict is computed, and the
verdict texts and exit codes. The reference implementation is `verify_file` in
`src/onetime_verifier/verify.py`, with the result model in `src/onetime_verifier/result.py` and
the command line in `src/onetime_verifier/cli.py`.

## Principles

- **A check that could not be completed is never PASS.**
- **`VERIFIED` only when every mandatory check passed.** Anything the verifier cannot establish
  is reported as such.
- **The verifier never crashes on input.** Any unexpected error yields the verdict `ERROR`
  ("Nothing was concluded about the file"), never a pass.
- **Nothing is uploaded.** In offline mode (the default) no network connection is opened.

## Inputs

| Input | Default |
|---|---|
| the file: a JPEG, an MP4, or the OneTime app's share ZIP | required |
| a long-term proof package | none |
| trust material (`06-certificates-and-trust.md`) | the built-in production trust |
| mode: offline or online (online lets only the proof-package check read Hedera mirror nodes, `16-hedera-anchoring.md`) | offline |
| the current time | the verifier's clock (UTC) |

## Statuses

Every check ends in exactly one status (`Status`, `src/onetime_verifier/result.py`):

| Status | Meaning |
|---|---|
| `PASS` | the check was performed and succeeded |
| `FAIL` | the check was performed and failed |
| `NOT_AVAILABLE` | the evidence the check needs is not present |
| `NOT_CHECKED` | not performed: an earlier result decided the outcome, the signer is not OneTime, or a capability is missing |
| `UNSUPPORTED` | a version or algorithm this verifier does not support |
| `INDETERMINATE` | performed, but no conclusion could be drawn |

## The procedure

The steps run in this order. Steps 1 to 3 can end the procedure early with a verdict; every
check not reached is then reported `NOT_CHECKED` with code `not_checked` ("Not checked: an
earlier step decided the result.").

### Step 1 -- Input: `input.format` ("File type")

| Condition | Status | Code | Verdict |
|---|---|---|---|
| the file cannot be read | FAIL | `input.unreadable` | `UNREADABLE` (end) |
| it is larger than 4 GiB + 1 MiB | FAIL | `input.too_large` | `UNREADABLE` (end) |
| it is a ZIP the verifier refuses (`10-share-archive.md`) | FAIL | `archive.refused` | `UNREADABLE` (end) |
| the media (or the ZIP's media entry) is not JPEG or MP4 by its bytes | UNSUPPORTED | `input.unsupported` | `UNSUPPORTED_FORMAT` (end) |
| otherwise | PASS | `input.supported` | continue |

The report records the media type, size and SHA-256 of the media that is verified.

### Step 2 -- Manifest store: `credentials.present`, `credentials.structure`

The verifier locates and parses the manifest store with its own strict parser
(`02-serialization.md`, `03-c2pa-manifest.md`).

| Condition | Check | Status | Code | Verdict |
|---|---|---|---|---|
| no C2PA manifest store | `credentials.present` | NOT_AVAILABLE | `credentials.absent` | `NO_CREDENTIALS` (end) |
| the store, or the file around it, is malformed or ambiguous | `credentials.present` PASS, then `credentials.structure` | FAIL | `jumbf.malformed` | `UNREADABLE` (end) |
| otherwise | `credentials.present` | PASS | `credentials.found` | continue |

### Step 3 -- C2PA validation: `credentials.structure` ("Content Credentials well formed")

The C2PA validator reads the file offline against the trust roots only
(`03-c2pa-manifest.md`). The verifier then takes the active manifest (the last one) from its own
parse, requires it to be the one the validator reported as active (when the validator reports
one), and parses its claim signature strictly (`04-signatures.md`).

| Condition | Status | Code | Verdict |
|---|---|---|---|
| the C2PA validator cannot be loaded or configured | NOT_CHECKED | `c2pa.unavailable` | `ERROR` (end) |
| the validator cannot read the manifest | FAIL | `c2pa.unreadable` | `UNREADABLE` (end) |
| the active manifest differs, or the claim signature is malformed | FAIL | `manifest.malformed` | `UNREADABLE` (end) |
| otherwise | PASS | `manifest.parsed` | continue |

The PASS details carry the active manifest label, the claim label, the validator's validation
state and, when any, the number of ingredients and the validator failure codes this verifier
does not classify (`unclassified_c2pa_failures`; also added to the report's warnings).

### Step 4 -- Signer: `certificate.chain` ("Signer is OneTime")

The independent signer check of `06-certificates-and-trust.md`.

| Condition | Status | Code |
|---|---|---|
| pinned OneTime signer under a pinned root, and the C2PA validator reports no credential problem | PASS | `trust.anchor_known` |
| pinned OneTime signer that is not valid now, and the validator's only credential code is `signingCredential.untrusted` (explained by expiry, recorded as `c2pa_codes_explained_by_expiry`) | PASS | `trust.anchor_known` |
| pinned OneTime signer, but the C2PA validator reports any other credential problem | INDETERMINATE | `trust.validators_disagree` |
| no root in the trust material issued the certificate | FAIL | `trust.anchor_unknown` |
| no certificate, unparseable, or not a valid signing certificate | FAIL | `trust.chain_invalid` |
| issued by a pinned root but not a pinned signing certificate | FAIL | `trust.signer_not_pinned` |

Details: `leaf_sha256`, `leaf_subject`, `leaf_issuer`, `chain_length_in_file`, and when known
`root_sha256`, `signer_profile` and the validator's `c2pa_codes`.

### Step 5 -- Classical signature: `signature.classical` ("Classical signature (ES256)")

| Condition | Status | Code |
|---|---|---|
| the protected header's `alg` is not `-7` | UNSUPPORTED | `signature.algorithm_unsupported` |
| no readable signing certificate | NOT_CHECKED | `signature.no_certificate` |
| ES256 verifies independently over `Sig_structure`, and the validator reports no claim-signature failure | PASS | `signature.valid` |
| otherwise | FAIL | `signature.invalid` |

This step runs for any signer whose certificate parses, including other signers.

### Step 6 -- Media: `media.integrity` ("Media unchanged since signing")

| Condition | Status | Code |
|---|---|---|
| the validator reports a hard-binding failure | FAIL | `media.hash_mismatch` |
| the validator reports `assertion.dataHash.match` (JPEG) or `assertion.bmffHash.match` (MP4) | PASS | `media.hash_match` |
| neither | INDETERMINATE | `media.binding_not_reported` |

### Step 7 -- Assertions: `assertions.integrity` ("Signed statements unchanged")

| Condition | Status | Code |
|---|---|---|
| the validator reports an assertion failure, or two assertions share a label | FAIL | `assertions.mismatch` |
| the validator reports `assertion.hashedURI.match` | PASS | `assertions.hash_match` |
| neither | INDETERMINATE | `assertions.not_reported` |

### Step 8 -- Certificate validity now: `certificate.validity` ("Signing certificate valid now")

PASS `certificate.valid`; INDETERMINATE `certificate.expired` or `certificate.not_yet_valid`;
NOT_CHECKED `certificate.absent` (`07-historical-validity.md`).

### Step 9 -- OneTime's protections

Only when the signer check found a pinned OneTime signer under a pinned root (status PASS or
INDETERMINATE in step 4). Otherwise both checks are NOT_CHECKED with code `not_checked` ("Only
checked for files signed by OneTime.").

- `signature.post_quantum` ("Post-quantum signature (ML-DSA-65)"): `onetime.pq-policy.v1`,
  every code and status in `05-post-quantum.md`.
- `identity.disclosure` ("Identity disclosure consistent"): `09-identity-disclosure.md`.

### Step 10 -- Device attestation: `device.attestation` ("Device attestation evidence")

Always NOT_AVAILABLE, code `attestation.not_in_file` (`08-device-attestation.md`). It never
affects the verdict.

### Step 11 -- Timestamp: `timestamp.trusted` ("Trusted timestamp")

| Condition | Status | Code |
|---|---|---|
| the validator reports any `timeStamp.*` code | NOT_CHECKED | `timestamp.untrusted_authority` |
| otherwise | NOT_AVAILABLE | `timestamp.absent` |

It never affects the verdict (`12-timestamping.md`).

### Step 12 -- Long-term proof package (optional)

Only when a proof package is supplied.

| Condition | Check | Status | Code |
|---|---|---|---|
| the package cannot be read | `n1p.package` | FAIL | `package.unreadable` |
| it is larger than 64 KiB | `n1p.package` | FAIL | `package.too_large` |
| otherwise | `n1p.package`, `n1p.commitment`, `n1p.inclusion`, `n1p.anchor`, `n1p.topic_key`, `n1p.evidence_time` | `17-proof-package.md` | |

When the package cannot be read or is too large, only `n1p.package` is reported. Otherwise all
six `n1p.*` checks are reported, with the statuses and codes of `17-proof-package.md`. The
commitment is computed over the manifest store the verifier extracted in step 2
(`14-commitments.md`). A package that passes all six checks online yields an independent
evidence time for step 13.

### Step 13 -- Historical validity: `historical.validity` ("Signed while the certificate was valid")

`07-historical-validity.md`: NOT_CHECKED (signer not OneTime), NOT_AVAILABLE
(`historical.no_proof`, `historical.no_evidence`), PASS (`historical.valid`) or FAIL
(`historical.expired`, `historical.not_yet_valid`).

### Step 14 -- Signed statements

When `certificate.chain`, `signature.classical` and `assertions.integrity` are all PASS, the
report's `statements` hold what OneTime signed about the capture (`03-c2pa-manifest.md`).
Otherwise `statements` is empty.

## The verdict

After an early end (steps 1 to 3), the verdict is the one stated there. Otherwise it is the
first that applies (`_verdict`, `src/onetime_verifier/verify.py`):

| Order | Condition | Verdict |
|---|---|---|
| 1 | `certificate.chain` is FAIL | `OTHER_SIGNER` |
| 2 | `signature.classical`, `media.integrity` or `assertions.integrity` is FAIL; or `signature.post_quantum` is FAIL with code `pq.signature_invalid`, `pq.signature_missing`, `pq.signature_malformed` or `pq.commitment_mismatch` | `ALTERED_OR_DAMAGED` |
| 3 | any of `input.format`, `credentials.present`, `credentials.structure`, `media.integrity`, `signature.classical`, `assertions.integrity`, `certificate.chain` is not PASS | `INDETERMINATE` |
| 4 | `signature.post_quantum` is neither PASS nor NOT_AVAILABLE | `INDETERMINATE` |
| 5 | `identity.disclosure` is neither PASS nor NOT_AVAILABLE | `INDETERMINATE` |
| 6 | neither `certificate.validity` nor `historical.validity` is PASS | `INDETERMINATE` |
| 7 | `historical.validity` is FAIL (even while `certificate.validity` is PASS) | `INDETERMINATE` |
| 8 | any `n1p.*` check is FAIL | `INDETERMINATE` |
| 9 | the C2PA validator reported failure codes this verifier does not classify | `INDETERMINATE` |
| 10 | otherwise | `VERIFIED` |

Order matters: a file whose signer is not OneTime is reported `OTHER_SIGNER` even when its media
also fails the hash check. That verdict makes no statement about alteration; its text says so.

An unexpected internal error at any point yields `ERROR`, with the error in the report's
warnings.

## Verdict texts and exit codes

| Verdict | Text | Exit code |
|---|---|---|
| `VERIFIED` | VERIFIED -- Signed by OneTime, unchanged since capture. | 0 |
| `ALTERED_OR_DAMAGED` | NOT VERIFIED -- This file was changed after OneTime signed it, or it is damaged. | 1 |
| `OTHER_SIGNER` | NOT VERIFIED -- Signed by someone other than OneTime. This says nothing about whether the file was altered. | 2 |
| `NO_CREDENTIALS` | NOT VERIFIED -- No OneTime signature found. This does not mean the file is fake, altered or AI-generated: many apps and websites remove Content Credentials. | 3 |
| `UNSUPPORTED_FORMAT` | NOT VERIFIED -- This file type is not one OneTime signs. | 3 |
| `INDETERMINATE` | INDETERMINATE -- The available evidence does not allow a conclusion. See the checks below. | 4 |
| `UNREADABLE` | NOT VERIFIED -- This file's Content Credentials could not be read. | 5 |
| `ERROR` | ERROR -- The verifier could not complete. Nothing was concluded about the file. | 70 |

The command-line tool also exits 64 on a usage error, and 70 when the trust material cannot be
used (`src/onetime_verifier/cli.py`).

## The report

The report (`Report.to_dict`, `src/onetime_verifier/result.py`) has the format
`onetime.verifier-report/1`:

| Field | Content |
|---|---|
| `format` | `"onetime.verifier-report/1"` |
| `verifier` | `name`, `version`, and `c2pa_sdk` (the C2PA validator's version) when it ran |
| `mode` | `"offline"` or `"online"` |
| `media` | `input` (the file name, without its directory), and when known `media_type`, `size`, `sha256`; for a share ZIP also `container`, `entry`, `readme_present` |
| `trust` | the trust material used (`06-certificates-and-trust.md`) |
| `verdict`, `verdict_text`, `exit_code` | as above |
| `checks` | every check: `id`, `title`, `status`, `code`, `summary`, `details` |
| `statements` | OneTime's signed statements (step 14), or `{}` |
| `warnings` | e.g. non-production trust material, unclassified validator codes, an internal error |

Checks are listed in this order: `input.format`, `credentials.present`,
`credentials.structure`, `media.integrity`, `signature.classical`, `assertions.integrity`,
`certificate.chain`, `certificate.validity`, `signature.post_quantum`, `identity.disclosure`,
`device.attestation`, `timestamp.trusted`; then, when a proof package was supplied,
`n1p.package`, `n1p.commitment`, `n1p.inclusion`, `n1p.anchor`, `n1p.topic_key`,
`n1p.evidence_time`; then `historical.validity` (which is absent after an early end).
