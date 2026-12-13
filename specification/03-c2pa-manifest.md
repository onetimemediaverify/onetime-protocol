# 03 -- The C2PA manifest

OneTime's Content Credentials are a C2PA manifest (C2PA Technical Specification 2.x) embedded
in the photo or video. This document specifies where the manifest store sits, which claim and
hard bindings OneTime uses, and the OneTime assertions a verifier reads.

## Media types

A verifier MUST identify the media type from the file's bytes, never from its name or
extension (`src/onetime_verifier/media.py`):

| Type | Identified by |
|---|---|
| `image/jpeg` | the first three bytes are `ff d8 ff` |
| `video/mp4` | bytes 4 to 7 are `ftyp` (an ISO BMFF file, ISO/IEC 14496-12, whose first box is `ftyp`) |
| `application/zip` | the first four bytes are `50 4b 03 04`; see `10-share-archive.md` |

OneTime signs JPEG photos and MP4 videos only. Any other type is reported as
`UNSUPPORTED_FORMAT`. The media type is passed explicitly to the C2PA validator; it is never
guessed from a file name (`src/onetime_verifier/c2pa_layer.py`).

## Where the manifest store sits

Exactly one C2PA manifest store MUST be present. A file with none is reported as
`NO_CREDENTIALS`; a file with two or more is refused as `UNREADABLE`
(`src/onetime_verifier/jumbf.py`).

### JPEG: APP11 segments

The store is carried in APP11 (`ff eb`) marker segments, as C2PA specifies for JPEG (JPEG XT box
format, ISO/IEC 18477-3). The verifier reads the segments that precede the first start-of-scan
(`ff da`) or end-of-image (`ff d9`) marker. Each APP11 segment whose body begins with `JP` is a
JUMBF packet:

| Offset in the segment body | Size | Field |
|---|---|---|
| 0 | 2 | `JP` (common identifier) |
| 2 | 2 | box instance number `En`, big-endian |
| 4 | 4 | packet sequence number `Z`, big-endian |
| 8 | 8 | `LBox` and `TBox` of the JUMBF superbox |
| 16 | rest | the superbox's next bytes |

Packets with the same `En` form one JUMBF box. Within a group, `Z` MUST start at 1 and increase
by 1 per segment, and each segment body MUST be at least 16 bytes. The box is the first packet's
bytes from offset 8, followed by each continuation packet's bytes from offset 16 (a continuation
repeats `LBox` and `TBox`, which are skipped). The reassembled bytes MUST begin with a `jumb`
superbox whose `LBox` is within the reassembled length and at most 4 MiB; bytes after that
length are not part of the box. Every APP11 JUMBF group MUST parse; a group whose top-level
superbox is not labelled `c2pa` is not a manifest store and is otherwise ignored
(`store_from_app11`, `_jpeg_store`, `src/onetime_verifier/jumbf.py`).

### MP4: the top-level C2PA `uuid` box

The store is carried in a top-level box of type `uuid` whose 16-byte extended type is

    d8fec3d6-1b0e-483c-9297-5828877ec481

(`C2PA_UUID`, `src/onetime_verifier/jumbf.py`). Its body, after the extended type, is:

| Field | Size |
|---|---|
| version and flags (ISO BMFF FullBox) | 4 bytes |
| purpose | null-terminated string |
| when the purpose is `manifest`: the 64-bit offset field C2PA defines | 8 bytes |
| the JUMBF manifest store | rest |

Only a box whose purpose is `manifest` carries the store; C2PA `uuid` boxes with another purpose
(for example `merkle`) are skipped. The verifier walks the top-level boxes only, by seeking. The
C2PA `uuid` box MUST use a 32-bit box size (a box using the 64-bit `largesize` form is refused)
and MUST NOT exceed 4 MiB + 64 bytes.

## The claim

The active manifest's claim MUST be in a superbox labelled `c2pa.claim.v2` (C2PA 2.x) or
`c2pa.claim`; OneTime writes `c2pa.claim.v2`. The claim's CBOR is decoded and validated by the
C2PA validator; the reference verifier uses the claim's bytes, exactly as embedded, as the
detached payload of both signatures (`04-signatures.md`).

## What the C2PA validator checks

The reference verifier runs the Content Authenticity Initiative's open-source validator
(c2pa-rs, through c2pa-python) on the file (`src/onetime_verifier/c2pa_layer.py`), configured
as follows -- every setting stated, none left to a library default:

- the only trust anchors are the roots in the chosen trust directory, given as manifest
  anchors; no timestamp-authority anchors are given (`12-timestamping.md`);
- remote manifest fetching is off and OCSP fetching is off: reading a file never makes a
  network request the file chose;
- thumbnail generation is off.

The validator recomputes the hard binding and the hash of every assertion the claim references,
verifies the claim signature, and reports success and failure codes for the active manifest.
The reference verifier classifies those codes (`src/onetime_verifier/c2pa_layer.py`,
`src/onetime_verifier/verify.py`):

| Codes | Meaning | Effect |
|---|---|---|
| `assertion.dataHash.match` (JPEG), `assertion.bmffHash.match` (MP4) | the hard binding matched | required for `media.integrity` PASS |
| `assertion.dataHash.mismatch`, `assertion.bmffHash.mismatch`, `assertion.boxesHash.mismatch`, `assertion.dataHash.missing`, `assertion.bmffHash.missing`, `assertion.dataHash.malformed`, `assertion.bmffHash.malformed`, `algorithm.unsupported` | the media bytes are not the bytes that were signed | `media.integrity` FAIL |
| `assertion.hashedURI.match` | every referenced assertion matched its hash | required for `assertions.integrity` PASS |
| any other failure code beginning `assertion.`, `claim.` or `manifest.` | a signed statement is missing or not the one the claim references | `assertions.integrity` FAIL |
| `claimSignature.mismatch`, `claimSignature.missing`, `claimSignature.invalid` | the claim signature does not verify | `signature.classical` FAIL |
| `signingCredential.expired`, `claimSignature.outsideValidity`, `signingCredential.notYetValid` | a question of time, never evidence of alteration | recorded with `certificate.validity` |
| `signingCredential.untrusted`, `signingCredential.invalid`, `signingCredential.revoked`, `signingCredential.ocsp.revoked` | the validator's view of the signer's credential | recorded; never relied on alone (`06-certificates-and-trust.md`) |
| any code beginning `timeStamp.` | a timestamp is present | `timestamp.trusted` NOT_CHECKED (`12-timestamping.md`) |
| any other failure code | not classified by this verifier version | a warning, and the verdict is at most `INDETERMINATE` |

If the validator cannot read the manifest at all, the file is `UNREADABLE`.

## Hard bindings

The hard binding ties the manifest to every byte of the media.

- **JPEG: `c2pa.hash.data`.** A SHA-256 hash over the whole file except one excluded byte range:
  the range the manifest store occupies. A verifier MUST find the success code
  `assertion.dataHash.match`; otherwise `media.integrity` is not PASS.
- **MP4: `c2pa.hash.bmff.v3`.** The C2PA BMFF hash. OneTime uses its Merkle-tree form over the
  `mdat` box with SHA-256, and the exclusions C2PA 2.x defines for ISO BMFF (the C2PA `uuid`
  box, `ftyp` and `mfra`). A verifier MUST find the success code `assertion.bmffHash.match`;
  otherwise `media.integrity` is not PASS.

If the validator reports neither a binding failure nor the success code, `media.integrity` is
`INDETERMINATE` (`media.binding_not_reported`), never PASS.

## OneTime's assertions

The verifier reads only assertions referenced by the signed claim, as the C2PA validator read
them, after their hashes were checked. Unsigned metadata outside the manifest, such as EXIF or
XMP segments, is never read and never shown as signed (`src/onetime_verifier/assertions.py`).
Two assertions with the same label in the active manifest are refused as ambiguous
(`assertions.integrity` FAIL).

The signed statements are shown in the report (`statements`) only when `certificate.chain`,
`signature.classical` and `assertions.integrity` all PASS (`src/onetime_verifier/verify.py`).

### `com.onetime.provenance`

OneTime's own statement about the capture. The fields a verifier reads:

| Field | Meaning |
|---|---|
| `schema` | e.g. `onetime.provenance.device-attested.v5` (`13-versioning.md`) |
| `processing_mode` | `DEVICE_ATTESTED`: the media never left the device; OneTime authored and signed the manifest without seeing the media |
| `server_inspected_media` | `false` for device-attested captures |
| `capture_kind`, `provenance_kind`, `kind_caveat`, `scope_statement` | what kind of capture this is, and the scope of what the signature means |
| `session_issued_at` | when OneTime started the verification session for this capture (OneTime's statement) |
| `device` | `assurance_code` from the vocabulary `onetime.device-assurance.v1` (`08-device-attestation.md`) |
| `platform_integrity` | `code` from the vocabulary `onetime.platform-integrity.v1` (`08-device-attestation.md`) |
| `claims` | the classified claims: each with `key`, `label`, `value`, `class`, `source` and `precision` |
| `protection.post_quantum` | the post-quantum declaration (schema v4 and later; `05-post-quantum.md`) |
| `social_identity_disclosure` | the identity-disclosure statement (schema v5; `09-identity-disclosure.md`) |

Other fields are covered by both signatures but not interpreted by this verifier.

### `com.onetime.identity`

The creator's identity as OneTime signed it: `display_name`, `assurance_tier`,
`assurance_wording`, `linked_accounts` (each with fields such as `network`, `provider`,
`handle`, `display_handle`, `proof_method`, `verified_at`), `disclaimer`, and the capture
identity snapshot `capture_identity` that states the disclosure policy
(`09-identity-disclosure.md`).

### `com.onetime.capture`

Capture details as OneTime signed them; the verifier shows `claimed_time`, `time_assurance`,
`timezone_offset`, `timezone`, `timezone_name`, `location_disclosure`, `location_assurance`,
`media_kind` and `duration` when present.

### Standard assertions

A OneTime manifest also carries `c2pa.actions.v2`, the hard binding, and, when present,
`stds.schema-org.CreativeWork`, `stds.schema-org.Place` and `stds.exif`. The verifier shows a
signed `stds.schema-org.Place` and the GPS fields of a signed `stds.exif` assertion
(`src/onetime_verifier/assertions.py`).

## Claim classes

Every claim in `com.onetime.provenance` carries a class. The class says how the value was
obtained; the signature proves only that OneTime signed it.

| Class | Meaning |
|---|---|
| `SYSTEM_DERIVED` | Established by OneTime's capture pipeline (the app and OneTime's service) and covered by the signature. |
| `PERMISSION_DEPENDENT` | Collected only with an explicit device permission; availability and precision are limited by the platform. |
| `USER_DECLARED` | Stated by the creator. The signature proves who said it, not that it is true. |
| `DEVICE_REPORTED` | Reported by the OneTime app on the capturing device. OneTime signed what the device reported; it did not observe it. |
| `CARRIER_CORROBORATED` | The mobile network operator's own answer, or the statement that none was available. OneTime recorded and signed it; it did not measure it. |

A verifier MUST show each claim with its class, and MUST NOT present a `USER_DECLARED`,
`DEVICE_REPORTED` or `CARRIER_CORROBORATED` value as observed or established by OneTime. The
reference command-line tool prints the class in brackets after each value
(`src/onetime_verifier/cli.py`).
