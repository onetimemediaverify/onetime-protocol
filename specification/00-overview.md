# 00 -- Overview

This specification describes what a photo or video captured with OneTime carries, and how an
independent party checks it without asking OneTime. The reference implementation is the
verifier in this repository (`src/onetime_verifier/`). Every rule below names the module that
enforces it. If this text and the reference verifier disagree, one of them has a bug: please
report it (see `SECURITY.md` for anything that could make the verifier accept what it should
refuse).

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "MAY" and "OPTIONAL" are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in capitals. A "MUST" stated for a OneTime file is a
rule the reference verifier enforces: a file that breaks it does not verify.

"OneTime file" means a JPEG photo or MP4 video whose C2PA manifest was signed by OneTime, or
the OneTime app's share ZIP holding one. "Verifier" means any implementation of this
specification; "the reference verifier" means the code in this repository.

## What a OneTime file proves

A OneTime file that verifies proves two things:

1. **Origin.** OneTime signed the file's Content Credentials (its C2PA manifest) when the photo
   or video was captured with the OneTime app. The signature is made with a signing
   certificate that OneTime publishes and that the verifier pins.
2. **Integrity.** The media bytes and every signed statement are unchanged since OneTime signed
   them.

The verifier's success result is exactly:

    VERIFIED -- Signed by OneTime, unchanged since capture.

## What it does not prove

- It does not prove that what the file shows is true, complete or fairly presented. OneTime
  verifies a file's origin and integrity, not the truth of its content.
- It does not detect or prevent deepfakes, and it does not stop impersonation.
- Statements in the manifest carry a class (see `03-c2pa-manifest.md`). A statement the device
  reported is signed as the device's report, not as something OneTime observed.
- The raw platform attestation evidence (Android Key Attestation, Apple App Attest) is not in
  the file. The file carries OneTime's signed statement of the result, which an outsider cannot
  re-check (see `08-device-attestation.md`).
- A file without OneTime's credentials is never called fake. Many apps and websites remove
  Content Credentials when they re-encode or re-upload a file. The verifier reports such a file
  as `NO_CREDENTIALS`: "No OneTime signature found. This does not mean the file is fake,
  altered or AI-generated" (`src/onetime_verifier/result.py`).

## Layers

A OneTime file is checked layer by layer, from the outside in:

| Layer | What it is | Specification |
|---|---|---|
| Container | A JPEG or MP4, identified from its bytes; or the share ZIP holding one | `10-share-archive.md`, `03-c2pa-manifest.md` |
| Manifest store | The C2PA manifest store (JUMBF, ISO/IEC 19566-5) embedded in the file | `02-serialization.md`, `03-c2pa-manifest.md` |
| Hard binding | The SHA-256 hash in the manifest that covers every media byte | `03-c2pa-manifest.md` |
| Claim and assertions | The C2PA claim, which records the hash of each signed statement | `03-c2pa-manifest.md` |
| Classical signature | ES256 (ECDSA P-256) over the claim, in a COSE_Sign1 (RFC 9052) | `04-signatures.md` |
| Signer | The signing certificate: issued by a pinned OneTime root and itself pinned | `06-certificates-and-trust.md` |
| Post-quantum signature | ML-DSA-65 (FIPS 204) countersignature over the classical signature and the claim (RFC 9338) | `05-post-quantum.md` |
| OneTime's statements | Provenance, identity and capture assertions, including the identity-disclosure rule | `08-device-attestation.md`, `09-identity-disclosure.md` |
| Time | Certificate validity now, and historical validity with independent evidence of time | `07-historical-validity.md`, `12-timestamping.md` |
| Long-term proof (N1-P), optional | A salted commitment to the manifest store, included in a Merkle tree whose sealed head is anchored on a Hedera topic; supplied as a separate proof package | `14-commitments.md` to `17-proof-package.md` |

The full ordered procedure, every check identifier and how the verdict is computed are in
`11-verification-procedure.md`. Version handling is in `13-versioning.md`.

## Status

"Status" describes OneTime's production service (whether files OneTime signs in production
carry the component), except for rows that name this verifier, where it describes the
verifier.

| Component | Status | Checked by |
|---|---|---|
| C2PA manifest in JPEG photos and MP4 videos, with an ES256 claim signature by OneTime's pinned signing certificate | deployed in production | `media.integrity`, `assertions.integrity`, `signature.classical`, `certificate.chain`, `certificate.validity` |
| ML-DSA-65 countersignature under `onetime.pq-policy.v1` (provenance schemas v4 and v5) | deployed in production | `signature.post_quantum` |
| Signed identity-disclosure statement (provenance schema v5) | deployed in production | `identity.disclosure` |
| OneTime's signed device assurance code | deployed in production | shown with the signed statements; `device.attestation` |
| Share ZIP: the media file followed by `README.md` | deployed in production | `input.format` |
| Validation of timestamp-authority tokens by this verifier | not implemented | `timestamp.trusted` |
| Re-checking the platform's attestation evidence from the file | not implemented | `device.attestation` |
| Long-term proof packages (N1-P): commitments, the public commitment tree, Hedera anchors, proof packages | implemented, not deployed | `n1p.*`, `historical.validity` |

OneTime's production service signs only through its device-attested path, and only in
provenance schemas v4 and v5; every production signing certificate the verifier pins is a
post-quantum-generation signer (`src/onetime_verifier/trust/production/trust.json`), so every
production file must carry a valid ML-DSA-65 countersignature.

RFC 3161 trusted timestamps are not used in production: OneTime files carry no timestamp token,
and the verifier trusts no timestamp authority (`12-timestamping.md`).

N1-P is not deployed in production: OneTime issues no proof packages and publishes no N1-P trust
material, and the built-in production trust has `"n1p": null`
(`src/onetime_verifier/trust/production/trust.json`). With it, every N1-P check that depends on
an anchor is `UNSUPPORTED` (`17-proof-package.md`).

## Documents

| File | Subject |
|---|---|
| `01-algorithms.md` | Hash and signature algorithms, COSE algorithm identifiers |
| `02-serialization.md` | Deterministic CBOR, JUMBF boxes, size limits |
| `03-c2pa-manifest.md` | Where the manifest lives, the claim, hard bindings, OneTime's assertions |
| `04-signatures.md` | COSE_Sign1 claim signature and the RFC 9338 countersignature |
| `05-post-quantum.md` | `onetime.pq-policy.v1`: when ML-DSA-65 is required and what "valid" means |
| `06-certificates-and-trust.md` | Trust directories, the post-quantum key bundle, pinning |
| `07-historical-validity.md` | Signatures that outlive their certificates |
| `08-device-attestation.md` | The signed device assurance code, and what cannot be re-checked |
| `09-identity-disclosure.md` | The provenance v5 identity-disclosure rule |
| `10-share-archive.md` | The OneTime app's share ZIP |
| `11-verification-procedure.md` | The ordered procedure, check identifiers, statuses and verdicts |
| `12-timestamping.md` | Why the verifier trusts no timestamp authority |
| `13-versioning.md` | Schema and format versions, and how unknown versions are reported |
| `14-commitments.md` | N1-P: the salted commitment to a manifest store, and what it does not cover |
| `15-merkle-tree.md` | N1-P: the public commitment tree, inclusion proofs and the sealed head |
| `16-hedera-anchoring.md` | N1-P: anchor messages, reading them through mirror nodes, the topic's submit key |
| `17-proof-package.md` | N1-P: `onetime.proof-package/2`, the six `n1p.*` checks, the `n1p` trust section |
