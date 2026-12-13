# Threat model

This page describes what an attacker can and cannot achieve against the verifier, and how the
verifier protects the computer it runs on. Report anything that contradicts it privately, as
`SECURITY.md` describes.

## What the verifier protects

1. **The correctness of the verdict.** `VERIFIED` must mean that OneTime signed the file and that
   it is unchanged since. No crafted input may produce `VERIFIED`, or a `PASS` for any check,
   when that is not true.
2. **The user's computer.** Reading a file must not execute anything, write anywhere but the
   verifier's own temporary files, exhaust memory without bound, or control the terminal.
3. **The user's privacy.** Nothing is uploaded, and in offline mode no network connection is
   opened.

## The attacker

The attacker can supply any file: a photo or video, a share ZIP, a proof package, with any bytes.
They can take a genuine OneTime file and change, add, remove or rearrange any part of it. They can
obtain certificates from public certificate authorities, sign their own C2PA manifests, copy
OneTime's manifests and proof packages between files, and write to Hedera topics of their own. They do not hold OneTime's private
signing keys, and they cannot change the verifier's code or the trust directory the user chose.

## What an attacker cannot do

| Attempt | Result | Why |
|---|---|---|
| Change pixels, audio or video frames | `ALTERED_OR_DAMAGED` | the hard binding no longer matches (`media.integrity`) |
| Change a signed statement (time, identity, a claim) | `ALTERED_OR_DAMAGED` | its hash no longer matches the claim (`assertions.integrity`) |
| Change the claim | `ALTERED_OR_DAMAGED` | the ES256 signature fails (`signature.classical`) |
| Copy a OneTime manifest into another photo or video | `ALTERED_OR_DAMAGED` | the hard binding covers the media bytes |
| Re-sign the file with their own C2PA certificate, including one from a public certificate authority | `OTHER_SIGNER` | the signer must be issued directly by a pinned OneTime root and be a pinned signing certificate; the C2PA validator is given only OneTime's roots |
| Use another certificate issued by OneTime's root (for another purpose) | `OTHER_SIGNER` | only pinned signing certificates may sign photos and videos (`trust.signer_not_pinned`) |
| Remove the ML-DSA-65 countersignature | `ALTERED_OR_DAMAGED` | the claim declares it, the schema requires it, and the pinned signer is post-quantum-generation (`pq.signature_missing`) |
| Remove the post-quantum declaration from the claim | not `VERIFIED` | it breaks OneTime's ES256 signature; with a new signature the signer is no longer OneTime |
| Add a second or abbreviated countersignature | `ALTERED_OR_DAMAGED` or `UNREADABLE` | exactly one, under label 11, and no label 12 (`pq.signature_malformed`); a duplicated header label makes the signature unreadable |
| Move a countersignature to another manifest | `ALTERED_OR_DAMAGED` | the manifest label is inside the signed message (`pq.signature_invalid`) |
| Countersign with their own ML-DSA-65 key | not `VERIFIED` | the key id must match the claim's declaration and a trusted `provenance` key (`pq.commitment_mismatch`, `pq.key_untrusted`) |
| Strip the creator's identity to fake an omission, or hide an omission | not `VERIFIED` | provenance v5 signs the disclosure choice in the claim (`identity.disclosure`) |
| Add a second manifest store or a second claim, or make the two validators read different manifests | `UNREADABLE` | ambiguity is refused: exactly one store, exactly one claim per manifest, and the active manifest must be the last one and the one the C2PA validator reports |
| Use ambiguous CBOR (non-shortest or indefinite lengths, duplicate keys) | refused | the decoder is strict; signed structures are built from the embedded bytes, never re-encoded |
| Add a timestamp from a timestamp authority | no effect on the verdict | the verifier trusts no timestamp authority (`timestamp.trusted` is `NOT_CHECKED`) |
| Put a root, certificate or key in the file or a proof package | ignored | trust comes only from the trust directory |
| Attach a valid proof package to a file whose media was changed | `ALTERED_OR_DAMAGED` | a proof package covers the manifest store, not the media; the hard binding still fails (`specification/14-commitments.md`) |
| Attach another file's proof package, or change a package's salt, leaf index, tree size or audit path | `INDETERMINATE` | the sealed head recomputed from the file and the package differs from the anchored one (`n1p.inclusion.sealed_head_mismatch`) |
| Point a proof package at their own Hedera topic, another network or another environment | `INDETERMINATE` | only the environment, network and topics in the trust material are accepted (`n1p.package.topic_not_trusted`, `n1p.package.environment_mismatch`) |
| Write an anchor to OneTime's topic | not possible without the topic's submit key | the verifier checks that the submit key in force at the anchor's consensus time is one the trust material pins (`n1p.topic_key`) |
| Serve a false anchor from one of the listed mirror nodes | `INDETERMINATE`, retryable | the answers of the mirror nodes must be identical, and the anchor's running hash must follow from the previous message's (`specification/16-hedera-anchoring.md`) |
| Remove the Content Credentials entirely | `NO_CREDENTIALS` | the verifier says so, and never calls the file fake |

## What the verifier cannot detect

- **What the camera saw.** A verified file can show a staged or misleading scene. OneTime
  verifies a file's origin and integrity, not the truth of what it shows, and it does not detect
  deepfakes.
- **Device-reported values.** Statements of class `DEVICE_REPORTED` are what the capturing
  device reported; OneTime signed them, it did not observe them
  (`specification/03-c2pa-manifest.md`).
- **The platform's attestation.** The raw Android Key Attestation and Apple App Attest evidence
  is not in the file; the device assurance code is OneTime's statement
  (`specification/08-device-attestation.md`).
- **Misuse of a genuine file.** A verified file can be shared with a false caption or out of
  context.
- **Use of OneTime's private keys by someone who holds them.** Signatures made with them verify.
  If a post-quantum key is compromised, a new release marks it `compromised` and files
  countersigned with it stop verifying (`pq.key_compromised`).
- **The Hedera network's own record.** For long-term proofs the verifier reads Hedera through
  the mirror nodes the trust material lists. Their agreement is corroboration by third parties,
  not a cryptographic proof from the Hedera network: mirror nodes that all serve the same false
  record are not detected, because the verifier does not check consensus-node signatures
  (`specification/16-hedera-anchoring.md`).
- **A tampered verifier or trust directory.** If an attacker can change the verifier's installed
  files or the trust directory you pass, they control the result. The report names the trust
  material used and its digest, and warns whenever it is not the built-in production material.

## Input hardening

Every input is attacker-controlled, and every parser refuses rather than repairs:

- **Type by content.** JPEG and MP4 are identified from their first bytes, never from a name; the
  media type is passed explicitly to the C2PA validator (`src/onetime_verifier/media.py`).
- **Bounded everything.** File size, manifest-store size, box counts, nesting depth, segment
  counts, CBOR items and depth, ZIP entries, central directory, README size, deflate ratio,
  proof-package size and trust-file size all have fixed limits
  (`specification/02-serialization.md`).
- **No whole-file loads.** Videos are searched for the manifest by seeking, and hashed in 1 MiB
  chunks.
- **Safe archives.** A share ZIP may hold only one media file and one optional `README.md` with
  plain names; paths, drive letters, traversal, directories, encryption, ZIP64, unknown
  compression, possible ZIP bombs and CRC mismatches are refused. The media entry is copied to a
  private temporary file under a name the verifier chooses, and deleted afterwards
  (`specification/10-share-archive.md`). `README.md` is never parsed.
- **No crash on input.** An unexpected error ends in the verdict `ERROR`, never a pass
  (`src/onetime_verifier/verify.py`).
- **Safe terminal output.** Text from a file is printed with control characters replaced, so a
  file cannot send escape sequences to the terminal (`src/onetime_verifier/cli.py`).

## Network

- **Offline by default.** In offline mode the verifier opens no network connection. Outside the
  long-term-proof component (`src/onetime_verifier/n1p/`), no module of the verifier imports a
  network library, and the C2PA validator is configured with remote manifest fetching and OCSP
  fetching switched off (`src/onetime_verifier/c2pa_layer.py`). A file cannot make the verifier
  fetch anything.
- **Online only on request.** `--online` lets the long-term-proof check read Hedera mirror
  nodes, and only those listed in the trust material, as corroboration by third parties. The
  requests are HTTPS `GET`s that name only a topic and a sequence number
  (`specification/16-hedera-anchoring.md`). Without a proof package, or without N1-P trust
  material, it opens no connection. `VERIFIED` needs it only for a file whose signing
  certificate is no longer valid, through `historical.validity`.
- **Never upload.** The verifier never sends the file or the report anywhere.
