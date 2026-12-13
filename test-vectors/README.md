# Test vectors -- TEST ONLY, NOT ONETIME

Synthetic photos, videos and ZIP files, signed with **TEST-ONLY keys**, each with the result a
correct verifier must give. Nothing here was signed by OneTime, and nothing here is evidence of
anything. Every certificate subject contains `TEST ONLY - NOT ONETIME`.

Made by [`tools/generate_test_vectors.py`](../tools/README.md). `n1p/` holds the long-term proof
vectors and has its own generator and README.

## Layout

| Path | What it is |
| --- | --- |
| `trust/` | A test trust directory (`onetime.verifier-trust/1`, profile `test`): `trust.json`, `root-ca.pem`, the pinned signer certificates and `pq-trust-bundle.json` |
| `keys/` | The TEST-ONLY certificates; the generator recreates the matching private keys from public labels (read `keys/README.md`) |
| `media/valid/` | Files that must verify against `trust/` |
| `media/invalid/` | Files that must not, one defect each |
| `archives/` | ZIP files: one valid OneTime-style share ZIP and the archives a verifier must refuse |
| `expected.json` | For every vector: the expected verdict and check statuses, its digest, and what c2pa-rs reported |

## Verifying a vector

```sh
onetime-verify --trust test-vectors/trust test-vectors/media/valid/jpeg-v4.jpg
```

The verifier warns loudly that a non-production trust directory is in use. Without `--trust`
(the built-in production trust) every vector here is `OTHER_SIGNER`, `NO_CREDENTIALS`,
`UNREADABLE` or `UNSUPPORTED_FORMAT`: none of them is signed by OneTime.

Valid vectors verify at any time from 2025-01-01 to 2045-01-01 (the test signer's validity).
`jpeg-expired-signer.jpg` is expected `INDETERMINATE` at any time after 2021-01-01;
`expected.json` uses `2026-12-12T00:00:00Z`.

## The trust directory

- **Root:** one P-256 test root (CA:TRUE), the only root in `trust.json`.
- **Pinned signers** (generation `pq`): the test signer (valid 2025-01-01 to 2045-01-01) and the
  expired signer (valid 2020-01-01 to 2021-01-01). Both are ES256 certificates with key usage
  digitalSignature and EKU emailProtection + documentSigning (1.3.6.1.5.5.7.3.36), issued by the
  test root. The unpinned signer (same root, not pinned) and the other root and its signer
  appear in no trust file.
- **Post-quantum bundle** (`onetime.pq-trust-bundle/1`, no operational fields): ML-DSA-65
  provenance keys `active`, `standby` and `compromised` (compromised_at 2026-06-01T00:00:00Z),
  and one `registration` key, which never verifies media. The "untrusted" ML-DSA-65 key is in
  no bundle. `n1p` is `null`.

## The vectors

| File | Expected | What it is |
| --- | --- | --- |
| `media/valid/jpeg-v4.jpg` | VERIFIED | JPEG, provenance v4, countersigned with the active key |
| `media/valid/jpeg-v5-identity-included.jpg` | VERIFIED | v5, disclosure INCLUDED, one synthetic linked account |
| `media/valid/jpeg-v5-identity-omitted.jpg` | VERIFIED | v5, disclosure OMITTED_BY_USER_SETTING, no account |
| `media/valid/mp4-v4.mp4` | VERIFIED | MP4, v4, `c2pa.hash.bmff.v3` with one 4 MiB Merkle leaf |
| `media/valid/jpeg-v4-standby-key.jpg` | VERIFIED | Declares and is countersigned with the standby key |
| `media/invalid/jpeg-image-byte-changed.jpg` | ALTERED_OR_DAMAGED | One byte of image data changed |
| `media/invalid/mp4-mdat-byte-changed.mp4` | ALTERED_OR_DAMAGED | One byte inside `mdat` changed |
| `media/invalid/jpeg-assertion-byte-changed.jpg` | ALTERED_OR_DAMAGED | One byte inside `com.onetime.provenance` changed |
| `media/invalid/jpeg-no-credentials.jpg` | NO_CREDENTIALS | The same image with its manifest removed |
| `media/invalid/jpeg-v4-countersignature-removed.jpg` | ALTERED_OR_DAMAGED | Label 11 removed, pad restored to the same length |
| `media/invalid/jpeg-v4-countersignature-invalid.jpg` | ALTERED_OR_DAMAGED | One bit of the ML-DSA-65 signature flipped |
| `media/invalid/jpeg-v4-countersignature0-label12.jpg` | ALTERED_OR_DAMAGED | A label-12 abbreviated countersignature added |
| `media/invalid/jpeg-v4-two-countersignatures-array.jpg` | ALTERED_OR_DAMAGED | Label 11 holds an array of two countersignatures |
| `media/invalid/jpeg-v4-kid-mismatch.jpg` | ALTERED_OR_DAMAGED | Claim declares the active key; the standby key countersigned |
| `media/invalid/jpeg-v4-countersignature-untrusted-key.jpg` | INDETERMINATE | Countersigned by a key in no bundle |
| `media/invalid/jpeg-v4-countersignature-compromised-key.jpg` | INDETERMINATE | Countersigned by the compromised key |
| `media/invalid/jpeg-v4-countersignature-registration-key.jpg` | INDETERMINATE | Countersigned by the registration-purpose key |
| `media/invalid/jpeg-v4-two-countersignatures-duplicate-label.jpg` | UNREADABLE | Label 11 twice in one map: not well-formed CBOR |
| `media/invalid/jpeg-other-root-signer.jpg` | OTHER_SIGNER | ES256 signer under a root that is not trusted |
| `media/invalid/jpeg-unpinned-signer.jpg` | OTHER_SIGNER | Signer under the test root but not pinned (c2pa-rs alone says Trusted) |
| `media/invalid/jpeg-expired-signer.jpg` | INDETERMINATE | Pinned signer, certificate expired, no historical evidence |
| `media/invalid/jpeg-v5-identity-inconsistent.jpg` | INDETERMINATE | v5 claim says INCLUDED, identity snapshot says OMITTED |
| `media/invalid/jpeg-malformed-jumbf.jpg` | UNREADABLE | A JUMBF box length inside the store points past its parent |
| `media/invalid/jpeg-two-c2pa-stores.jpg` | UNREADABLE | Two C2PA manifest stores in one JPEG |
| `media/invalid/png-unsigned.png` | UNSUPPORTED_FORMAT | A PNG |
| `media/invalid/text-renamed.jpg` | UNSUPPORTED_FORMAT | A text file named `.jpg`: the bytes decide, not the name |
| `archives/share-valid.zip` | VERIFIED | STORE, `onetime_<ms>.jpg` (= `jpeg-v4.jpg`) then `README.md` |
| `archives/path-traversal.zip` | UNREADABLE | Media named `../onetime_<ms>.jpg` |
| `archives/absolute-path.zip` | UNREADABLE | Media named `/onetime_<ms>.jpg` |
| `archives/backslash-path.zip` | UNREADABLE | Media named `media\onetime_<ms>.jpg` |
| `archives/drive-letter.zip` | UNREADABLE | Media named `C:onetime_<ms>.jpg` |
| `archives/bomb.zip` | UNREADABLE | 4 MiB of zeros deflated to about 4 KB |
| `archives/nested.zip` | UNREADABLE | A ZIP inside the ZIP |
| `archives/two-media.zip` | UNREADABLE | Two media entries |
| `archives/encrypted-flag.zip` | UNREADABLE | Encryption flag set on the media entry |
| `archives/zip64.zip` | UNREADABLE | ZIP64 extra fields, end record and locator |
| `archives/crc-mismatch.zip` | UNREADABLE | Media CRC-32 does not match its bytes |

A post-quantum failure that shows the file changed after signing (missing, invalid, malformed
or a key other than the one the claim declares) is `ALTERED_OR_DAMAGED`. A countersignature by a
key the bundle does not trust for provenance (unknown, compromised or registration-purpose) and
a self-contradictory identity disclosure show no change to the file, so no conclusion can be
drawn: `INDETERMINATE`, never `VERIFIED`.

## `expected.json`

`format` is `onetime.test-vectors/1`. Each entry of `vectors` has:

| Field | Meaning |
| --- | --- |
| `id`, `file`, `kind`, `media_type`, `description` | What the vector is (`kind`: `media` or `archive`) |
| `expected_verdict` | The verdict a correct verifier gives with `--trust test-vectors/trust` |
| `expected_checks` | Check id to status, only for checks whose outcome is unambiguous |
| `expected_not_pass` | Checks that must not be `PASS` (their exact status depends on where the verifier stops) |
| `verify_at` | The time to verify at, when it matters (otherwise `null`) |
| `post_quantum_reason`, `identity_disclosure_problem`, `zip_problem` | The specific defect, in OneTime's vocabulary |
| `sha256`, `bytes` | The file's digest and size |
| `observed` | What the generator saw: c2pa-rs's `validation_state` and failure codes (or its error), its own post-quantum and identity-disclosure verdicts |

## The signed files

Each signed vector has the structure of a OneTime file, with synthetic values:

- **JPEG:** APP0 (JFIF), APP1 (EXIF: Make "OneTime Test Camera (synthetic)", Model "TEST ONLY - NOT
  ONETIME"), then the manifest store in one APP11 segment; hard binding `c2pa.hash.data` with one
  exclusion, exactly the APP11 slot.
- **MP4:** `ftyp`, the C2PA `uuid` box (`d8fec3d61b0e483c92975828877ec481`, purpose `manifest`),
  `mdat`, `moov` (non-fragmented). Hard binding `c2pa.hash.bmff.v3`, exclusions `/uuid` (with the
  C2PA UUID at data offset 8), `/ftyp`, `/mfra`, `/mdat` subset {offset 16, length 0}, Merkle leaves
  of 4,194,304 bytes.
- **Claim:** `c2pa.claim.v2`. The hard binding is in `created_assertions`; `c2pa.actions.v2`,
  `com.onetime.provenance`, `com.onetime.identity`, `com.onetime.capture` and
  `stds.schema-org.CreativeWork` are in `gathered_assertions`. No thumbnail.
- **Claim signature:** COSE_Sign1 (tag 18), ES256, detached payload; protected header
  `{1: -7, 33: [signer certificate, root certificate]}`; unprotected header `{11: countersignature,
  "pad": ...}`. No RFC 3161 timestamp.
- **Countersignature:** RFC 9338 v2 under label 11: `[<<{1: -49, 4: kid}>>, {}, signature]`, kid =
  SHA-256 of the raw 1,952-byte ML-DSA-65 public key, a 3,309-byte signature over
  `["CounterSignatureV2", body_protected, sign_protected, external_aad, claim, [es256_signature]]`
  with `external_aad` = `{"domain": "onetime.pq.provenance", "version": 1, "manifest": <active
  manifest label>, "policy": "onetime.pq-policy.v1"}` (deterministic CBOR), empty ML-DSA context.
- **Provenance assertion:** schema `onetime.provenance.device-attested.v4` (or `.v5`), with
  `protection.post_quantum` = `{"required": true, "carrier": "cose-countersignature-v2",
  "cose_header": 11, "algorithm": "ML-DSA-65", "cose_alg": -49, "domain": "onetime.pq.provenance",
  "domain_version": 1, "policy": "onetime.pq-policy.v1", "kid": "sha256:<hex>"}`; v5 adds
  `social_identity_disclosure` = `{"policy": ..., "vocabulary": "onetime.identity-disclosure.v1"}`,
  which must agree with the `com.onetime.identity` snapshot (version 3). The exact definitions are
  in [`tools/tv_manifest.py`](../tools/tv_manifest.py).

### Where they differ from files the OneTime app produces

- Every value is synthetic: display name "Test Creator (synthetic)", session `vs_TEST_ONLY_synthetic_0001`,
  claim generator "onetime-protocol test vectors (synthetic)" 0.1.0, digests derived from labels,
  no location (`location_disclosure` "none"), linked-account provider `example`. The provenance
  assertion carries 7 claims and 2 classification classes, fewer than a real capture.
- The MP4 is a tiny Motion-JPEG clip with no audio, built box by box, with `moov` after `mdat`.
- The JPEG and MP4 hard bindings are computed in the same process that signs.
- ES256 signatures are deterministic (RFC 6979).
- `jpeg-expired-signer.jpg`: c2pa-rs refuses to sign with an expired certificate, so the claim was
  signed with a stand-in certificate for the same key, then the x5chain was replaced with the
  expired certificate and the claim re-signed (ES256 over the unchanged claim) and countersigned.

## Regenerating

```sh
python tools/generate_test_vectors.py --out test-vectors
```

Keys, certificates and `trust/` stay byte-identical; signed files, their digests and the ZIPs that
carry them change on every run (random manifest labels and salts, randomised ML-DSA). Commit
everything in `test-vectors/` (outside `n1p/`) together.
