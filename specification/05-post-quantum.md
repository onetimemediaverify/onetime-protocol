# 05 -- Post-quantum protection: `onetime.pq-policy.v1`

OneTime countersigns its ES256 claim signature with ML-DSA-65 (FIPS 204), so that a OneTime
file stays verifiable if ECDSA P-256 is broken. This document specifies policy
`onetime.pq-policy.v1`: when the countersignature is required, what makes it valid, and the
result codes. The structure of the countersignature and the bytes it signs are in
`04-signatures.md`. The reference implementation is `src/onetime_verifier/postquantum.py`.

The policy is evaluated only for a file whose signer passed the signer check -- a pinned OneTime
signing certificate issued by a pinned root (`06-certificates-and-trust.md`). For any other
file, `signature.post_quantum` is `NOT_CHECKED` (`src/onetime_verifier/verify.py`).

## When is it required?

The countersignature is **required** when ANY of the following holds. Each condition is
authenticated, so none can be removed without breaking a signature:

1. the claim's `com.onetime.provenance` assertion declares post-quantum protection: it has a
   `protection` field whose `post_quantum` entry is present (or a `protection` field that is not
   a map, which is then treated as the declaration and refused below);
2. the provenance `schema` is `onetime.provenance.<name>.v<N>` with `N >= 4` (the version is the
   decimal number after the last `.v`, and the schema MUST start with `onetime.provenance.`);
3. the classical signing certificate (identified by the SHA-256 of its DER encoding) is listed
   in the trust material as a post-quantum-generation signer (`generation: "pq"`, in
   `trust.json` or in the post-quantum key bundle; `06-certificates-and-trust.md`).

Conditions 1 and 2 are inside the claim, which ES256 covers. Condition 3 comes from the pinned
trust material: stripping the declaration out of a claim (which needs a new classical signature
anyway) still cannot make a post-quantum-generation file pass as an older one.

Otherwise the countersignature is **not required**: the file predates OneTime's post-quantum
generation and is protected by its classical signature only. The result is `pq.not_required`
(status `NOT_AVAILABLE`). It is reported as such, never as altered.

Every signing certificate pinned in the built-in production trust is a post-quantum-generation
signer (`src/onetime_verifier/trust/production/trust.json`), so every file signed by OneTime's
production service requires a valid countersignature.

## The declaration

When post-quantum protection is declared, `protection.post_quantum` MUST be a map equal to the
following, apart from `kid` (`DECLARATION`, `src/onetime_verifier/postquantum.py`):

    {"required":       true,
     "carrier":        "cose-countersignature-v2",
     "cose_header":    11,
     "algorithm":      "ML-DSA-65",
     "cose_alg":       -49,
     "domain":         "onetime.pq.provenance",
     "domain_version": 1,
     "policy":         "onetime.pq-policy.v1",
     "kid":            "sha256:<64 lowercase hex>"}

No other key is allowed, and every value must be exactly as shown. `kid` MUST match
`^sha256:[0-9a-f]{64}$`.

## When it is required: the evaluation order

A verifier MUST evaluate the following steps in this order and stop at the first that applies.
Each outcome has a result code; the status is the value reported for the check
`signature.post_quantum` (`src/onetime_verifier/verify.py`).

| Step | Condition | Code | Status |
|---|---|---|---|
| 1 | not required (above) | `pq.not_required` | NOT_AVAILABLE |
| 2 | required, but the claim carries no declaration | `pq.commitment_mismatch` | FAIL |
| 3 | the declaration is not a map | `pq.policy_unsupported` | UNSUPPORTED |
| 4 | the declaration (apart from `kid`) is not exactly the one above, or `kid` is malformed, and its `algorithm` is not `"ML-DSA-65"` or its `cose_alg` is not `-49` | `pq.algorithm_unsupported` | UNSUPPORTED |
| 5 | the declaration (apart from `kid`) is not exactly the one above, or `kid` is malformed, with the ML-DSA-65 algorithm fields | `pq.policy_unsupported` | UNSUPPORTED |
| 6 | the signing certificate is not a post-quantum-generation signer in the trust material | `pq.commitment_mismatch` | FAIL |
| 7 | label 12 is present in the claim signature's unprotected header | `pq.signature_malformed` | FAIL |
| 8 | no countersignature under label 11 | `pq.signature_missing` | FAIL |
| 9 | more than one countersignature | `pq.signature_malformed` | FAIL |
| 10 | the countersignature is not `[bstr, map, bstr]`; its unprotected map is not empty; its protected header is not deterministic CBOR or not exactly `{1, 4}` | `pq.signature_malformed` | FAIL |
| 11 | its protected `alg` is not `-49` | `pq.algorithm_unsupported` | UNSUPPORTED |
| 12 | its `kid` is not a 32-byte string, or its signature is not 3309 bytes | `pq.signature_malformed` | FAIL |
| 13 | its `kid` is not the `kid` the claim declares | `pq.commitment_mismatch` | FAIL |
| 14 | the trusted bundle has no key with that `kid` for the purpose `provenance` | `pq.key_untrusted` | FAIL |
| 15 | that key's status is `compromised` | `pq.key_compromised` | FAIL |
| 16 | that key's status is not `active`, `standby` or `retired` | `pq.key_untrusted` | FAIL |
| 17 | no ML-DSA-65 implementation is available to the verifier | `pq.verifier_unavailable` | NOT_CHECKED |
| 18 | ML-DSA-65 does not verify over the `Countersign_structure` built from the embedded bytes, with the bundle's public key and an empty context | `pq.signature_invalid` | FAIL |
| 19 | otherwise | `pq.signature_valid` | PASS |

Steps 7 to 12 are `read_countersignature` in `src/onetime_verifier/cose.py`. A claim signature
whose unprotected header holds label 11 twice is not strict CBOR (a duplicate map key) and is
refused earlier, when the claim signature is parsed (`UNREADABLE`, `04-signatures.md`).

A key of purpose `registration` never verifies a media countersignature: the lookup in step 14
is by `kid` and purpose `provenance` together.

## Effect on the verdict

The result codes fall into two groups (`_PQ_ALTERATION`, `src/onetime_verifier/verify.py`):

- `pq.signature_invalid`, `pq.signature_missing`, `pq.signature_malformed` and
  `pq.commitment_mismatch` mean the signed material and its countersignature do not agree.
  The verdict is `ALTERED_OR_DAMAGED`.
- `pq.key_untrusted`, `pq.key_compromised`, `pq.algorithm_unsupported`,
  `pq.policy_unsupported` and `pq.verifier_unavailable` mean the verifier cannot establish
  post-quantum protection with its trust material and implementation. The verdict is
  `INDETERMINATE`, never `VERIFIED`.

`pq.signature_valid` and `pq.not_required` allow `VERIFIED` if every other mandatory check
passes (`11-verification-procedure.md`).

## Report details

The check's `details` carry `required`, `kid` (when read), `key_status` (when the key was
found), `signer_generation` (`pq`, `classical` or absent) and `algorithm` (`ML-DSA-65` when
required) (`PostQuantumResult.details`, `src/onetime_verifier/postquantum.py`).
