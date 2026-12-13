# 01 -- Algorithms

This document lists every cryptographic algorithm a OneTime file uses, and the ones it does not.

## Summary

| Purpose | Algorithm | Identifier | Enforced in |
|---|---|---|---|
| Hash of the media (hard binding); key and certificate fingerprints | SHA-256 (FIPS 180-4) | C2PA `alg` "sha256" | c2pa-rs (`src/onetime_verifier/c2pa_layer.py`), `src/onetime_verifier/cose.py`, `src/onetime_verifier/trust.py` |
| Classical claim signature | ES256: ECDSA on P-256 with SHA-256 | COSE alg `-7` | `src/onetime_verifier/cose.py`, `src/onetime_verifier/verify.py` |
| Signing and root certificates | ECDSA P-256 keys (X.509, RFC 5280) | -- | `src/onetime_verifier/certificates.py`, `src/onetime_verifier/trust.py` |
| Post-quantum countersignature | ML-DSA-65 (FIPS 204), empty context string | COSE alg `-49` | `src/onetime_verifier/cose.py`, `src/onetime_verifier/postquantum.py` |
| Post-quantum key identifier | SHA-256 of the raw 1952-byte ML-DSA-65 public key | COSE header `4` (kid) | `src/onetime_verifier/cose.py`, `src/onetime_verifier/trust.py` |
| Long-term proof (N1-P): commitments, the Merkle tree (RFC 6962 / RFC 9162), the sealed head | SHA-256 | -- | `src/onetime_verifier/n1p/commitment.py`, `src/onetime_verifier/n1p/merkle.py` |
| Long-term proof (N1-P): the Hedera topic running hash, recomputed | SHA-384 (FIPS 180-4) | running-hash version 3 | `src/onetime_verifier/n1p/hedera.py` |

## SHA-256

- OneTime's hard binding of a JPEG (`c2pa.hash.data`) and of an MP4 (`c2pa.hash.bmff.v3`) uses
  SHA-256. The C2PA validator recomputes it, and recomputes the hash of every assertion the
  claim references with the algorithm the claim declares (`src/onetime_verifier/c2pa_layer.py`).
  A hash algorithm the validator does not support is reported as a media-integrity failure
  (`algorithm.unsupported`).
- The file's own SHA-256 is reported in the verifier's report as `media.sha256`
  (`src/onetime_verifier/media.py`). It identifies the file; it is not part of any signature
  check.
- A signing certificate is pinned by the SHA-256 of its DER encoding, written
  `sha256:<64 lowercase hex>` (`src/onetime_verifier/trust.py`, `src/onetime_verifier/certificates.py`).
- An ML-DSA-65 key identifier is the SHA-256 of the raw FIPS 204 public key
  (`src/onetime_verifier/cose.py`, `kid_for`).

## ES256

- The claim signature's protected header MUST declare COSE algorithm `-7` (ES256, RFC 9053).
  Any other value is reported as `UNSUPPORTED` with code `signature.algorithm_unsupported`
  (`src/onetime_verifier/verify.py`).
- The signature value MUST be the 64-byte concatenation `r || s` (RFC 9053 section 2.1). The
  verifier converts it to DER and verifies it with ECDSA and SHA-256
  (`src/onetime_verifier/cose.py`, `verify_es256`).
- The public key MUST be a P-256 (secp256r1) key. Any other key type or curve fails.
- No time is involved in this check: it proves who signed, not when.

## ML-DSA-65

- ML-DSA-65 as specified in FIPS 204 (the "pure" variant: the message is signed directly, not
  pre-hashed).
- The context string (FIPS 204, `ctx`) is empty. Domain separation is inside the signed message
  instead: the RFC 9338 context string `"CounterSignatureV2"` and OneTime's `external_aad`
  naming the domain `onetime.pq.provenance`, its version, the manifest label and the policy
  (`04-signatures.md`).
- Public keys are 1952 bytes; signatures are 3309 bytes (FIPS 204, Table 2). A countersignature
  of any other length is malformed (`src/onetime_verifier/cose.py`).
- The COSE algorithm identifier is `-49` (IANA COSE Algorithms registry). The declared
  algorithm name in OneTime's provenance assertion is `"ML-DSA-65"`.
- The reference verifier uses the ML-DSA-65 implementation of the Python `cryptography`
  package (version 48 or later, built with OpenSSL 3.5 or later). Without one, the
  post-quantum check is reported as `NOT_CHECKED` with code `pq.verifier_unavailable`, never as
  a pass (`src/onetime_verifier/postquantum.py`).

## What is not used

- **No RSA.** Root certificates MUST have ECDSA P-256 keys (`src/onetime_verifier/trust.py`);
  signing certificates MUST have ECDSA P-256 keys (`src/onetime_verifier/certificates.py`).
- **No other post-quantum algorithm.** The post-quantum bundle accepts only ML-DSA-65 keys with
  COSE algorithm `-49` (`src/onetime_verifier/trust.py`).
- **No timestamp authority.** RFC 3161 trusted timestamps are not used in production: OneTime
  files carry no timestamp token, and the verifier trusts no timestamp authority
  (`12-timestamping.md`).
- **No signature in N1-P.** Commitments, the Merkle tree and anchors are hashes only; an anchor
  is OneTime's because only the holder of the topic's submit key can write to the topic
  (`16-hedera-anchoring.md`). The verifier does not check Hedera consensus-node signatures.
- **No HashML-DSA and no non-empty ML-DSA context.**
- **No online revocation.** The verifier never fetches OCSP responses or CRLs
  (`src/onetime_verifier/c2pa_layer.py`). Revocation of a post-quantum key is expressed in the
  pinned key bundle (status `compromised`, `06-certificates-and-trust.md`).
