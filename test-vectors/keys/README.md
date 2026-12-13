# TEST-ONLY keys -- NOT ONETIME

This folder holds the TEST-ONLY certificates. The matching private keys are not committed:
each one is derived from a fixed public label (see `tools/tv_pki.py`), so
`python tools/generate_test_vectors.py --out test-vectors` recreates them here, byte for byte,
whenever you need to make new vectors. Knowing them proves nothing. Every certificate subject
here contains `TEST ONLY - NOT ONETIME`.

- Never use these keys to sign anything real.
- Never add `TEST-ONLY-root-ca.cert.pem` (or anything else here) to a production trust store.
- A file that verifies against `../trust/` says nothing about OneTime: the verifier prints a
  loud warning whenever a non-production trust directory is selected.

| File | What it is |
| --- | --- |
| `TEST-ONLY-root-ca.*` | Test root CA (P-256, CA:TRUE). The only root in `../trust/`. |
| `TEST-ONLY-signer.*` | Pinned test signer: ES256, EKU emailProtection + documentSigning. |
| `TEST-ONLY-signer-expired.*` | Pinned test signer, valid only 2020-01-01 to 2021-01-01. |
| `TEST-ONLY-signer-unpinned.*` | Issued by the test root but NOT pinned in `../trust/`. |
| `TEST-ONLY-other-root-ca.*`, `TEST-ONLY-other-signer.*` | A root and signer in no trust directory. |
| `TEST-ONLY-mldsa65-provenance-active.key.pem` | ML-DSA-65 provenance key, `active` in the test bundle. |
| `TEST-ONLY-mldsa65-provenance-standby.key.pem` | ML-DSA-65 provenance key, `standby` in the test bundle. |
| `TEST-ONLY-mldsa65-provenance-compromised.key.pem` | ML-DSA-65 provenance key, `compromised`. |
| `TEST-ONLY-mldsa65-untrusted.key.pem` | ML-DSA-65 key in no bundle. |
| `TEST-ONLY-mldsa65-registration.key.pem` | ML-DSA-65 `registration` key: never valid for media. |
