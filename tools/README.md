# tools

Development tools for this repository. Nothing here is part of the verifier, and nothing here
uses, or can reach, a OneTime key.

## `generate_test_vectors.py`

Makes every file in `test-vectors/` except `test-vectors/n1p/`: the TEST-ONLY keys, a test
trust directory, signed valid and invalid photos and videos, ZIP cases and `expected.json`.

```sh
python -m pip install -r tools/requirements.txt
python tools/generate_test_vectors.py --out test-vectors
```

Development-only dependencies (`tools/requirements.txt`): c2pa-python 0.37.12 (c2pa-rs 0.91),
cryptography 50.0.1, cbor2 6.1.5 and Pillow 13.0.0.

**TEST ONLY.** Every key the generator uses is a test key derived from a public label (the
private keys are recreated in `test-vectors/keys/` and never committed),
every certificate subject contains `TEST ONLY - NOT ONETIME`, and the trust directory it writes
has profile `test`. A file that verifies against it says nothing about OneTime.

### What it checks before writing

The generator fails, and writes nothing, unless every vector shows exactly what it is meant to:

- every valid vector is read back with c2pa-rs with the test root as the **only** manifest trust
  anchor (no TSA anchors, no remote manifest fetch, no OCSP) and must be `Trusted` with no
  failure code; its ML-DSA-65 countersignature is verified independently (rebuilt from the
  embedded bytes, checked with `cryptography`) against the test bundle; its identity
  disclosure must be consistent; it must hold exactly one manifest;
- every invalid vector must show its one defect: the hash mismatch c2pa-rs reports for changed
  media or a changed assertion, an intact classical layer with the intended post-quantum
  failure, the untrusted, unpinned or expired signer, the identity inconsistency, or a store
  c2pa-rs refuses to read.

What c2pa-rs reported for each vector is recorded under `observed` in `expected.json`.

### Determinism and re-running

Running it again is safe and gives the same set of files with the same expectations.

- Byte-identical on every run: the keys (derived from fixed published labels, recreated in
  `test-vectors/keys/` and never committed), the certificates (deterministic ECDSA, RFC 6979), the trust
  directory, the unsigned base media and the ZIP layouts.
- Different on every run: the signed media, and so their digests in `expected.json` and the ZIPs
  that carry them. c2pa-rs writes a random manifest label, instance id and per-assertion salt
  into every manifest, and ML-DSA-65 signing is randomised (hedged). ES256 is deterministic
  but signs those changing claims.
- Files in `media/valid/`, `media/invalid/` and `archives/` that the generator no longer makes are
  deleted, so the folders always match `expected.json`.

### How a signed vector is made

With c2pa-rs's embeddable-manifest functions, so that the hard binding has the shape OneTime
files have:

1. Build the manifest definition (`tv_manifest.py`) with a zero digest and let c2pa-rs make a
   fixed-size placeholder (`c2pa_builder_placeholder`). JPEG: APP11 segments inserted after SOI
   and any leading APP0/APP1. MP4: a C2PA `uuid` box right after `ftyp`. The JPEG data-hash
   exclusion records the slot's own length, so its size is iterated to a fixed point.
2. Compute the hard binding with the placeholder in place. JPEG: SHA-256 of everything outside
   the slot (`c2pa.hash.data`). MP4: c2pa-rs's own hasher (`c2pa_builder_hash_mdat_bytes`,
   `c2pa_builder_update_hash_from_stream`) for `c2pa.hash.bmff.v3` with 4 MiB Merkle leaves.
3. Sign the definition with that binding (`c2pa_builder_sign_embeddable`): ES256 by a callback
   over the TEST-ONLY signer key, no timestamp authority. The certificate PEM handed to c2pa-rs is
   preceded by 8,192 bytes of RFC 7468 explanatory text, which c2pa-rs skips when parsing but
   counts when sizing the claim signature, so the `pad` has room for the countersignature.
4. Write the ML-DSA-65 countersignature (RFC 9338 v2, COSE label 11, unprotected header) into the
   composed bytes, taking its space from `pad` so nothing moves (`tv_cose.py`), then overwrite the
   placeholder.

c2pa-python 0.37.12 does not bind the embeddable functions; `tv_c2pa.py` binds them with ctypes
against the library c2pa-python loads, and fails at import if they are missing.

### Modules

| Module | What it does |
| --- | --- |
| `generate_test_vectors.py` | The command: trust directory, every vector, self-checks, `expected.json` |
| `tv_pki.py` | TEST-ONLY roots, signers and ML-DSA-65 keys: derived, stored, reloaded |
| `tv_manifest.py` | Manifest definitions: OneTime's assertion shapes with synthetic values |
| `tv_sign.py` | Placeholder, binding, signature, countersignature for one JPEG or MP4 |
| `tv_c2pa.py` | c2pa-rs through c2pa-python: embeddable functions, reading back |
| `tv_cose.py` | Deterministic CBOR, claim-signature parsing, the countersignature |
| `tv_jumbf.py` | Finding the manifest store, claim and claim signature in a file |
| `tv_media.py` | Synthetic JPEG, PNG and Motion-JPEG MP4 |
| `tv_zip.py` | ZIP archives written byte by byte |

### Adding a vector

Add it in `media_vectors()` or `archive_vectors()` of `generate_test_vectors.py`: the bytes, the
expected verdict, the checks whose outcome is unambiguous (`expected_checks`), the checks that
must not pass (`expected_not_pass`) and, for media, a `self_check` the generator runs before it
writes anything. Then regenerate and commit `test-vectors/` together.
