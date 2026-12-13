# Trust model

This page says exactly what you have to trust when the verifier reports
"VERIFIED -- Signed by OneTime, unchanged since capture.", and what you do not.

## What you do not have to trust

- **OneTime's servers.** The verifier never contacts OneTime. It needs no account, no API and no
  network connection; in offline mode (the default) it opens no network connection at all.
- **The file.** Nothing inside a photo, a video, a share ZIP or a proof package can add a
  trusted root, certificate or key. Certificates a file carries are checked against the pinned
  trust material, never trusted because they are there
  (`specification/06-certificates-and-trust.md`).
- **A public certificate trust list or a timestamp authority.** The verifier trusts only the
  roots in its trust material, and no timestamp authority (`specification/12-timestamping.md`).
- **The C2PA validator alone.** The verifier uses the Content Authenticity Initiative's
  open-source validator (c2pa-rs) for the C2PA hashes, but decides who signed independently: it
  re-verifies the ES256 signature from the embedded bytes and checks the signing certificate
  against the pinned trust itself. When the two disagree, the result is not `VERIFIED`.

## What you do trust

1. **The verifier's code and its two libraries.** The verifier is open source under the Apache
   License 2.0; read it, build it from a checkout, and run the tests. It depends on c2pa-python
   (c2pa-rs) at a pinned version and on the `cryptography` package (OpenSSL) for ES256 and
   ML-DSA-65.
2. **The trust material you choose.** By default, OneTime's production trust material built into
   the verifier (`src/onetime_verifier/trust/production/`). Its contents are listed below so that
   you can compare them between releases. You can point the verifier at a different trust
   directory with `--trust`; the report then names it, and a warning says that the result says
   nothing about real OneTime files.
3. **OneTime, for what OneTime states.** A verified file proves that OneTime signed the manifest
   and that nothing changed since. The statements inside -- the capture details, the device
   assurance code, the creator's identity -- are OneTime's statements, each with a class that
   says how it was obtained (`specification/03-c2pa-manifest.md`). The verifier proves that
   OneTime made them; it cannot prove they are true. In particular, the platform's attestation
   evidence is checked by OneTime and is not in the file
   (`specification/08-device-attestation.md`).
4. **Your computer's clock**, for one question only: whether the signing certificate is valid
   now (`certificate.validity`). A wrong clock can turn that check `INDETERMINATE`, or make an
   expired certificate look valid; it cannot make an altered file pass, because the signature
   and hash checks involve no time.
5. **The cryptography.** ECDSA P-256 and SHA-256 today. The ML-DSA-65 countersignature keeps
   OneTime's files verifiable if ECDSA P-256 is broken: the verifier requires it for every file
   from OneTime's post-quantum generation (`specification/05-post-quantum.md`).

## The built-in production trust material

| Item | Value |
|---|---|
| Trust format | `onetime.verifier-trust/1`, profile `production` |
| Root certificate | "OneTime Root CA" (`O=OneTime,CN=OneTime Root CA`), ECDSA P-256, valid 2026-10-14 to 2046-10-09, SHA-256 `2b660dd2f88c9e8caf7d452c608b9ccfe167a41578941e41216ce77771bd4b59` |
| Pinned C2PA signing certificate | profile `prod-2026-10-pq-v1`, subject `OU=service,O=OneTime,CN=OneTime`, post-quantum generation, valid 2026-10-14T16:43:37Z to 2027-10-14T16:48:37Z, SHA-256 `8cd4a07af22b9bb2357e59761060bb3e568332149328400a5a7388f00b6ddc8b` |
| Post-quantum key bundle | `onetime.pq-trust-bundle/1`, bundle `production-2026-10-14.1` |
| ML-DSA-65 provenance key, `active` | `sha256:0755a5fcbb41ff41347dfd5f03b14ca4b0ded2b7720c42a7979237cafd4400b9` |
| ML-DSA-65 provenance key, `standby` | `sha256:6fb64590a8246b081a861d6cb439547f13e076b101c599ea774009a0f9af05a8` |
| Long-term proof configuration | none (`"n1p": null`) |

The verifier checks the material when it loads it: every key id must be the SHA-256 of its key,
a pinned certificate file must match its pinned fingerprint, and any malformed or unknown field
makes the verifier refuse to run (`specification/06-certificates-and-trust.md`). The report's
`trust.digest` identifies the exact set of files used.

## When the trust material changes

OneTime's signing certificate has a validity period, and keys are rotated. New certificates and
keys reach the verifier only in a new release of this repository; the verifier never fetches
them. A file signed with a certificate this release does not pin is reported `OTHER_SIGNER` with
a summary that says so, and a countersignature by an unknown key is `INDETERMINATE`
(`pq.key_untrusted`). Use the latest release. The `standby` key is pinned in advance so that a
post-quantum key rotation does not require an update.

## Long-term proofs

A long-term proof package (N1-P) adds evidence of time, and with it more to trust. Its trust
comes only from the `n1p` section of the trust material: the environment, the Hedera network,
the topics with the history of their submit keys, the mirror nodes to ask and how many must
agree (`specification/17-proof-package.md`). The time itself is fixed by Hedera consensus; the
verifier reads it through those mirror nodes, whose agreement is corroboration by third parties,
not a cryptographic proof from the Hedera network (`specification/16-hedera-anchoring.md`).

N1-P is implemented, not deployed: the built-in production trust has `"n1p": null`, so with it
a proof package's anchor-dependent checks are `UNSUPPORTED` and nothing is read from the network.

## Test trust material

This repository's test vectors are signed with TEST-ONLY keys. Their certificates say
"TEST ONLY - NOT ONETIME" in their subjects, their trust directory has the profile `test`, and
the verifier never uses them unless you pass `--trust`. A result obtained with them says nothing
about real OneTime files.
