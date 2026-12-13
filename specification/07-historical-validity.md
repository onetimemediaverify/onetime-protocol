# 07 -- Historical validity

Certificates expire and keys are retired; photos and videos are kept for decades. This document
specifies how the verifier treats a signature whose certificate or key is no longer current,
and what evidence it needs to say that a signature was made while its certificate was valid.

## The rule

- **A signature made while its certificate and key were valid stays valid.** Expiry of the
  signing certificate after the signature was made is not evidence of alteration, and is never
  reported as such.
- **A retired post-quantum key still verifies.** Retirement means the key signs nothing new; the
  signatures it made stay valid (`06-certificates-and-trust.md`).
- **A compromised key never verifies**, whatever time the signed material states
  (`pq.key_compromised`, `src/onetime_verifier/postquantum.py`).
- **The verifier needs independent evidence of time.** Once a certificate has expired, the
  verifier can say that a signature was made while it was valid only with evidence of when the
  signature existed that does not come from the signer. A time written inside the signed
  material is the signer's own statement and cannot establish this.

## Three separate questions

The reference verifier keeps the questions of who signed and when apart
(`src/onetime_verifier/verify.py`, `src/onetime_verifier/certificates.py`):

| Check | Question | Time used |
|---|---|---|
| `signature.classical`, `signature.post_quantum` | Does the signature verify with this key? | none: a signature check proves who signed, not when |
| `certificate.validity` | Is the signing certificate valid now? | the verifier's clock |
| `historical.validity` | Was the certificate valid when the signature provably existed? | independent evidence time from a long-term proof package |

### `certificate.validity`

The leaf certificate is valid at time `t` when `notBefore <= t <= notAfter` (RFC 5280)
(`validity_at`, `src/onetime_verifier/certificates.py`). At the verifier's current time:

| Result | Status | Code |
|---|---|---|
| valid | PASS | `certificate.valid` |
| expired | INDETERMINATE | `certificate.expired` |
| not yet valid | INDETERMINATE | `certificate.not_yet_valid` |
| no readable certificate | NOT_CHECKED | `certificate.absent` |

An expired or not-yet-valid certificate is `INDETERMINATE`, never `FAIL`: "A signature made while
it was valid stays valid; that needs independent evidence of when the signature existed." The
C2PA validator's time-validity codes (`signingCredential.expired`,
`claimSignature.outsideValidity`, `signingCredential.notYetValid`) are recorded in the check's
details and are never treated as alteration (`src/onetime_verifier/c2pa_layer.py`).

The C2PA validator judges trust at the current time, so it also reports an expired certificate
as `signingCredential.untrusted`. When the leaf passes the verifier's own signer check, is not
valid now, and `signingCredential.untrusted` is the only credential code the validator reports,
that code is explained by expiry: `certificate.chain` stays PASS and records the code as
`c2pa_codes_explained_by_expiry` (`src/onetime_verifier/verify.py`). Expiry is then decided only
by `certificate.validity` and `historical.validity`.

### `historical.validity`

Checked only for a file whose signer passed the signer check; otherwise `NOT_CHECKED`.

| Result | Status | Code |
|---|---|---|
| no proof package supplied | NOT_AVAILABLE | `historical.no_proof` |
| a proof package was supplied, but it established no evidence time | NOT_AVAILABLE | `historical.no_evidence` |
| the evidence time is within the certificate's validity period | PASS | `historical.valid` |
| the evidence time is after `notAfter` | FAIL | `historical.expired` |
| the evidence time is before `notBefore` | FAIL | `historical.not_yet_valid` |

The evidence time comes only from a long-term proof package that passed all six `n1p.*` checks
online, against the `n1p` section of the verifier's trust material (`17-proof-package.md`). It
is the Hedera consensus time of the anchor: the manifest store existed no later than that
instant. It is not the capture time or the signing time, and it is compared with the
certificate's validity period exactly as the current time is (`validity_at`).

### Effect on the verdict

`VERIFIED` requires `certificate.validity` PASS **or** `historical.validity` PASS, in addition
to every other mandatory check (`_verdict`, `src/onetime_verifier/verify.py`). A file whose
certificate is no longer valid and that has no independent evidence of time is `INDETERMINATE`:
the evidence does not allow a conclusion either way.

`historical.validity` FAIL makes the verdict `INDETERMINATE` even while the certificate is
still valid now: independent evidence puts the signature outside the certificate's validity
period, so the verifier does not conclude. Any `n1p.*` check that is FAIL also makes the verdict
`INDETERMINATE` (`17-proof-package.md`). Neither is reported as alteration.

## Where independent evidence of time comes from

RFC 3161 trusted timestamps are not used in production: OneTime files carry no timestamp token,
and the verifier trusts no timestamp authority (`12-timestamping.md`). The times the file does
carry -- the device-reported capture time, the time OneTime started the verification session --
are OneTime's signed statements, made with the same keys whose validity is in question.

For OneTime files, the intended independent evidence is the long-term proof (N1-P): a salted
commitment to the file's manifest store (`14-commitments.md`), included in a Merkle tree
(`15-merkle-tree.md`) whose sealed head is written to a Hedera Consensus Service topic, which
fixes the time (`16-hedera-anchoring.md`). The verifier reads such a proof package when one is
supplied (`onetime-verify FILE PROOF`; `17-proof-package.md`). Long-term proofs are
**implemented, not deployed**: OneTime does not issue them in production yet, and the built-in
production trust material configures none (`"n1p": null` in
`src/onetime_verifier/trust/production/trust.json`).

Consequence: until long-term proofs are issued, a production file verifies only while its
signing certificate is valid. The production signing certificate pinned in this release is valid
until 2027-10-14T16:48:37Z (`src/onetime_verifier/trust/production/trust.json`). After that
date, this verifier reports files it signed as `INDETERMINATE`, never as altered, unless a
long-term proof establishes when their signatures existed.
