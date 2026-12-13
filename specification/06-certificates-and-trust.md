# 06 -- Certificates and trust

The verifier decides whether OneTime signed a file from one source only: the trust directory
the user chose, by default OneTime's production trust material built into the verifier. This
document specifies the trust directory format (`onetime.verifier-trust/1`), the post-quantum
key bundle (`onetime.pq-trust-bundle/1`), key statuses and purposes, signer pinning, and the
independent check of the signing certificate. The reference implementations are
`src/onetime_verifier/trust.py` and `src/onetime_verifier/certificates.py`.

## Nothing in a file can add trust

A verifier MUST NOT take a trusted root, certificate, key or ledger topic from a media file, a
share ZIP, a proof package, or a network response. The certificates a file carries in its
`x5chain` are evidence to be checked against the trust material, never trust material
themselves. Certificates in `x5chain` after the first are ignored
(`src/onetime_verifier/certificates.py`).

## The trust directory: `onetime.verifier-trust/1`

A trust directory holds `trust.json` and the files it names, side by side. Each file name MUST
be a plain name in that directory: no `/` or `\`, not empty, not starting with `.`. Each file is
at most 1 MiB.

    {
      "format": "onetime.verifier-trust/1",
      "profile": "production" | "test" | "custom",
      "environment": "<text>",
      "description": "<text>",
      "c2pa": {
        "roots": ["root-ca.pem"],
        "signers": [
          {"certificate_sha256": "sha256:<64 lowercase hex>",
           "generation": "pq" | "classical",
           "profile_id": "<text>",
           "subject": "<text>",
           "certificate": "<optional file name of the PEM certificate>",
           "not_before": "<optional RFC 3339 UTC time, ending in Z>",
           "not_after": "<optional RFC 3339 UTC time, ending in Z>"}
        ]
      },
      "pq_bundle": "pq-trust-bundle.json",
      "n1p": null | { ... }
    }

Rules (`load_trust`, `src/onetime_verifier/trust.py`); a trust directory that breaks any of them
is refused and the verifier does not run (command-line exit code 70):

- `trust.json` MUST be UTF-8 JSON. Unknown top-level keys, unknown keys in `c2pa` and unknown
  keys in a signer entry are refused. `format` MUST be `onetime.verifier-trust/1`; `profile`
  MUST be `production`, `test` or `custom`.
- `c2pa.roots` MUST name at least one PEM file. A PEM file MAY hold several certificates. Every
  root certificate MUST have the basic-constraints extension with `cA` true, MUST be
  self-issued (issuer name equal to subject name) and MUST have an ECDSA P-256 key.
- Each signer pin MUST have `certificate_sha256` in the form `sha256:<64 lowercase hex>` and a
  `generation` of `pq` or `classical`. A fingerprint pinned twice is refused. When
  `certificate` names a file, the SHA-256 of that certificate's DER encoding MUST equal the pin.
  `subject`, `profile_id`, `not_before` and `not_after` are descriptive; the times, when
  present, MUST be RFC 3339 UTC times ending in `Z`.
- `pq_bundle` MUST name the post-quantum key bundle (below).
- `n1p` is `null` or an object; it configures the long-term proof checks, and its format and
  rules are in `17-proof-package.md`. A malformed `n1p` section is refused like any other
  error. In the built-in production trust it is `null`, because N1-P is implemented, not
  deployed.

The verifier reports which trust material it used: profile, environment, whether it is the
built-in material, its path, the post-quantum bundle id, the root and signer fingerprints, and a
digest. The digest is `sha256:` + the SHA-256 of the compact, key-sorted JSON object mapping
each file used (`trust.json` and every file it names) to the hex SHA-256 of its bytes
(`TrustStore.summary`, `src/onetime_verifier/trust.py`).

Whenever the trust material is not the built-in production material (a different directory, or
a non-production profile), the verifier adds a warning to the report, and the command-line tool
prints it: "A result here says nothing about real OneTime files"
(`src/onetime_verifier/verify.py`).

## The post-quantum key bundle: `onetime.pq-trust-bundle/1`

    {
      "format": "onetime.pq-trust-bundle/1",
      "bundle_id": "<text>",
      "environment": "<text>",
      "issued_at": "<RFC 3339 time>",
      "note": "<optional text>",
      "keys": [
        {"kid": "sha256:<64 lowercase hex>",
         "purpose": "provenance" | "registration",
         "algorithm": "ML-DSA-65",
         "cose_alg": -49,
         "public_key": "<base64 of the raw 1952-byte FIPS 204 public key>",
         "status": "active" | "standby" | "retired" | "compromised",
         "signing_not_before": "<RFC 3339 UTC time ending in Z, or null>",
         "signing_not_after": "<RFC 3339 UTC time ending in Z, or null>",
         "compromised_at": "<RFC 3339 UTC time ending in Z, or null>",
         "note": "<optional text>"}
      ],
      "classical_signers": [
        {"certificate_sha256": "sha256:<64 lowercase hex>",
         "generation": "pq" | "classical",
         "profile_id": "<text>",
         "note": "<optional text>"}
      ],
      "legacy_closure": null
    }

Rules (`parse_bundle`, `src/onetime_verifier/trust.py`):

- Unknown top-level, key or signer fields are refused. The bundle format also allows
  operational fields that the published copy omits; the verifier does not use them.
- Every key MUST be ML-DSA-65 (`algorithm` `"ML-DSA-65"`, `cose_alg` `-49`); `public_key` MUST
  be strict base64 of exactly 1952 bytes; `kid` MUST equal `sha256:` + the hex SHA-256 of those
  bytes. A key id that is not the hash of its key is refused, so a bundle cannot name one key and
  carry another.
- A `kid` appears at most once, so each key has exactly one purpose.
- `purpose` MUST be `provenance` or `registration`; `status` MUST be one of the four statuses.
- `compromised_at` MUST be set if and only if the status is `compromised`.
- A classical signer appears at most once; its fingerprint MUST be `sha256:<64 lowercase hex>`.
- `legacy_closure` MUST be `null`; this verifier version does not support legacy closures.
- A signer's `generation` in `trust.json` and in the bundle MUST agree when both list it. The
  two lists are merged; the result decides condition 3 of `05-post-quantum.md`.

### Key statuses

| Status | A countersignature by this key | Meaning |
|---|---|---|
| `active` | verifies | the key OneTime currently signs with |
| `standby` | verifies | a successor, pinned in advance so that a key rotation needs no verifier update |
| `retired` | verifies | no longer used for new signatures; signatures it made stay valid |
| `compromised` | never verifies (`pq.key_compromised`) | a time stated inside the signed material cannot show that a signature predates the compromise, so none is accepted |

Retirement and compromise are different conditions and are never conflated
(`PqKey.trusted_for_verification`, `src/onetime_verifier/trust.py`;
`src/onetime_verifier/postquantum.py`). The reference verifier parses and validates
`signing_not_before` and `signing_not_after` but does not use them in any decision: without an
independent trusted time, a signing window cannot be checked against anything but OneTime's own
statement.

### Purposes

| Purpose | Verifies |
|---|---|
| `provenance` | the ML-DSA-65 countersignature on media (`05-post-quantum.md`) |
| `registration` | not used by this verifier for media; a `registration` key never verifies a media countersignature |

The built-in production bundle publishes OneTime's `provenance` keys and classical signers only;
operational fields are not published
(`src/onetime_verifier/trust/production/pq-trust-bundle.json`).

## The signer check

The C2PA validator also reports on the signer's credential, but the verifier never relies on
that alone. A verifier MUST decide trust itself, from the trust material only, in this order
(`validate_chain`, `src/onetime_verifier/certificates.py`):

1. **A certificate is present.** The protected header's `x5chain` MUST hold at least one
   certificate. Otherwise: `trust.chain_invalid`.
2. **It parses.** The first certificate (the leaf) MUST parse as DER X.509 (RFC 5280).
   Otherwise: `trust.chain_invalid`.
3. **A pinned root issued it directly.** Some root in the trust material MUST have a subject
   equal to the leaf's issuer, and the leaf's signature MUST verify under that root's public
   key. Intermediate certificates are not accepted. Otherwise: `trust.anchor_unknown`.
4. **It is a signing certificate.** The leaf MUST have an ECDSA P-256 key; MUST NOT be a CA
   (basic constraints, when present, with `cA` false); MUST have the key-usage extension with
   `digitalSignature`; and MUST have the extended-key-usage extension containing
   id-kp-documentSigning (`1.3.6.1.5.5.7.3.36`, RFC 9336) or id-kp-emailProtection
   (`1.3.6.1.5.5.7.3.4`). Otherwise: `trust.chain_invalid`.
5. **It is pinned.** The SHA-256 of the leaf's DER encoding MUST be one of the pinned signers.
   OneTime's root also issues certificates for other purposes; only the pinned ones may sign
   photos and videos. Otherwise: `trust.signer_not_pinned`.
6. Otherwise: `trust.anchor_known`, and `certificate.chain` is PASS.

`trust.chain_invalid`, `trust.anchor_unknown` and `trust.signer_not_pinned` make
`certificate.chain` FAIL and the verdict `OTHER_SIGNER` ("Signed by someone other than OneTime.
This says nothing about whether the file was altered."). When the leaf passes this check but
the C2PA validator reports a credential problem (`signingCredential.untrusted`,
`signingCredential.invalid`, `signingCredential.revoked` or `signingCredential.ocsp.revoked`),
the two validators disagree: `certificate.chain` is `INDETERMINATE` with code
`trust.validators_disagree`, and the verdict is at most `INDETERMINATE`
(`src/onetime_verifier/verify.py`). One case is not a disagreement: when the leaf is not valid
now and `signingCredential.untrusted` is the only credential code, the code is explained by
expiry and the check stays PASS (`07-historical-validity.md`).

This check does not consider time. Whether the certificate was valid when it signed is a
separate question (`07-historical-validity.md`). No revocation information is fetched.

## Pinning and updates

The built-in production trust pins OneTime's root certificate, OneTime's production C2PA
signing certificate(s) by SHA-256, and OneTime's ML-DSA-65 provenance keys
(`src/onetime_verifier/trust/production/`). When OneTime starts signing with a new certificate
or key that is not pinned, files it signs report `trust.signer_not_pinned` or `pq.key_untrusted`
until the verifier's trust material is updated. Trust material is updated in new releases of
the verifier; use the latest release (`SECURITY.md`). A `standby` key is pinned in advance so
that a post-quantum key rotation does not depend on an update.

A different trust directory can be chosen (`--trust DIR`, or `load_trust(path)`), for example the
TEST-ONLY material that signs this repository's test vectors. Test certificates carry
"TEST ONLY - NOT ONETIME" in their subjects, and test trust is never used by default.
