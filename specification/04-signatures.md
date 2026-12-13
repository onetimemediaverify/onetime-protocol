# 04 -- Signatures

A OneTime manifest carries two signatures over the same claim: the C2PA claim signature
(ES256, a COSE_Sign1 per RFC 9052) and OneTime's post-quantum countersignature over it
(ML-DSA-65, a COSE countersignature version 2 per RFC 9338). Both are in the active manifest's
`c2pa.signature` box. This document specifies their structure and the exact bytes each one
signs (`src/onetime_verifier/cose.py`). When the post-quantum signature is required, and what
makes it valid, is in `05-post-quantum.md`.

## The claim signature: COSE_Sign1

The content of the `c2pa.signature` box's `cbor` box MUST be a `COSE_Sign1_Tagged` structure
(RFC 9052 section 4.2): CBOR tag 18 with a one-byte head (`d2`), followed by an array of four
items that spans the rest of the bytes:

    COSE_Sign1_Tagged = #6.18([
        protected   : bstr,     ; the protected header, a serialized map
        unprotected : map,      ; the unprotected header
        payload     : null,     ; detached: the payload is the claim
        signature   : bstr      ; ES256, r || s
    ])

The reference verifier refuses (`UNREADABLE`, code `manifest.malformed`) a claim signature that
is not tag 18 with a one-byte head, that is not exactly this four-item array with a `null`
payload, whose protected header is not a CBOR map, or that is not strict CBOR
(`02-serialization.md`), including a map with a duplicate key (`parse_claim_signature`).

### Protected header

| Label | Name | Value |
|---|---|---|
| 1 | alg | MUST be `-7` (ES256) |
| 33 | x5chain | the signing certificate (DER), or an array of DER certificates with the signing certificate first |

The verifier reads `x5chain` from the protected header only. When it is absent or malformed
there, the signature carries no certificate chain and the signer check fails
(`certificate_chain`, `src/onetime_verifier/cose.py`; `06-certificates-and-trust.md`).

### What ES256 signs

The payload is detached: it is the claim, exactly the bytes in the active manifest's claim box.
ES256 signs the RFC 9052 section 4.4 `Sig_structure`, in deterministic CBOR:

    Sig_structure = [
        "Signature1",
        body_protected,   ; the protected header bstr's content, exactly as embedded
        h'',              ; external_aad: empty
        claim             ; the claim bytes, exactly as embedded
    ]

Encoded, it begins `84 6a 53 69 67 6e 61 74 75 72 65 31` (`["Signature1", ...`)
(`sig_structure`, `src/onetime_verifier/cose.py`).

The reference verifier verifies this signature twice: independently, from the embedded bytes,
with the leaf certificate's P-256 public key (`verify_es256`); and through the C2PA validator.
`signature.classical` is PASS only when both agree that it verifies
(`src/onetime_verifier/verify.py`).

## The countersignature: RFC 9338 version 2

### Where it is

The countersignature is in the claim signature's **unprotected** header, under COSE header
label **11** ("Countersignature version 2", RFC 9338). The value of label 11 is one
`COSE_Countersignature`, or an array of them (RFC 9338 section 3.1).

Label **12** (the abbreviated `COSE_Countersignature0`) is never used by OneTime. When the
post-quantum signature is required, its presence is an error (`pq.signature_malformed`), so
that no second, conflicting countersignature can be carried beside OneTime's.

The unprotected header is covered by neither signature. Removing the countersignature is still
detected, because the claim -- which both signatures cover -- declares that it is required
(`05-post-quantum.md`).

### Structure

A OneTime countersignature MUST be exactly (`read_countersignature`,
`src/onetime_verifier/cose.py`):

    COSE_Countersignature = [
        sign_protected : bstr,  ; deterministic CBOR of {1: -49, 4: kid}
        unprotected    : {},    ; MUST be empty
        signature      : bstr   ; ML-DSA-65, exactly 3309 bytes
    ]

with:

- exactly one countersignature under label 11, and no label 12;
- `sign_protected` the deterministic CBOR encoding (RFC 8949 section 4.2.1) of a map with
  exactly two entries: label 1 (alg) = `-49` (ML-DSA-65) and label 4 (kid) = a 32-byte string.
  Re-encoding the decoded map MUST reproduce `sign_protected` byte for byte. Encoded, it is
  `a2 01 38 30 04 58 20` followed by the 32 bytes of the key identifier;
- `kid` = SHA-256 of the raw 1952-byte FIPS 204 ML-DSA-65 public key (`kid_for`). In text form
  (trust bundles, OneTime's declaration, reports) it is written `sha256:<64 lowercase hex>`;
- an empty unprotected map;
- a signature of exactly 3309 bytes.

### What ML-DSA-65 signs

The countersignature signs the RFC 9338 section 3.3 `Countersign_structure`, in deterministic
CBOR, with the FIPS 204 context string empty (`countersignature_to_be_signed`,
`src/onetime_verifier/cose.py`):

    Countersign_structure = [
        "CounterSignatureV2",
        body_protected,    ; the claim signature's protected header bstr content, as embedded
        sign_protected,    ; a2 01 38 30 04 58 20 || kid
        external_aad,      ; OneTime's domain statement, below
        payload,           ; the claim bytes, exactly as embedded
        [signature]        ; an array of one item: the ES256 signature bytes being countersigned
    ]

`"CounterSignatureV2"` is RFC 9338's context string when the `other_fields` array is present;
here it holds one item, the ES256 signature. Encoded, the structure begins
`86 72 43 6f 75 6e 74 65 72 53 69 67 6e 61 74 75 72 65 56 32`.

`external_aad` is the deterministic CBOR encoding of the map

    {"domain":   "onetime.pq.provenance",
     "version":  1,
     "manifest": <the active manifest's label, e.g. "urn:c2pa:...">,
     "policy":   "onetime.pq-policy.v1"}

Deterministic encoding sorts the keys by their encoded bytes, so the encoded order is
`domain`, `policy`, `version`, `manifest` (`external_aad`, `src/onetime_verifier/cose.py`).

Because the countersignature covers the protected header (including `x5chain`), the claim and
the ES256 signature, it binds the classical signer, every assertion (through the claim's hashed
URIs), and the hard binding to the media. Because the manifest label and OneTime's domain are in
the signed message, a countersignature cannot be moved to another manifest or read as a
signature of another OneTime protocol.

## Verifying

1. Parse the claim signature strictly (above).
2. Verify ES256 over `Sig_structure` with the leaf certificate in `x5chain`. The certificate
   must be trusted separately (`06-certificates-and-trust.md`).
3. When `onetime.pq-policy.v1` requires it, read the single countersignature, look up `kid` in
   the trusted post-quantum key bundle, and verify ML-DSA-65 over `Countersign_structure` built
   from the embedded bytes (`05-post-quantum.md`).

One layer never stands in for the other: a valid ES256 signature does not excuse a missing or
invalid countersignature when one is required, and a valid countersignature does not excuse an
invalid ES256 signature.
