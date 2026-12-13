# 08 -- Device attestation

Android and iOS can attest to properties of an app's signing key: Android Key Attestation shows
whether a key lives in the Trusted Execution Environment or in StrongBox; Apple App Attest binds
a Secure Enclave key to a genuine app instance. OneTime uses this evidence. This document says
plainly what a OneTime file carries about it, and what an outsider can and cannot check.

## What the file carries

OneTime checks the platform's attestation evidence on its own servers, before it signs. The
file does **not** contain that evidence. It contains OneTime's signed statement of the result,
inside the `com.onetime.provenance` assertion:

    "device": {
      "assurance_code": <integer>,
      "assurance_vocabulary": "onetime.device-assurance.v1",
      ...
    }

The other fields of `device` are fixed-width digests that commit to OneTime's private records;
they cannot be checked without those records.

The assurance codes of `onetime.device-assurance.v1` (`DEVICE_ASSURANCE`,
`src/onetime_verifier/assertions.py`):

| Code | Meaning |
|---|---|
| 0 | No acceptable attestation could be obtained from the platform |
| 1 | Possession of the app installation's key proven; hardware protection not established |
| 2 | Android: a validated attestation chain shows the key is in the Trusted Execution Environment |
| 3 | Android: a validated attestation chain shows the key is in StrongBox |
| 4 | Attestation evidence was supplied and rejected |
| 5 | iPhone: an Apple App Attest attestation binds the Secure Enclave key to a genuine OneTime app |

The codes are identifiers, not a ranking. A verifier MUST NOT order or compare them as "better"
or "worse"; in particular code 5 (iPhone) is its own category and is not comparable with codes
2 and 3 (Android). A code this table does not list is shown without a meaning.

The provenance assertion may also carry a `platform_integrity` code from the vocabulary
`onetime.platform-integrity.v1` (`PLATFORM_INTEGRITY`, `src/onetime_verifier/assertions.py`):
0 not checked, 1 verified, 2 failed, 3 unavailable, 4 unsupported, 5 error. It is likewise
OneTime's signed statement of a check OneTime made, not evidence the verifier can re-check.

## What a verifier does with it

- When the signer is a pinned OneTime signer, the reference verifier reports the signed
  assurance code in the details of the check `device.attestation` (`signed_assurance_code`), and,
  when the signed statements are shown, the code and its meaning under
  `statements.provenance.device_assurance` (`src/onetime_verifier/verify.py`,
  `src/onetime_verifier/assertions.py`).
- The check `device.attestation` is always `NOT_AVAILABLE`, with code `attestation.not_in_file`:
  "The platform's attestation evidence (Android Key Attestation, Apple App Attest) is checked by
  OneTime at capture and is not in the file. The file carries OneTime's signed statement of the
  result, which cannot be re-checked independently." It never affects the verdict.

## What an outsider cannot check

Because the raw evidence is not in the file, an outsider **cannot** re-check:

- that the capturing app's key was in the TEE, StrongBox or the Secure Enclave;
- that the platform's attestation chain was valid or chained to Google's or Apple's roots;
- that OneTime's judgement of the evidence was correct.

What an outsider **can** check is that OneTime signed this statement and that it is unchanged
(`signature.classical`, `signature.post_quantum`, `assertions.integrity`). The device assurance
code is therefore exactly as trustworthy as OneTime's statement, no more.
