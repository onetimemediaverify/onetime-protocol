# 12 -- Timestamping

A trusted timestamp (RFC 3161) is a third party's signed statement that some data existed at a
given time. C2PA allows a claim signature to carry one. This document states what OneTime files
carry and why the verifier trusts no timestamp authority.

## What OneTime files carry

RFC 3161 trusted timestamps are not used in production: OneTime files carry no timestamp token,
and the verifier trusts no timestamp authority (TSA).

The times a OneTime file does carry are statements inside the signed manifest:

- the device-reported capture time, a claim of class `DEVICE_REPORTED`: what the capturing
  device's clock read;
- the time OneTime started the verification session for the capture (`session_issued_at`, and a
  claim of class `SYSTEM_DERIVED`): OneTime's own statement;
- the `com.onetime.capture` assertion's time fields, such as `claimed_time` and
  `time_assurance`.

They are covered by OneTime's signatures, so they are unchanged since signing. None of them is a
trusted timestamp: each is a statement by the device or by OneTime, the same parties whose
signature is being checked (`03-c2pa-manifest.md`).

## The verifier trusts no timestamp authority

This is a configuration decision, made explicitly:

- The C2PA validator is given **only** the roots of the chosen trust directory, as manifest
  trust anchors, and **no timestamp-authority anchors** (`settings`,
  `src/onetime_verifier/c2pa_layer.py`). Trust verification and timestamp-trust verification are
  both switched on in the validator. Whatever the validator reports about a timestamp, the
  verifier itself never reports one as trusted (below).
- Independently of the validator, the verifier requires the signing certificate to be a pinned
  OneTime signing certificate issued directly by a pinned OneTime root
  (`src/onetime_verifier/certificates.py`, `06-certificates-and-trust.md`). Neither the presence
  nor the absence of a timestamp changes that requirement.
- Remote manifest fetching and OCSP fetching are off. Nothing a file contains makes the
  verifier contact a timestamp authority or any other service.

A verifier implementing this specification MUST NOT treat a timestamp in a OneTime file as
trusted evidence of time unless its trust material explicitly names the timestamp authority.
This version's trust format (`onetime.verifier-trust/1`) has no field for one.

## When a file carries a timestamp anyway

If the C2PA validator reports any code beginning `timeStamp.` (success or failure), the check
`timestamp.trusted` is `NOT_CHECKED` with code `timestamp.untrusted_authority`: "The file
carries a timestamp, but this verifier trusts no timestamp authority." The codes are listed in
the check's details. Otherwise the check is `NOT_AVAILABLE` with code `timestamp.absent`
(`src/onetime_verifier/verify.py`).

`timestamp.trusted` never affects the verdict, and a timestamp is never used as the evidence
time for `historical.validity`.

## Independent evidence of time

The independent evidence of time this specification relies on is the long-term proof (N1-P): a
salted commitment to the file's manifest store, included in a public Merkle tree whose sealed
head is written to a Hedera Consensus Service topic. The consensus time of that message shows
that the manifest store existed no later than that time (`14-commitments.md` to
`17-proof-package.md`). N1-P is implemented, not deployed (`07-historical-validity.md`).
