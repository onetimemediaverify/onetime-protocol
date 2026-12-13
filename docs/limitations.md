# Limitations

What the verifier, and OneTime's files today, cannot establish. Each item says what it means for
a result.

## Verification proves origin and integrity, not truth

`VERIFIED` means OneTime signed the file's Content Credentials at capture and nothing changed
since. It does not mean that what the photo or video shows is true, complete or fairly
presented. OneTime does not detect or prevent deepfakes and does not stop impersonation. A file
that does not verify is not thereby fake: `NO_CREDENTIALS` can simply mean that an app or
website removed the Content Credentials.

## Device attestation cannot be re-checked from the file

OneTime checks the platform's attestation evidence (Android Key Attestation, Apple App Attest)
on its own servers before it signs. That evidence is not in the file. The file carries OneTime's
signed assurance code, so an outsider can check that OneTime made the statement and that it is
unchanged, but not re-check the evidence behind it. The check `device.attestation` is therefore
always `NOT_AVAILABLE` (`specification/08-device-attestation.md`).

## The capture time is OneTime's signed statement, not a trusted timestamp

RFC 3161 trusted timestamps are not used in production: OneTime files carry no timestamp token,
and the verifier trusts no timestamp authority. The capture time shown is what the capturing device reported (class `DEVICE_REPORTED`),
and the verification-session time is OneTime's statement (class `SYSTEM_DERIVED`). Both are
signed and unchanged, but neither is independent evidence of when the file was made
(`specification/12-timestamping.md`).

## Long-term proofs are not issued in production yet

Independent evidence of when a signature existed is meant to come from long-term proof packages
(N1-P, `specification/14-commitments.md` to `specification/17-proof-package.md`). The verifier
reads them, but OneTime does not issue them in production yet (implemented, not deployed), and
the built-in production trust configures none: with it, the anchor-dependent `n1p.*` checks are
`UNSUPPORTED`. Until they are issued, a production file verifies only while its signing
certificate is valid: the certificate pinned in this release is valid until
2027-10-14T16:48:37Z. After that, this verifier reports its files as `INDETERMINATE`, never as
altered (`specification/07-historical-validity.md`).

Once they are issued, three limits apply:

- **A proof covers the manifest store, not the media.** It shows when the signed manifest
  existed. Whether the media is unchanged is still decided only by the C2PA hard binding, so a
  proof package never makes an altered file pass (`specification/14-commitments.md`).
- **The time is an upper bound.** The evidence time is when the manifest store existed at the
  latest, as fixed by Hedera consensus; it is not the capture time or the signing time.
- **Hedera data is read through mirror nodes.** Agreement between the mirror nodes in the trust
  material, and a linked running hash, are corroboration by third parties, not a cryptographic
  proof from the Hedera network; the verifier does not check consensus-node signatures. When the
  mirrors are unreachable or disagree, the result is `INDETERMINATE` and can be retried; it is
  never reported as a failed file (`specification/16-hedera-anchoring.md`).

## Production trust material must be updated in new releases

The verifier knows OneTime's root, signing certificates and post-quantum keys only from the trust
material built into it, and never fetches updates. When OneTime starts signing with a certificate
or key that this release does not pin, its files are reported `OTHER_SIGNER`
(`trust.signer_not_pinned`) or `INDETERMINATE` (`pq.key_untrusted`) until you install a release
that pins it. Likewise, a post-quantum key marked compromised takes effect only in the release
that marks it. Use the latest release.

## The verifier relies on the C2PA validator for C2PA hashes

The hard binding and the per-assertion hashes are recomputed by c2pa-rs, the Content
Authenticity Initiative's open-source validator. The verifier independently re-verifies the
ES256 signature, re-checks the signer, and verifies the ML-DSA-65 countersignature, but it does
not re-implement the C2PA hash checks. A validator result the verifier does not classify makes
the verdict at most `INDETERMINATE`.

## Other limits

- Only JPEG photos and MP4 videos, as OneTime signs them, and the OneTime app's share ZIP.
- No revocation checking by OCSP or CRL; revocation of post-quantum keys is carried in the
  pinned key bundle.
- The validity of the signing certificate "now" uses the computer's clock.
- An identity-disclosure inconsistency, an unsupported post-quantum declaration, or an untrusted
  or compromised post-quantum key is reported as `INDETERMINATE` rather than as altered: the
  verifier states what it could not establish rather than guess.
