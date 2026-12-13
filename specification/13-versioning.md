# 13 -- Versioning

Every structure a OneTime file or the verifier uses is named with an explicit version. This
document lists them and specifies how the verifier treats a version it does not know: as
something it cannot judge, never as evidence that the file was altered.

## Provenance schemas

The `schema` field of the `com.onetime.provenance` assertion names the schema. Its version is
the decimal number `N` in a final `.v<N>`; the schema MUST start with `onetime.provenance.`
(`schema_version`, `src/onetime_verifier/postquantum.py`; `_schema_version`,
`src/onetime_verifier/assertions.py`).

| Schema | What it adds | Signed by OneTime's production service |
|---|---|---|
| `onetime.provenance.device-attested.v3` | device-attested capture; classical ES256 signature only | no |
| `onetime.provenance.device-attested.v4` | the post-quantum generation: the claim declares `protection.post_quantum`, and the claim signature carries the ML-DSA-65 countersignature | yes |
| `onetime.provenance.device-attested.v5` | v4, plus the signed identity-disclosure statement `social_identity_disclosure` | yes |

What the verifier requires by version:

- `N >= 4`: the post-quantum countersignature is required (`05-post-quantum.md`).
- `N >= 5`: the claim-level identity-disclosure statement is required
  (`09-identity-disclosure.md`).

A future schema `N >= 6` is held to both requirements. If it declares post-quantum protection
differently from `onetime.pq-policy.v1`, the result is `pq.policy_unsupported` or
`pq.algorithm_unsupported` (status UNSUPPORTED) and the verdict is `INDETERMINATE`.

## Vocabularies, policies and snapshot versions

| Name | Where | Unknown value |
|---|---|---|
| `onetime.pq-policy.v1` (domain `onetime.pq.provenance`, domain version 1, carrier `cose-countersignature-v2`) | post-quantum declaration and `external_aad` | another declaration: `pq.policy_unsupported` or `pq.algorithm_unsupported` (UNSUPPORTED), verdict `INDETERMINATE` |
| `onetime.identity-disclosure.v1` | `social_identity_disclosure`, capture identity snapshot | `identity.disclosure_statement_unsupported` or `identity.identity_snapshot_policy` (FAIL), verdict `INDETERMINATE` |
| capture identity snapshot version 3 | `com.onetime.identity` `capture_identity.version` | under schema v5: `identity.identity_snapshot_version` (FAIL), verdict `INDETERMINATE`; under earlier schemas: read as predating the setting (`identity.no_policy`) |
| `onetime.device-assurance.v1` | `device.assurance_code` | an unlisted code is shown without a meaning; never affects the verdict |
| `onetime.platform-integrity.v1` | `platform_integrity.code` | an unlisted code is shown without a meaning; never affects the verdict |

## C2PA and COSE versions

| Item | Supported | Otherwise |
|---|---|---|
| Claim box label | `c2pa.claim.v2`, `c2pa.claim` | the manifest is refused: `UNREADABLE` (`02-serialization.md`) |
| Claim signature algorithm | ES256 (`-7`) | `signature.classical` UNSUPPORTED (`signature.algorithm_unsupported`), verdict `INDETERMINATE` |
| Countersignature algorithm | ML-DSA-65 (`-49`) | `pq.algorithm_unsupported` (UNSUPPORTED), verdict `INDETERMINATE` |
| Media types | `image/jpeg`, `video/mp4` | `UNSUPPORTED_FORMAT` |
| C2PA validator status codes | those classified in `03-c2pa-manifest.md` | a warning listing the codes, and the verdict is at most `INDETERMINATE` |

## Trust material formats

| Format | Otherwise |
|---|---|
| `onetime.verifier-trust/1` (`trust.json`) | the verifier refuses to run on it (command-line exit code 70) |
| `onetime.pq-trust-bundle/1` | the verifier refuses to run on it |
| `legacy_closure: null` in the bundle | a non-null legacy closure is refused: not supported by this verifier version |

Trust material is refused rather than partly understood, because a verifier that guesses at its
own trust can be made to trust the wrong thing (`src/onetime_verifier/trust.py`).

## Report format

The machine-readable report is `onetime.verifier-report/1` (`Report.to_dict`,
`src/onetime_verifier/result.py`; fields in `11-verification-procedure.md`). Consumers SHOULD
check `format` before reading the report, and SHOULD treat an unknown check `id` as
informational rather than failing on it.

## The rule for unknown versions

A version, algorithm or vocabulary the verifier does not know makes the relevant check
`UNSUPPORTED` (or, for the identity-disclosure statements, `FAIL` with a code naming the
unsupported statement), and the verdict `INDETERMINATE`. An unknown version is never reported
as `ALTERED_OR_DAMAGED`: the verifier cannot say that something it does not understand was
changed. The exceptions are structural: a claim box with an unknown label, or trust material in
an unknown format, is refused outright.

One absence is deliberately treated as alteration: a claim with provenance schema v4 or later,
or signed by a post-quantum-generation signer, that carries no `protection.post_quantum`
declaration is reported `pq.commitment_mismatch` and `ALTERED_OR_DAMAGED`, because that is what
stripping the declaration would look like. This applies to future schema versions too.

Long-term proof (N1-P) formats: the reference verifier checks proof packages of format
`onetime.proof-package/2` only; any other `onetime.proof-package/<n>`, and the
`onetime.historical-evidence/1` package kind, are `UNSUPPORTED` (`n1p.package.unsupported_format`).
It reads anchor messages `onetime.hedera.anchor/1`, `/2` and `/3`, of which only `/2` and `/3`
can carry the sealed head that proves a package; a later anchor version is `UNSUPPORTED`
(`n1p.anchor.unsupported_format`). The commitment and sealed-head domain strings end in `/v1`,
and the public commitment tree is `onetime.public-commitments/1` (`14-commitments.md` to
`17-proof-package.md`).
