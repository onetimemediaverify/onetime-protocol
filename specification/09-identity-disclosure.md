# 09 -- Identity disclosure

A OneTime creator can connect external accounts (for example social networks) to their OneTime
account, and chooses whether those connected accounts are included in new captures. Provenance
schema v5 signs that choice inside the claim, so that it cannot be misrepresented after signing.
This document specifies the rule a verifier applies. The reference implementation is
`disclosure` in `src/onetime_verifier/assertions.py`.

## The two signed statements

1. **The claim-level statement** (provenance schema v5 and later). In `com.onetime.provenance`:

        "social_identity_disclosure": {
          "policy": "INCLUDED" | "OMITTED_BY_USER_SETTING",
          "vocabulary": "onetime.identity-disclosure.v1"
        }

   It is inside the claim, so the ES256 claim signature and the ML-DSA-65 countersignature both
   cover it.

2. **The identity snapshot.** In `com.onetime.identity`, the object `capture_identity` with
   `version` 3 states the same policy:

        "capture_identity": {
          "version": 3,
          "disclosure_policy": "INCLUDED" | "OMITTED_BY_USER_SETTING",
          "disclosure_vocabulary": "onetime.identity-disclosure.v1",
          "identity_count": <integer>,           ; present when INCLUDED
          ...
        }

   and `com.onetime.identity` lists the included accounts in `linked_accounts`.

The two statements MUST agree. The rule exists so that an identity assertion cannot be stripped
to make the creator appear to have chosen omission, and an omission cannot be made to look like
"no connected accounts".

## The rule

Let `schema` be the provenance schema, `declared` the claim-level statement, `snapshot` the
`capture_identity` object (absent if it is not a map), and `accounts` the `linked_accounts`
list (empty if absent). A verifier MUST apply these steps in order; the first problem found is
the result.

For schema version 5 or later (`onetime.provenance.<name>.v<N>`, `N >= 5`):

1. `declared` absent: problem `disclosure_statement_missing`.
2. `declared` is not a map with exactly the keys `policy` and `vocabulary`, or `vocabulary` is
   not `onetime.identity-disclosure.v1`, or `policy` is not `INCLUDED` or
   `OMITTED_BY_USER_SETTING`: problem `disclosure_statement_unsupported`.
3. `com.onetime.identity` absent, or `snapshot` absent: problem `identity_assertion_missing`.
4. `snapshot.version` is not 3: problem `identity_snapshot_version`.

For every schema:

5. If `snapshot` is absent or its `version` is not 3, and no problem was found above, the file
   predates the signed disclosure setting: no policy, no problem. (Snapshots of versions 1 and
   2 carry no disclosure policy.)
6. `snapshot.disclosure_policy` is not one of the two policies, or
   `snapshot.disclosure_vocabulary` is not `onetime.identity-disclosure.v1`: problem
   `identity_snapshot_policy`.
7. A claim-level policy exists and differs from `snapshot.disclosure_policy`: problem
   `disclosure_policy_mismatch`.
8. Policy `OMITTED_BY_USER_SETTING`: the identity MUST NOT reveal anything about the omitted
   accounts -- not even whether there are any. Problem `omitted_identities_present` if
   `accounts` is not empty, or `snapshot.identity_count` is present, or
   `snapshot.display_source` is `PRIMARY_IDENTITY`, or the identity's `assurance_tier` is `A2`.
9. Policy `INCLUDED`: `snapshot.identity_count` MUST be an integer (not a boolean) equal to the
   number of entries in `accounts`. Otherwise problem `identity_count_mismatch`.
10. Otherwise the statements are consistent.

A provenance v4 file whose snapshot is version 3 is checked by steps 6 to 10 (it states an
omission or inclusion explicitly without a claim-level statement).

## Check results

The check is `identity.disclosure`, evaluated only for a file whose signer passed the signer
check; otherwise it is `NOT_CHECKED` (`src/onetime_verifier/verify.py`).

| Result | Status | Code | Details |
|---|---|---|---|
| a problem was found | FAIL | `identity.<problem>` | `policy` |
| no policy (the file predates the setting) | NOT_AVAILABLE | `identity.no_policy` | -- |
| consistent | PASS | `identity.consistent` | `policy`, `claim_level` (true when the claim-level statement was present) |

A FAIL here means two statements, both signed by OneTime, contradict each other. The verdict is
`INDETERMINATE` (`11-verification-procedure.md`).

## What the verifier shows

Under the policy `OMITTED_BY_USER_SETTING`, the identity carries no connected accounts and
nothing derived from them; the verifier shows only what is signed. The signed identity is shown
under `statements.identity`, and the claim-level statement under
`statements.provenance.identity_disclosure` (`statements`, `src/onetime_verifier/assertions.py`).
