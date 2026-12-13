# 17 -- The proof package and the `n1p.*` checks (N1-P)

**Status: implemented, not deployed.** OneTime does not issue proof packages in production and
publishes no N1-P trust material. The built-in production trust has `"n1p": null`, so with it
every N1-P check that depends on an anchor is `UNSUPPORTED` (below).

A proof package lets anyone check, from the file alone plus public Hedera data, that the file's
manifest store existed no later than a Hedera consensus time. It is passed to the verifier
next to the file: `onetime-verify FILE PROOF`, or `verify_file(path, proof=...)`. The reference
implementation is `src/onetime_verifier/n1p/package.py` (format),
`src/onetime_verifier/n1p/verify.py` (checks) and `src/onetime_verifier/n1p/trust.py` (trust
section).

## Format: `onetime.proof-package/2`

UTF-8 JSON with exactly these fields:

    {
      "format": "onetime.proof-package/2",
      "environment": "<environment name>",
      "commitment": {
        "salt": "<43 characters: unpadded base64url of 32 bytes>",
        "leaf_index": <integer, 0 .. tree_size - 1>,
        "tree_size": <integer, 1 .. 2^40>,
        "audit_path": ["<64 lowercase hex>", ...]
      },
      "anchor": {
        "network": "mainnet" | "testnet",
        "topic_id": "0.0.<1 to 12 digits>",
        "sequence_number": <integer, 1 .. 2^53>,
        "consensus_timestamp": "<1 to 12 digits>.<exactly 9 digits>"
      }
    }

| Field | Meaning |
|---|---|
| `environment` | the N1-P environment (`14-commitments.md`) |
| `commitment.salt` | the salt of the file's commitment (`14-commitments.md`) |
| `commitment.leaf_index`, `commitment.tree_size`, `commitment.audit_path` | the commitment's position in the tree, the tree's size, and its RFC 6962 audit path, leaf end first, at most 64 hashes (`15-merkle-tree.md`) |
| `anchor.network`, `anchor.topic_id`, `anchor.sequence_number` | where the anchor that seals the tree is: the Hedera network, the topic and the message's sequence number (`16-hedera-anchoring.md`) |
| `anchor.consensus_timestamp` | the anchor message's consensus timestamp, `seconds.nanoseconds` |

The package carries no key, no certificate, no Merkle root and no identifier. Every trust
decision comes from the verifier's own trust material, and the root is recomputed from the file.
The package does carry the salt: whoever holds it can link the file to its public commitment.

OneTime writes a package with sorted keys and no whitespace (`ProofPackage.serialize`). A
reader accepts any JSON whitespace.

### Strictness

A reader MUST refuse rather than repair (`parse_package`). The package is malformed
(`n1p.package` FAIL, `n1p.package.malformed`) when:

- it is not UTF-8, starts with a byte-order mark, or is not JSON;
- any object repeats a key, or a non-JSON constant (`NaN`, `Infinity`) appears;
- the top level is not an object, or any of the three objects has a field missing or an extra
  field;
- `format` is not `onetime.proof-package/2` (and is not one of the unsupported formats below);
- the package is larger than 8 KiB;
- `environment` is not an environment name (`[a-z][a-z0-9-]{0,31}`);
- the salt is not the canonical 43-character unpadded base64url of 32 bytes
  (`14-commitments.md`);
- `tree_size`, `leaf_index` or `sequence_number` is not an integer (a float such as `5.0` or a
  boolean is refused) or is out of its range; the range of `leaf_index` depends on `tree_size`;
- `audit_path` is not a list of at most 64 strings of exactly 64 lowercase hex digits;
- `network` is not `mainnet` or `testnet`, `topic_id` does not match `0.0.<1 to 12 digits>`, or
  `consensus_timestamp` does not match `<1 to 12 digits>.<9 digits>`.

Before parsing, the reference verifier refuses a package file larger than 64 KiB
(`n1p.package` FAIL, `package.too_large`) or one it cannot read (`package.unreadable`); then
only `n1p.package` is reported (`src/onetime_verifier/verify.py`).

### Unsupported versions

| `format` | Result |
|---|---|
| `onetime.proof-package/2` | checked |
| `onetime.proof-package/<1 to 4 digits>`, any other number | `n1p.package` UNSUPPORTED, `n1p.package.unsupported_format` |
| `onetime.historical-evidence/1`, a different OneTime package kind | `n1p.package` UNSUPPORTED, `n1p.package.unsupported_format` |
| anything else | `n1p.package` FAIL, `n1p.package.malformed` |

## The `n1p` trust section

Everything that decides trust in a proof package comes from the `n1p` section of the trust file
the user chose (`06-certificates-and-trust.md`): never from the package, the file or a mirror
node. A package may name a topic; it is accepted only when the trust section lists that topic
with its submit-key history.

    "n1p": {
      "environment": "<environment name>",
      "network": "mainnet" | "testnet",
      "tree": "onetime.public-commitments/1",
      "anchor_formats": ["onetime.hedera.anchor/2", "onetime.hedera.anchor/3"],
      "topics": [
        {"topic_id": "0.0.<topic>",
         "submit_keys": [
           {"key_type": "ED25519" | "ECDSA_SECP256K1" | "ProtobufEncoded",
            "key": "<lowercase hex, as a mirror node reports it>",
            "from": "<seconds>.<9 digits>",
            "until": "<seconds>.<9 digits>" | null,
            "note": "<optional text>"}
         ],
         "note": "<optional text>"}
      ],
      "mirrors": [{"base_url": "https://<host>[:<port>][/<path>]", "operator": "<text>"}],
      "quorum": <integer>,
      "note": "<optional text>"
    }

Rules (`parse_n1p_trust`, `src/onetime_verifier/n1p/trust.py`; `parse_periods`,
`src/onetime_verifier/n1p/topic_keys.py`). A section that breaks any of them makes the whole
trust directory unusable, and the verifier does not run (command-line exit code 70):

- Exactly the fields shown; `note` is optional (text of 1 to 2048 characters).
- `environment` is an environment name; `network` is `mainnet` or `testnet`; `tree` is
  `onetime.public-commitments/1`.
- `anchor_formats` is a non-empty list, without repeats, of `onetime.hedera.anchor/2` and/or
  `onetime.hedera.anchor/3`. `/1` can never be listed: it carries no sealed head.
- `topics` lists 1 to 16 topics with distinct `topic_id`s of the form `0.0.<1 to 12 digits>`.
  Each has `submit_keys` and an optional `note`.
- `submit_keys` lists 1 to 64 periods, oldest first. Each period has `key_type`, `key`, `from`
  and optionally `until` and `note`. `key` MUST be lowercase hex: 64 digits for `ED25519`;
  `02` or `03` followed by 64 digits for `ECDSA_SECP256K1`; 1 to 2048 bytes for
  `ProtobufEncoded`. `from` and `until` are consensus timestamps; `until` MUST be after `from`.
  Each period MUST begin exactly where the previous one ends, and only the newest may have
  `until` null. Rotating a key adds a period; replacing a topic adds a topic.
- `mirrors` lists 1 to 8 mirror nodes with distinct hosts, each with exactly `base_url` (at
  most 256 characters) and `operator` (text of 1 to 128 characters). `base_url` MUST be `https`,
  with a lowercase host name, an optional valid port and an optional path, and without user
  information, query, fragment, trailing slash, backslash or surrounding whitespace.
- `quorum` is an integer from 1 to the number of mirrors (`16-hedera-anchoring.md`).

**Production: `"n1p": null`.** N1-P is implemented, not deployed, so OneTime publishes no N1-P
trust material and the built-in production trust carries none
(`src/onetime_verifier/trust/production/trust.json`). Non-null sections exist only in test trust
material, such as the TEST-ONLY sections in `test-vectors/n1p/trust/`.

## The six checks

The report always lists them in this order: `n1p.package`, `n1p.commitment`, `n1p.inclusion`,
`n1p.anchor`, `n1p.topic_key`, `n1p.evidence_time` (`CHECK_IDS`,
`src/onetime_verifier/n1p/verify.py`).

| Check | Title | What it establishes |
|---|---|---|
| `n1p.package` | Long-term proof package | the package parses strictly and names the trusted environment, network and topic |
| `n1p.commitment` | Salted commitment to the manifest store | this file's manifest store, with the package's salt, gives a commitment that OneTime's anchored tree contains (`14-commitments.md`) |
| `n1p.inclusion` | Inclusion in OneTime's anchored commitment tree | the commitment, audit path, tree size, environment and the anchor's checkpoint digest give exactly the anchor's sealed head (`15-merkle-tree.md`) |
| `n1p.anchor` | Hedera anchor message | the anchor message, read from the trusted topic through a quorum of mirror nodes with its running hash linked, is a well-formed `/2` or `/3` of the trusted environment, with a sealed head, at the package's position (`16-hedera-anchoring.md`) |
| `n1p.topic_key` | Hedera topic submit key at the anchor's time | the topic's submit key in force at the anchor's consensus time is one the trust pins for that time (`16-hedera-anchoring.md`) |
| `n1p.evidence_time` | Existence time from Hedera consensus | the manifest store existed no later than the anchor's consensus time |

Online, they are evaluated in this order: the package; the commitment is computed; the audit
path's shape; the anchor; inclusion against the anchor's sealed head, which confirms the
commitment; the submit key; the evidence time. When a check fails or cannot be completed, every
check not yet decided is reported `NOT_CHECKED` with a code that names the reason.

### Statuses and codes

`n1p.package`:

| Condition | Status | Code | The checks not yet decided |
|---|---|---|---|
| a format this verifier does not support | UNSUPPORTED | `n1p.package.unsupported_format` | NOT_CHECKED, `n1p.package_unsupported` |
| malformed | FAIL | `n1p.package.malformed` | NOT_CHECKED, `n1p.package_malformed` |
| with trust: the environment is not the trusted one | FAIL | `n1p.package.environment_mismatch` | NOT_CHECKED, `n1p.package_not_trusted` |
| with trust: the network is not the trusted one, or the topic is not listed | FAIL | `n1p.package.topic_not_trusted` | NOT_CHECKED, `n1p.package_not_trusted` |
| with trust: well-formed and addressed to the trusted environment and topic | PASS | | |
| without trust: well-formed (its environment and topic cannot be judged) | PASS | | |

`n1p.commitment`:

| Condition | Status | Code |
|---|---|---|
| no manifest store was given (possible only when `verify_n1p` is called directly) | NOT_AVAILABLE | `n1p.commitment.no_manifest_store`; the rest NOT_CHECKED, `n1p.no_manifest_store` |
| computed, not yet confirmed by inclusion | NOT_CHECKED | `n1p.commitment.unconfirmed` |
| `n1p.inclusion` is PASS | PASS | |

Its details record `store_sha256` and `commitment` (hex).

`n1p.inclusion`:

| Condition | Status | Code |
|---|---|---|
| the audit path cannot belong to a tree of the stated size at the stated index | FAIL | `n1p.inclusion.path_shape`; the rest NOT_CHECKED, `n1p.inclusion_failed` |
| no N1-P trust material | UNSUPPORTED | `n1p.not_deployed` |
| offline, with trust | NOT_CHECKED | `n1p.inclusion.offline` |
| the anchor was not established | NOT_CHECKED | `n1p.anchor_not_established` |
| the recomputed sealed head differs from the anchor's | FAIL | `n1p.inclusion.sealed_head_mismatch`; the rest NOT_CHECKED, `n1p.inclusion_failed` |
| the recomputed sealed head equals the anchor's | PASS | |

`n1p.anchor` (online, with trust; first match):

| Condition | Status | Code |
|---|---|---|
| the running hash does not follow from the previous message's | INDETERMINATE, retryable | `n1p.anchor.running_hash_broken` |
| the mirror nodes disagree | INDETERMINATE, retryable | `n1p.anchor.mirrors_disagree` |
| too few mirror nodes gave a usable answer | INDETERMINATE, retryable | `n1p.anchor.mirror_unavailable` |
| the mirror nodes hold no message at the package's position | FAIL | `n1p.anchor.missing` |
| the message at that position has another consensus timestamp than the package states | FAIL | `n1p.anchor.position_mismatch` |
| a later anchor version | UNSUPPORTED | `n1p.anchor.unsupported_format` |
| not a OneTime anchor | FAIL | `n1p.anchor.not_an_anchor` |
| no sealed public head (`/1`, or `/3` without `public`) | FAIL | `n1p.anchor.no_public_head` |
| a format the trust section does not accept | UNSUPPORTED | `n1p.anchor.format_not_accepted` |
| another environment than the package's | FAIL | `n1p.anchor.environment_mismatch` |
| otherwise | PASS | |

When it is not PASS, the checks not yet decided are NOT_CHECKED with code
`n1p.anchor_not_established`. Offline with trust it is NOT_CHECKED, `n1p.offline`; without trust,
UNSUPPORTED, `n1p.not_deployed`. Its details record the position, the mirror nodes asked, the
payer, the anchor's format, environment, checkpoint digest and `issued_at`, and the statement
that mirror agreement is third-party corroboration, not a cryptographic proof from the Hedera
network.

`n1p.topic_key` (online, with trust, after inclusion passed; first match):

| Condition | Status | Code |
|---|---|---|
| the mirror nodes disagree about the topic's record | INDETERMINATE, retryable | `n1p.topic_key.mirrors_disagree` |
| too few mirror nodes gave a usable answer | INDETERMINATE, retryable | `n1p.topic_key.mirror_unavailable` |
| the mirror nodes hold no record of the topic | INDETERMINATE, retryable | `n1p.topic_key.record_missing` |
| the submit-key rule of `16-hedera-anchoring.md` | FAIL | `n1p.topic_key.wrong_topic_record`, `n1p.topic_key.no_submit_key`, `n1p.topic_key.not_pinned` |
| the submit-key rule | INDETERMINATE, not retryable | `n1p.topic_key.changed_after_trust`, `n1p.topic_key.unknown_at_anchor` |
| the submit-key rule | PASS | details `established_by`: `hedera` or `trust` |

When it is not PASS, `n1p.evidence_time` is NOT_CHECKED with code
`n1p.topic_key_not_established`. Offline with trust it is NOT_CHECKED, `n1p.offline`; without
trust, UNSUPPORTED, `n1p.not_deployed`.

`n1p.evidence_time` (online, with trust, after every other check passed):

| Condition | Status | Code |
|---|---|---|
| the anchor's consensus time is more than 5 minutes after the verifier's current time | FAIL | `n1p.evidence_time.anchor_in_future` |
| a signing time supplied by the caller is more than 5 minutes after the anchor's consensus time | FAIL | `n1p.evidence_time.claim_after_anchor` |
| otherwise | PASS | |

The second row applies only when the caller of `verify_n1p` supplies a signing time;
`verify_file` does not supply one. Offline with trust this check is NOT_CHECKED, `n1p.offline`;
without trust, UNSUPPORTED, `n1p.not_deployed`.

### Offline, online, and no trust

| Situation | What is checked | The other checks |
|---|---|---|
| no N1-P trust material (for example the built-in production trust), offline or online | the package's syntax; the commitment is computed (`NOT_CHECKED`, `n1p.commitment.unconfirmed`); the audit path's shape | `n1p.inclusion`, `n1p.anchor`, `n1p.topic_key`, `n1p.evidence_time`: UNSUPPORTED, `n1p.not_deployed`, with the summary that OneTime has not published N1-P trust material because N1-P is not deployed in production. No network connection is opened, even online. |
| trust, offline (the default) | the package, against the trust's environment, network and topics; the commitment is computed; the audit path's shape | `n1p.inclusion` NOT_CHECKED, `n1p.inclusion.offline`; `n1p.anchor`, `n1p.topic_key`, `n1p.evidence_time` NOT_CHECKED, `n1p.offline` |
| trust, online | the whole chain | as in the tables above |

In every row, a package that fails `n1p.package` or an audit path of the wrong shape ends the
chain as in the tables above. The audit path's shape is the only N1-P failure after
`n1p.package` that can be found offline. Mirror trouble is never FAIL
(`16-hedera-anchoring.md`).

## The evidence time and `historical.validity`

When all six checks are PASS (which needs trust material and online mode), the evidence time is
the anchor's consensus timestamp as a UTC instant, rounded down to the microsecond (rounding
down can only make it earlier) (`consensus_instant`). Its meaning, stated in the check's
details: **the manifest store existed no later than this instant, as fixed by Hedera
consensus. It is not the capture time or the signing time.**

The reference verifier then answers `historical.validity` (`07-historical-validity.md`,
`src/onetime_verifier/verify.py`):

| N1-P result | `historical.validity` |
|---|---|
| no package supplied | NOT_AVAILABLE, `historical.no_proof` |
| a package supplied, but no evidence time established | NOT_AVAILABLE, `historical.no_evidence` |
| the evidence time is within the signing certificate's validity period | PASS, `historical.valid` |
| the evidence time is outside it | FAIL, `historical.expired` or `historical.not_yet_valid` |

Effect on the verdict (`_verdict`, `src/onetime_verifier/verify.py`;
`11-verification-procedure.md`):

- `historical.validity` PASS can stand in for `certificate.validity`: a file whose certificate
  has expired since signing can be `VERIFIED` when the proof establishes that its manifest store
  existed while the certificate was valid.
- `historical.validity` FAIL, or any `n1p.*` check that is FAIL, makes the verdict
  `INDETERMINATE`, even while the certificate is still valid. Neither is reported as alteration.
- `UNSUPPORTED`, `NOT_CHECKED` and `INDETERMINATE` N1-P results do not change the verdict by
  themselves; without an evidence time, an expired certificate still leaves the file
  `INDETERMINATE`.
- A proof package never makes a file pass a file check. Every check of
  `11-verification-procedure.md` still applies; a file whose media changed is
  `ALTERED_OR_DAMAGED` whatever its package shows (`14-commitments.md`).

## Test vectors

`test-vectors/n1p/expected.json` (format `onetime.n1p-verifier-vectors/1`) gives, for every
vector, the inputs and the expected status, and code where there is one, of each of the six
checks. All of the material in `test-vectors/n1p/` is TEST-ONLY: synthetic, or public Hedera
Testnet data, and never trusted by default. Recorded mirror answers replace the network, so no
vector opens a connection.
