# 16 -- Hedera anchoring (N1-P)

**Status: implemented, not deployed** (`14-commitments.md`). No real topic or account is named
here; `0.0.<topic>` stands for a Hedera topic id.

An anchor is one Hedera Consensus Service (HCS) message on a OneTime topic. Its consensus
timestamp, assigned by the Hedera network, is the time N1-P relies on: a manifest store whose
commitment is in the tree sealed by the anchor existed no later than that time.

Hedera is a witness here, not a signer. An anchor carries no OneTime signature. It is
OneTime's because **only someone holding the topic's submit key can write to the topic**, and
the verifier checks which submit key was in force when the message was written (below). The
reference implementation is `src/onetime_verifier/n1p/anchor.py`,
`src/onetime_verifier/n1p/hedera.py` and `src/onetime_verifier/n1p/topic_keys.py`.

## Anchor messages

An anchor message is a CBOR map with text keys, in canonical form (RFC 8949, section 4.2.1:
definite lengths, shortest heads, map keys sorted by their encoded bytes; no tags, no floats),
of at most 1024 bytes. A reader MUST decode it with the strict decoder of `02-serialization.md`
and MUST refuse it unless re-encoding the decoded value gives exactly the same bytes
(`decode_anchor`; `is_canonical`, `src/onetime_verifier/cbor.py`).

| Field | `/1` | `/2` | `/3` | Value |
|---|---|---|---|---|
| `format` | required | required | required | `onetime.hedera.anchor/1`, `/2` or `/3` |
| `environment` | required | required | required | environment name (`14-commitments.md`) |
| `origin` | required | required | required | exactly `onetime.integrity.v1` |
| `tree_size` | required | required | not allowed | unsigned integer: the size of OneTime's integrity log at the checkpoint |
| `checkpoint_digest` | required | required | required | `sha256:` + 64 lowercase hex digits |
| `signed_checkpoint_digest` | required | required | required | `sha256:` + 64 lowercase hex digits |
| `prev_checkpoint_digest` | optional | optional | optional | `sha256:` + 64 lowercase hex digits (absent for the first anchor) |
| `issued_at` | required | required | required | RFC 3339 instant: `YYYY-MM-DDTHH:MM:SS`, optional fraction of 1 to 9 digits, then `Z` or `+HH:MM` / `-HH:MM` |
| `public` | not allowed | required | optional | exactly `{"tree": "onetime.public-commitments/1", "head": "<64 lowercase hex>"}` |

Rules (`check_fields`):

- No other field is allowed, and every required field MUST be present.
- `public` MUST have exactly the keys `tree` and `head`, `tree` MUST be
  `onetime.public-commitments/1`, and `head` MUST be the sealed head `H` of
  `15-merkle-tree.md` as 64 lowercase hex digits. A `public` with more or fewer keys (for example
  one that states a tree size or root) is refused.
- `tree_size` is an integer of 0 or more, never a boolean.

Every anchor commits to one checkpoint of OneTime's integrity log through `checkpoint_digest`.
This verifier does not check that checkpoint; it uses `checkpoint_digest` only as an input to the
sealed head (`15-merkle-tree.md`).

### Which anchors can prove a package

Only an anchor that carries `public` can prove a proof package, because only `public.head`
binds the commitment tree:

- `/1` never carries `public`. It commits to the integrity log only and **cannot prove that any
  commitment is included**. A package that points to a `/1` anchor fails
  `n1p.anchor.no_public_head`.
- `/2` always carries `public`.
- `/3` carries `public` when it seals the commitment tree; a `/3` without it also fails
  `n1p.anchor.no_public_head`. `/3` omits the integrity log's size, which `checkpoint_digest`
  still binds.

The `n1p` trust section lists which of `/2` and `/3` it accepts (`anchor_formats`,
`17-proof-package.md`); an anchor in a format it does not list is `UNSUPPORTED`
(`n1p.anchor.format_not_accepted`). A format of the form `onetime.hedera.anchor/<1 to 4 digits>`
other than `/1`, `/2` and `/3` is a later version this verifier does not know: `UNSUPPORTED`
(`n1p.anchor.unsupported_format`). Anything else that breaks these rules is not a OneTime anchor:
FAIL (`n1p.anchor.not_an_anchor`).

## Reading a topic through mirror nodes

The verifier reads Hedera only through public mirror nodes, over their REST API, and only in
online mode (`hedera.py`). It is the verifier's only network access; offline mode creates no
connection at all.

- Only the mirror nodes listed in the `n1p` trust section are contacted
  (`17-proof-package.md`), each by its `base_url`.
- Two requests exist, both HTTPS `GET`:
  `<base_url>/api/v1/topics/0.0.<topic>/messages/<sequence number>` and
  `<base_url>/api/v1/topics/0.0.<topic>`. Nothing else is sent: no file, no hash of the file, no
  commitment, no credential. Headers: `Accept: application/json` and
  `User-Agent: onetime-verifier (N1-P; read-only)`.
- TLS certificates and host names are verified against the system's trust store. Redirects are
  followed only to the same scheme, host and port, at most 3 times.
- Each read has a 15-second timeout; each request has a 30-second overall deadline; an answer
  larger than 64 KiB is refused.
- HTTP 404 means the mirror holds no such record. Any other status except 200 means the mirror
  is unavailable.
- Answers are parsed as strict JSON: a duplicate key or a non-JSON constant (such as `NaN`)
  makes the answer unusable.

A message record MUST have `topic_id` and `payer_account_id` (Hedera entity ids
`<shard>.<realm>.<num>`), `sequence_number` (an integer of 1 or more, not a boolean),
`consensus_timestamp` (`<seconds>.<9 digits>`), `running_hash_version` (an integer), `message`
and `running_hash` (strict base64; the running hash is 48 bytes), and MUST be the record for the
topic and sequence number asked for (`parse_message`, `MirrorClient.message`). A topic record
MUST name its topic, MUST have `timestamp.from` (a consensus timestamp), MAY have `submit_key`
and `admin_key` (each a key of type `ED25519`, `ECDSA_SECP256K1` or `ProtobufEncoded`, or null)
and MAY have `deleted` (a boolean or null) (`topic_state`, `topic_keys.py`). A record that
breaks these rules counts as that mirror being unavailable.

### Quorum

The trust section sets `quorum`. The verifier asks every listed mirror node (`QuorumReader`):

- at least `quorum` of them MUST give a usable answer, or the read fails as
  **mirror unavailable**;
- every usable answer MUST be identical, or the read fails as **mirrors disagree**. For a
  message, identical means the same topic, sequence number, consensus timestamp, message bytes,
  running hash, running-hash version and payer. For a topic record, the same topic, submit key,
  admin key, `timestamp.from` and deletion flag. "No such record" is itself an answer: if every
  answering mirror reports it, the record is missing; if only some do, the mirrors disagree.

### The topic running hash (version 3)

Each HCS message has a 48-byte running hash that chains it to the message before it. The
verifier recomputes it for the anchor message, as Hedera computes it, from the previous
message's running hash (`running_hash_v3`, `running_hash_links`):

- the previous running hash is that of message `sequence number - 1`, read through the same
  quorum; for sequence number 1 it is 48 zero bytes. If the previous message is not served, the
  read fails as mirror unavailable;
- both messages MUST have `running_hash_version` 3, and the previous message MUST be the same
  topic's immediately preceding sequence number;
- the anchor's running hash MUST equal SHA-384 over the following bytes, a Java
  `ObjectOutputStream` serialization:

| Bytes | Content |
|---|---|
| `ac ed 00 05` | stream magic and version |
| `75 72 00 02 5b 42 ac f3 17 f8 06 08 54 e0 02 00 00 78 70` | a `byte[]` with its class descriptor: `TC_ARRAY`, `TC_CLASSDESC`, name `[B`, serialVersionUID `acf317f8060854e0`, `SC_SERIALIZABLE`, no fields, `TC_ENDBLOCKDATA`, no superclass |
| `00 00 00 30` | array length 48 |
| 48 bytes | the previous running hash |
| `77 4c` | `TC_BLOCKDATA`, 76 bytes follow |
| 8 bytes | running-hash version, 3 |
| 3 x 8 bytes | the payer account's shard, realm and number |
| 3 x 8 bytes | the topic's shard, realm and number |
| 8 bytes | consensus timestamp, seconds |
| 4 bytes | consensus timestamp, nanoseconds |
| 8 bytes | sequence number |
| `75 71 00 7e 00 00` | a second `byte[]`: `TC_ARRAY`, then `TC_REFERENCE` to the class descriptor above (handle `0x7e0000`) |
| `00 00 00 30` | array length 48 |
| 48 bytes | SHA-384 of the message bytes |

All integers are big-endian and signed (Java `long` and `int`). If the recomputed hash differs,
the read fails as **running hash broken**. Synthetic known answers, computed by two independent
implementations of this layout, are in `test-vectors/n1p/kat/hedera-running-hash-testnet.json`.

A mirror node therefore cannot change a message's bytes, time, payer or position without serving
a chain that no longer links.

### What a mirror answer is, and is not

**A mirror node's answer is corroboration by a third party, not a cryptographic proof from
Hedera.** Mirror nodes are not consensus nodes, and their operators may share an upstream source.
Agreement between mirror nodes shows that several operators serve the same record; a linked
running hash shows that the chain they serve is internally consistent. Only signatures by the
consensus nodes (record stream signature files, or state or block proofs) would be a proof from
the Hedera network, and this verifier does not check them (`hedera.py`, `trust.py`).

### Mirror trouble is never a failure

A mirror outage, too few usable answers, an HTTP error, an answer that is not JSON, a malformed
record, a previous message that is not served, disagreement between mirrors, or a broken running
hash says that the verifier could not read the topic reliably. It never says anything about the
file. Each is reported as `INDETERMINATE`, marked retryable (`"retryable": true` in the check's
details), and never as `FAIL` (`src/onetime_verifier/n1p/verify.py`):

| Reading | Situation | Check | Code |
|---|---|---|---|
| the anchor message | too few usable answers (including a previous message that is not served) | `n1p.anchor` | `n1p.anchor.mirror_unavailable` |
| the anchor message | mirrors disagree | `n1p.anchor` | `n1p.anchor.mirrors_disagree` |
| the anchor message | running hash broken | `n1p.anchor` | `n1p.anchor.running_hash_broken` |
| the topic record | too few usable answers | `n1p.topic_key` | `n1p.topic_key.mirror_unavailable` |
| the topic record | mirrors disagree | `n1p.topic_key` | `n1p.topic_key.mirrors_disagree` |
| the topic record | the mirrors hold no record of the topic | `n1p.topic_key` | `n1p.topic_key.record_missing` |

By contrast, when the mirrors agree that **no message** exists at the package's position, the
anchor the package names does not exist: `n1p.anchor` FAIL, `n1p.anchor.missing`.

## The submit key at the anchor's time

A message on a topic is OneTime's exactly when the submit key in force at its consensus time
`T` was OneTime's. The verifier needs the key **at `T`**, not today's.

A mirror's topic record shows only the topic's **current** submit key and `timestamp.from`, the
consensus time at which the topic's current state began (its creation, or its last update).
Mirrors keep no queryable history of a topic's keys. The trust section therefore pins, for each
topic, the history of its submit keys as periods (`submit_keys`, `17-proof-package.md`):

- each period is `[from, until)` in consensus time: `from` inclusive, `until` exclusive;
- periods are listed oldest first, each begins exactly where the previous one ends, and only the
  newest may be open (`until` null) (`parse_periods`).

With `T` the anchor's consensus timestamp, compared exactly in nanoseconds, the reference
verifier decides as follows (`check`, `topic_keys.py`):

| Order | Condition | Status | Code | Established by |
|---|---|---|---|---|
| 1 | the topic record is for another topic | FAIL | `n1p.topic_key.wrong_topic_record` | |
| 2 | `timestamp.from <= T` (the topic has not changed since before the anchor) and the topic has no submit key | FAIL | `n1p.topic_key.no_submit_key` | |
| 3 | `timestamp.from <= T`, and no period covers `T` or the covering period's key differs from the current submit key | FAIL | `n1p.topic_key.not_pinned` | |
| 4 | `timestamp.from <= T`, and the covering period's key is the current submit key | PASS | | Hedera |
| 5 | `timestamp.from > T` (the topic changed after the anchor), and the newest period is not open, or its `from` differs from `timestamp.from`, or its key differs from the current submit key | INDETERMINATE | `n1p.topic_key.changed_after_trust` | |
| 6 | `timestamp.from > T`, the newest period matches the current record, but no period covers `T` | INDETERMINATE | `n1p.topic_key.unknown_at_anchor` | |
| 7 | `timestamp.from > T`, the newest period matches the current record, and a period covers `T` | PASS | | the trust material |

- **Established by Hedera** (row 4): the topic's current record, unchanged since before the
  anchor, shows the key that authorized the message, and the trust pins that key for `T`.
- **Established by the trust material** (row 7): the topic changed after the anchor, so its
  current record says nothing about `T`. The key at `T` comes from the pinned history, accepted
  only because its newest period is exactly the state the mirrors report now. This result rests
  on the trust material's word, not on Hedera's record. The check's details record
  `established_by` (`hedera` or `trust`) and the index of the period used.
- Rows 5 and 6 are `INDETERMINATE` but **not retryable** (`"retryable": false`): the topic
  changed in a way the trust material does not account for, and a release with updated trust
  material is needed. They are never `FAIL`.
- Keys are compared as the mirror reports them: type and lowercase hex. A `ProtobufEncoded` key
  (a threshold key or key list) is compared as its exact bytes.
- A topic's deletion flag is reported in the details and does not change the result: messages
  written before the deletion remain what they were.

Replacing a topic with a new one, instead of changing a topic's key in place, keeps every earlier
anchor's key established by Hedera (row 4); the trust section then lists both topics.
