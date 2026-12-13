# N1-P test vectors

**TEST ONLY - NOT ONETIME.** Everything in this folder is synthetic or public Hedera Testnet
data. No file here is trusted by the verifier by default, and none of it is production trust
material: OneTime has not published N1-P trust material because N1-P is not deployed in
production (the production trust file's `n1p` section is `null`).

N1-P is OneTime's long-term proof: a salted commitment to a file's manifest store, included in
an RFC 6962 Merkle tree whose head is sealed into an anchor message on a Hedera consensus topic.
The consensus time of that message proves the manifest store existed no later than that time.
It is not the capture time or the signing time.

## Layout

| Path | What it is |
| --- | --- |
| `expected.json` | One entry per vector: its inputs (paths relative to this folder) and the expected status, and code where there is one, of each of the six checks. |
| `generate.py` | Rebuilds every file below, byte for byte, from fixed inputs. `python generate.py --check` exits non-zero if a file differs. |
| `stores/*.bin` | Synthetic manifest-store bytes (`empty.bin`: a file without a manifest store). |
| `packages/*.json` | `onetime.proof-package/2` proof packages: valid ones, tampered ones, malformed and unsupported ones. |
| `recordings/*.json` | Recorded mirror-node answers (URL to `{"status", "body"}` or `{"error"}`), replayed by `onetime_verifier.n1p.hedera.RecordedTransport`. No vector touches the network. |
| `trust/*-TEST-ONLY.json` | Synthetic `n1p` trust sections (the format is documented in `src/onetime_verifier/n1p/trust.py`). |
| `anchors.json` | The synthetic anchor messages, hex, with their decoded fields. |
| `tree.json` | The synthetic tree: salts, stores, commitments, leaf hashes, roots and seals. |
| `kat/public-proof-vectors.json` | Known answers copied from OneTime's own N1-P implementation (only the package's topic id replaced by a synthetic one, and its SHA-256 recomputed): commitments, roots, audit paths, sealed heads and one serialized package, from an independent hashlib-only implementation. |
| `kat/hedera-running-hash-testnet.json` | Four synthetic anchor `/1` messages on a synthetic Testnet topic (`0.0.7000003`), with running hashes from two independent implementations of Hedera's running hash version 3; the from-the-specification one first reproduced real public Testnet running hashes byte for byte. The verifier recomputes them byte for byte. |

## The synthetic world

- Environment `test`, Hedera `testnet`, topic `0.0.7000001` (`0.0.7000002` is the untrusted
  topic), mirror nodes `https://mirror-a.n1p.test` and `https://mirror-b.n1p.test` (the `.test`
  top-level domain never resolves).
- Submit keys are `SHA-256("TEST ONLY - NOT ONETIME n1p submit key <X>")` hex strings: they are
  not public keys and nothing is signed with them. The verifier only compares them with the
  topic record.
- Topic messages 1 to 7: `/1`; `/2` sealing a tree of 5; `/3` sealing a tree of 7; `/3` without
  a sealed head; `/2` of another environment; a message that is not an anchor; an anchor version
  this verifier does not know.
- Each message carries a correct Hedera running hash (version 3), so the reader's link check
  passes unless a vector breaks it.
- `now` is `2026-12-12T12:00:00Z` unless a vector says otherwise.

## The six checks

`n1p.package`, `n1p.commitment`, `n1p.inclusion`, `n1p.anchor`, `n1p.topic_key`,
`n1p.evidence_time`. Statuses are `PASS`, `FAIL`, `INDETERMINATE`, `NOT_CHECKED`,
`NOT_AVAILABLE` and `UNSUPPORTED`. `evidence_time` is only established online, with trust
material, when every other check passes.

## Vectors

Valid: `valid-v2`, `valid-v3`, `valid-quorum-1-partial-outage`, `valid-rotated-history`,
`claim-within-skew`.

No network, no trust: `offline`, `offline-bad-path-shape` (the only offline failure: the audit
path has the wrong length for the stated position), `no-trust`, `no-trust-offline`.

The file and the package: `empty-store` (`NOT_AVAILABLE`), `wrong-salt`, `other-file`,
`wrong-index`, `bad-path`, `tampered-size` (all `n1p.inclusion.sealed_head_mismatch`),
`bad-path-shape`, `tampered-size-shape` (`n1p.inclusion.path_shape`), `wrong-environment`,
`wrong-topic`, `wrong-network`, eight `malformed-*` packages (`n1p.package.malformed`) and two
`unsupported-*` ones.

The anchor: `position-mismatch`, `anchor-v1`, `anchor-v3-no-public`, `anchor-other-environment`,
`anchor-not-an-anchor`, `anchor-missing` (all `FAIL`), `anchor-unknown-version` and
`anchor-format-not-accepted` (`UNSUPPORTED`).

Mirror trouble, never a failure: `mirror-outage`, `mirror-outage-503`, `mirror-partial-outage`,
`mirror-not-json`, `previous-message-missing` (`mirror_unavailable`), `mirror-disagreement`
(`mirrors_disagree`), `running-hash-broken` (`running_hash_broken`), `topic-record-outage`,
`topic-record-missing`, `topic-record-disagreement`. All are `INDETERMINATE` and retryable.

The topic's submit key: `unpinned-submit-key`, `no-submit-key`, `rotated-key-outside-period`
(`FAIL`); `topic-changed-after-trust`, `rotated-wrong-start`, `history-too-short`
(`INDETERMINATE`, not retryable: newer trust material is needed).

Time: `anchor-in-future`, `claim-after-anchor` (`FAIL`; 5 minutes of clock skew are allowed).

## What the mirror check means

Agreement between mirror nodes, and a running hash that links to the previous message, are
third-party corroboration that the served chain is internally consistent. Neither is a
cryptographic proof from the Hedera network: this verifier does not check Hedera state proofs.
A mirror outage or disagreement is never reported as a failed file.

## Running them

```
PYTHONPATH=src python -m pytest tests/interoperability/test_n1p_vectors.py
PYTHONPATH=src python test-vectors/n1p/generate.py --check
```
