"""Regenerate the synthetic N1-P test vectors in this folder, byte for byte.

    PYTHONPATH=src python test-vectors/n1p/generate.py [--check]

Everything here is TEST ONLY - NOT ONETIME: a synthetic environment ``test``, a synthetic
Testnet topic ``0.0.7000001`` served by two fake mirror hosts under the reserved ``.test``
domain (never a real network), synthetic submit keys (random-looking hex that is nobody's
key), synthetic manifest stores and salts derived from fixed labels. No value comes from
OneTime's production or staging systems. ``--check`` compares instead of writing.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from onetime_verifier.n1p import anchor as anchors
from onetime_verifier.n1p.commitment import PUBLIC_TREE_ID, commitment, seal_digest
from onetime_verifier.n1p.hedera import GENESIS_RUNNING_HASH, MirrorMessage, running_hash_v3
from onetime_verifier.n1p.merkle import inclusion_proof, leaf_hash, merkle_root
from onetime_verifier.n1p.package import AnchorPosition, ProofPackage, salt_text

HERE = Path(__file__).resolve().parent
ENV = "test"
NETWORK = "testnet"
TOPIC = "0.0.7000001"
OTHER_TOPIC = "0.0.7000002"
PAYER = "0.0.7000000"
MIRRORS = ("https://mirror-a.n1p.test", "https://mirror-b.n1p.test")
T0 = "1796000000.000000000"           # the synthetic topic's creation
STAMPS = {1: "1797000000.100000000", 2: "1797000900.200000000", 3: "1797001800.300000000",
          4: "1797002700.400000000", 5: "1797003600.500000000", 6: "1797004500.600000000",
          7: "1797005400.700000000"}
ROTATED_AFTER = "1797010000.000000000"   # a key update after every anchor
ROTATED_BEFORE = "1797000500.000000000"  # a key update between seq 1 and seq 2
PINNED_LATE = "1797001000.000000000"     # a trust period boundary after seq 2
NOW = "2026-12-12T12:00:00Z"
LABEL = "TEST ONLY - NOT ONETIME"


def _h(label: str) -> bytes:
    return hashlib.sha256(f"{LABEL} n1p {label}".encode()).digest()


KEY_A, KEY_B, KEY_C = (_h(f"submit key {x}").hex() for x in "ABC")
ADMIN = _h("admin key").hex()


def _digest(label: str) -> str:
    return "sha256:" + _h(label).hex()


def _instant(stamp: str) -> str:
    from onetime_verifier.n1p.verify import consensus_instant

    return consensus_instant(stamp).isoformat().replace("+00:00", "Z")


def _shift(stamp: str, seconds: int) -> str:
    """The instant ``seconds`` after the consensus time ``stamp`` (RFC 3339, UTC)."""
    from onetime_verifier.n1p.verify import consensus_instant

    moved = consensus_instant(stamp) + dt.timedelta(seconds=seconds)
    return moved.isoformat().replace("+00:00", "Z")


def _dump(value: Any) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode()


# -- the synthetic tree ---------------------------------------------------------------------

def tree() -> dict[str, Any]:
    stores = [f"{LABEL}: synthetic C2PA manifest store {i}".encode() + _h(f"store {i}") * (i + 1)
              for i in range(7)]
    salts = [_h(f"salt {i}") for i in range(7)]
    leaves = [commitment(environment=ENV, salt=s, store=b) for s, b in zip(salts, stores, strict=True)]
    hashes = [leaf_hash(c) for c in leaves]
    return {"stores": stores, "salts": salts, "leaves": leaves, "hashes": hashes,
            "roots": {n: merkle_root(hashes[:n]) for n in range(1, 8)}}


def anchor_fields(t: dict[str, Any]) -> dict[int, Any]:
    def base(seq: int, **extra: Any) -> dict[str, Any]:
        out = {"environment": ENV, "origin": anchors.ORIGIN,
               "checkpoint_digest": _digest(f"checkpoint {seq}"),
               "signed_checkpoint_digest": _digest(f"signed checkpoint {seq}"),
               "issued_at": f"2026-12-1{seq % 3}T00:0{seq}:00.000000Z"}
        if seq > 1:
            out["prev_checkpoint_digest"] = _digest(f"checkpoint {seq - 1}")
        out.update(extra)
        return out

    def public(seq: int, size: int, environment: str = ENV) -> dict[str, str]:
        return {"tree": PUBLIC_TREE_ID,
                "head": seal_digest(environment=environment,
                                    checkpoint_digest=_digest(f"checkpoint {seq}"), size=size,
                                    root=t["roots"][size]).hex()}

    return {
        1: base(1, format=anchors.ANCHOR_V1, tree_size=10),
        2: base(2, format=anchors.ANCHOR_V2, tree_size=24, public=public(2, 5)),
        3: base(3, format=anchors.ANCHOR_V3, public=public(3, 7)),
        4: base(4, format=anchors.ANCHOR_V3),
        5: base(5, format=anchors.ANCHOR_V2, tree_size=40, environment="other",
                public=public(5, 5, "other")),
        6: None,           # a message that is not an anchor
        7: None,           # an anchor version this verifier does not know
    }


def messages(t: dict[str, Any]) -> list[MirrorMessage]:
    fields = anchor_fields(t)
    out: list[MirrorMessage] = []
    previous = GENESIS_RUNNING_HASH
    for seq in range(1, 8):
        if seq == 6:
            body = f"{LABEL}: not an anchor".encode()
        elif seq == 7:
            from onetime_verifier import cbor

            body = cbor.encode({**fields[3], "format": "onetime.hedera.anchor/9"})
        else:
            body = anchors.encode_anchor(fields[seq])
        draft = MirrorMessage(TOPIC, seq, STAMPS[seq], body, b"", 3, PAYER)
        running = running_hash_v3(previous, draft)
        out.append(MirrorMessage(TOPIC, seq, STAMPS[seq], body, running, 3, PAYER))
        previous = running
    return out


# -- mirror recordings ----------------------------------------------------------------------

def message_json(m: MirrorMessage) -> dict[str, Any]:
    """A message as Hedera's mirror REST API returns it (/api/v1/topics/{id}/messages/{n})."""
    return {"chunk_info": None, "consensus_timestamp": m.consensus_timestamp,
            "message": base64.b64encode(m.message).decode(),
            "payer_account_id": m.payer_account_id,
            "running_hash": base64.b64encode(m.running_hash).decode(),
            "running_hash_version": m.running_hash_version,
            "sequence_number": m.sequence_number, "topic_id": m.topic_id}


def topic_json(*, key: str | None = KEY_A, since: str = T0) -> dict[str, Any]:
    """A topic as the mirror REST API returns it (/api/v1/topics/{id})."""
    return {"admin_key": {"_type": "ED25519", "key": ADMIN}, "auto_renew_account": PAYER,
            "auto_renew_period": 7776000, "created_timestamp": T0, "deleted": False,
            "memo": f"{LABEL} synthetic N1-P topic",
            "submit_key": {"_type": "ED25519", "key": key} if key else None,
            "timestamp": {"from": since, "to": None}, "topic_id": TOPIC}


def _body(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def recordings(t: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    served = messages(t)

    def base(topic: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for mirror in MIRRORS:
            for m in served:
                out[f"{mirror}/api/v1/topics/{TOPIC}/messages/{m.sequence_number}"] = {
                    "status": 200, "body": _body(message_json(m))}
            out[f"{mirror}/api/v1/topics/{TOPIC}"] = {
                "status": 200, "body": _body(topic if topic is not None else topic_json())}
            # no message at sequence 99: the mirror's "not found" (an empty JSON object)
            out[f"{mirror}/api/v1/topics/{TOPIC}/messages/99"] = {
                "status": 404, "body": _body({"_status": {"messages": [
                    {"message": "Not found"}]}})}
        return out

    def only(mirror: str, rec: dict[str, dict[str, Any]], what: dict[str, Any]
             ) -> dict[str, dict[str, Any]]:
        return {u: (dict(what) if u.startswith(mirror) else v) for u, v in rec.items()}

    sets: dict[str, dict[str, dict[str, Any]]] = {"base": base()}
    sets["outage"] = {u: {"error": "connection refused"} for u in sets["base"]}
    sets["outage-503"] = {u: {"status": 503, "body": ""} for u in sets["base"]}
    sets["partial-outage"] = only(MIRRORS[1], sets["base"], {"error": "timed out"})
    sets["mirror-b-not-json"] = only(MIRRORS[1], sets["base"],
                                     {"status": 200, "body": "<html>maintenance</html>"})
    # mirror b serves other bytes for message 2 (with a running hash that links, so only the
    # comparison between mirrors catches it)
    forged = copy.deepcopy(sets["base"])
    m1, m2 = served[0], served[1]
    altered_body = m2.message[:-1] + bytes([m2.message[-1] ^ 1])
    altered = MirrorMessage(TOPIC, 2, m2.consensus_timestamp, altered_body,
                            running_hash_v3(m1.running_hash, MirrorMessage(
                                TOPIC, 2, m2.consensus_timestamp, altered_body, b"", 3, PAYER)),
                            3, PAYER)
    forged[f"{MIRRORS[1]}/api/v1/topics/{TOPIC}/messages/2"] = {
        "status": 200, "body": _body(message_json(altered))}
    sets["disagreement"] = forged
    # both mirrors serve the altered message 2 with the ORIGINAL running hash: the chain breaks
    broken = copy.deepcopy(sets["base"])
    rewritten = MirrorMessage(TOPIC, 2, m2.consensus_timestamp, altered_body, m2.running_hash,
                              3, PAYER)
    for mirror in MIRRORS:
        broken[f"{mirror}/api/v1/topics/{TOPIC}/messages/2"] = {
            "status": 200, "body": _body(message_json(rewritten))}
    sets["running-hash-broken"] = broken
    # the previous message (1) is not served: the link cannot be checked
    gap = copy.deepcopy(sets["base"])
    for mirror in MIRRORS:
        gap[f"{mirror}/api/v1/topics/{TOPIC}/messages/1"] = {"status": 404, "body": ""}
    sets["previous-missing"] = gap
    topic_down = copy.deepcopy(sets["base"])
    for mirror in MIRRORS:
        topic_down[f"{mirror}/api/v1/topics/{TOPIC}"] = {"status": 503, "body": ""}
    sets["topic-record-outage"] = topic_down
    topic_gone = copy.deepcopy(sets["base"])
    for mirror in MIRRORS:
        topic_gone[f"{mirror}/api/v1/topics/{TOPIC}"] = {"status": 404, "body": ""}
    sets["topic-record-missing"] = topic_gone
    split = copy.deepcopy(sets["base"])
    split[f"{MIRRORS[1]}/api/v1/topics/{TOPIC}"] = {
        "status": 200, "body": _body(topic_json(key=KEY_B))}
    sets["topic-record-disagreement"] = split
    sets["rotated-after-anchors"] = base(topic_json(key=KEY_B, since=ROTATED_AFTER))
    sets["rotated-before-anchor"] = base(topic_json(key=KEY_B, since=ROTATED_BEFORE))
    sets["no-submit-key"] = base(topic_json(key=None))
    return sets


# -- trust ----------------------------------------------------------------------------------

def period(key: str, start: str, until: str | None = None) -> dict[str, Any]:
    return {"key_type": "ED25519", "key": key, "from": start, "until": until}


def trust(periods: list[dict[str, Any]] | None = None, *, formats: list[str] | None = None,
          quorum: int = 2) -> dict[str, Any]:
    return {"environment": ENV, "network": NETWORK, "tree": PUBLIC_TREE_ID,
            "anchor_formats": formats or [anchors.ANCHOR_V2, anchors.ANCHOR_V3],
            "topics": [{"topic_id": TOPIC, "submit_keys": periods or [period(KEY_A, T0)],
                        "note": f"{LABEL}: synthetic topic"}],
            "mirrors": [{"base_url": MIRRORS[0], "operator": f"{LABEL} mirror A"},
                        {"base_url": MIRRORS[1], "operator": f"{LABEL} mirror B"}],
            "quorum": quorum,
            "note": f"{LABEL}. Synthetic N1-P trust for test vectors only; never trust it."}


def trusts() -> dict[str, Any]:
    return {
        "base": trust(),
        "only-v2": trust(formats=[anchors.ANCHOR_V2]),
        "quorum-1": trust(quorum=1),
        "unpinned-key": trust([period(KEY_C, T0)]),
        "rotated": trust([period(KEY_A, T0, ROTATED_AFTER), period(KEY_B, ROTATED_AFTER)]),
        "rotated-wrong-start": trust([period(KEY_A, T0, "1797010000.000000001"),
                                      period(KEY_B, "1797010000.000000001")]),
        "pinned-late": trust([period(KEY_A, T0, PINNED_LATE), period(KEY_B, PINNED_LATE)]),
        "history-too-short": trust([period(KEY_B, ROTATED_AFTER)]),
    }


# -- packages -------------------------------------------------------------------------------

def package(t: dict[str, Any], index: int, size: int, seq: int, **change: Any) -> ProofPackage:
    proof = ProofPackage(ENV, t["salts"][index], index, size,
                         tuple(inclusion_proof(index, t["hashes"][:size])),
                         AnchorPosition(NETWORK, TOPIC, seq, STAMPS[seq]))
    for name, value in change.items():
        if name in ("network", "topic_id", "sequence_number", "consensus_timestamp"):
            proof = ProofPackage(proof.environment, proof.salt, proof.leaf_index,
                                 proof.tree_size, proof.audit_path,
                                 AnchorPosition(**{**proof.anchor.__dict__, name: value}))
        else:
            proof = ProofPackage(**{**proof.__dict__, name: value})
    return proof


def packages(t: dict[str, Any]) -> dict[str, bytes]:
    good = package(t, 2, 5, 2)
    flipped = bytearray(good.salt)
    flipped[0] ^= 1
    path = list(good.audit_path)
    path[1] = bytes([path[1][0] ^ 1]) + path[1][1:]
    out = {
        "v2-leaf2": good.serialize(),
        "v3-leaf6": package(t, 6, 7, 3).serialize(),
        "wrong-salt": package(t, 2, 5, 2, salt=bytes(flipped)).serialize(),
        "wrong-index": package(t, 2, 5, 2, leaf_index=3).serialize(),
        "bad-path": package(t, 2, 5, 2, audit_path=tuple(path)).serialize(),
        "bad-path-shape": package(t, 2, 5, 2, audit_path=good.audit_path[:-1]).serialize(),
        "tampered-size": package(t, 2, 5, 2, tree_size=6).serialize(),
        "tampered-size-shape": package(t, 2, 5, 2, tree_size=4).serialize(),
        "wrong-environment": package(t, 2, 5, 2, environment="staging").serialize(),
        "wrong-topic": package(t, 2, 5, 2, topic_id=OTHER_TOPIC).serialize(),
        "wrong-network": package(t, 2, 5, 2, network="mainnet").serialize(),
        "position-mismatch": package(t, 2, 5, 2,
                                     consensus_timestamp="1797000900.200000001").serialize(),
        "anchor-v1": package(t, 2, 5, 1).serialize(),
        "anchor-v3-no-public": package(t, 2, 5, 4).serialize(),
        "anchor-other-environment": package(t, 2, 5, 5).serialize(),
        "anchor-not-an-anchor": package(t, 2, 5, 6).serialize(),
        "anchor-unknown-version": package(t, 2, 5, 7).serialize(),
        "anchor-missing": package(t, 2, 5, 2, sequence_number=99).serialize(),
    }
    doc = json.loads(good.serialize())
    text = good.serialize().decode()

    def variant(mutate: Any) -> bytes:
        d = copy.deepcopy(doc)
        mutate(d)
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()

    salt = doc["commitment"]["salt"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(salt[-1])
    out.update({
        "malformed-extra-field": variant(lambda d: d.update(asset_id="ast_TESTONLY")),
        "malformed-salt-padded": variant(lambda d: d["commitment"].update(salt=salt + "=")),
        "malformed-salt-noncanonical": variant(lambda d: d["commitment"].update(
            salt=salt[:-1] + alphabet[last ^ 1])),
        "malformed-salt-base64": variant(lambda d: d["commitment"].update(
            salt=base64.b64encode(good.salt).decode())),
        "malformed-float-size": text.replace('"tree_size":5', '"tree_size":5.0').encode(),
        "malformed-index-range": variant(lambda d: d["commitment"].update(leaf_index=5)),
        "malformed-duplicate-key": text.replace('{"anchor"', '{"format":"x","anchor"').encode(),
        "malformed-not-json": b"\xef\xbb\xbf" + good.serialize(),
        "unsupported-version": variant(lambda d: d.update(format="onetime.proof-package/3")),
        "unsupported-historical-evidence": json.dumps(
            {"format": "onetime.historical-evidence/1", "environment": ENV}).encode(),
    })
    return out


# -- the vectors and their expected results -------------------------------------------------

P, F, NC, U, IND, NA = "PASS", "FAIL", "NOT_CHECKED", "UNSUPPORTED", "INDETERMINATE", \
    "NOT_AVAILABLE"
IDS = ("n1p.package", "n1p.commitment", "n1p.inclusion", "n1p.anchor", "n1p.topic_key",
       "n1p.evidence_time")


def vector(name: str, what: str, statuses: tuple[str, ...], *, package: str = "v2-leaf2",
           store: str = "store-2", trust: str | None = "base", online: bool = True,
           recordings: str = "base", now: str = NOW, claimed: str | None = None,
           codes: dict[str, str] | None = None, evidence_time: str | None = None,
           established_by: str | None = None) -> dict[str, Any]:
    if statuses[1] == P and statuses[2] != P:
        # A computed commitment is confirmed only by n1p.inclusion.
        statuses = (statuses[0], NC, *statuses[2:])
    return {"name": name, "description": what,
            "input": {"package": f"packages/{package}.json", "store": f"stores/{store}.bin",
                      "trust": None if trust is None else f"trust/{trust}-TEST-ONLY.json",
                      "online": online,
                      "recordings": f"recordings/{recordings}.json" if online else None,
                      "now": now, "claimed_signing_time": claimed},
            "expected": {"checks": dict(zip(IDS, statuses, strict=True)), "codes": codes or {},
                         "evidence_time": evidence_time, "key_established_by": established_by}}


def vectors() -> list[dict[str, Any]]:
    t2, t3 = _instant(STAMPS[2]), _instant(STAMPS[3])
    ok = (P, P, P, P, P, P)
    return [
        vector("valid-v2", "leaf 2 of 5 under anchor /2; topic key established by Hedera", ok,
               evidence_time=t2, established_by="hedera"),
        vector("valid-v3", "leaf 6 of 7 under anchor /3", ok, package="v3-leaf6",
               store="store-6", evidence_time=t3, established_by="hedera"),
        vector("valid-quorum-1-partial-outage", "quorum 1 of 2, one mirror down", ok,
               trust="quorum-1", recordings="partial-outage", evidence_time=t2,
               established_by="hedera"),
        vector("valid-rotated-history", "the key was rotated after the anchor; the trust pins "
               "both periods", ok, trust="rotated", recordings="rotated-after-anchors",
               evidence_time=t2, established_by="trust"),
        vector("offline", "offline: package, commitment and path shape only",
               (P, P, NC, NC, NC, NC), online=False,
               codes={"n1p.inclusion": "n1p.inclusion.offline", "n1p.anchor": "n1p.offline"}),
        vector("offline-bad-path-shape", "offline, audit path of the wrong length",
               (P, P, F, NC, NC, NC), package="bad-path-shape", online=False,
               codes={"n1p.inclusion": "n1p.inclusion.path_shape"}),
        vector("no-trust", "no N1-P trust material (production in v0.1)",
               (P, P, U, U, U, U), trust=None,
               codes={"n1p.anchor": "n1p.not_deployed"}),
        vector("no-trust-offline", "no N1-P trust material, offline", (P, P, U, U, U, U),
               trust=None, online=False, codes={"n1p.inclusion": "n1p.not_deployed"}),
        vector("empty-store", "the file has no manifest store", (P, NA, NC, NC, NC, NC),
               store="empty", codes={"n1p.commitment": "n1p.commitment.no_manifest_store"}),
        vector("wrong-salt", "one bit of the salt changed", (P, P, F, P, NC, NC),
               package="wrong-salt",
               codes={"n1p.inclusion": "n1p.inclusion.sealed_head_mismatch"}),
        vector("other-file", "another capture's manifest store with this package",
               (P, P, F, P, NC, NC), store="store-3",
               codes={"n1p.inclusion": "n1p.inclusion.sealed_head_mismatch"}),
        vector("wrong-index", "leaf index 3 instead of 2", (P, P, F, P, NC, NC),
               package="wrong-index",
               codes={"n1p.inclusion": "n1p.inclusion.sealed_head_mismatch"}),
        vector("bad-path", "one audit-path hash changed", (P, P, F, P, NC, NC),
               package="bad-path",
               codes={"n1p.inclusion": "n1p.inclusion.sealed_head_mismatch"}),
        vector("bad-path-shape", "audit path one hash short", (P, P, F, NC, NC, NC),
               package="bad-path-shape", codes={"n1p.inclusion": "n1p.inclusion.path_shape"}),
        vector("tampered-size", "tree size 6 instead of 5 (path still the right length)",
               (P, P, F, P, NC, NC), package="tampered-size",
               codes={"n1p.inclusion": "n1p.inclusion.sealed_head_mismatch"}),
        vector("tampered-size-shape", "tree size 4 instead of 5 (path the wrong length)",
               (P, P, F, NC, NC, NC), package="tampered-size-shape",
               codes={"n1p.inclusion": "n1p.inclusion.path_shape"}),
        vector("wrong-environment", "the package names another environment",
               (F, NC, NC, NC, NC, NC), package="wrong-environment",
               codes={"n1p.package": "n1p.package.environment_mismatch"}),
        vector("wrong-topic", "the package names an untrusted topic", (F, NC, NC, NC, NC, NC),
               package="wrong-topic", codes={"n1p.package": "n1p.package.topic_not_trusted"}),
        vector("wrong-network", "the package names mainnet", (F, NC, NC, NC, NC, NC),
               package="wrong-network",
               codes={"n1p.package": "n1p.package.topic_not_trusted"}),
        vector("position-mismatch", "the package states another consensus timestamp",
               (P, P, NC, F, NC, NC), package="position-mismatch",
               codes={"n1p.anchor": "n1p.anchor.position_mismatch"}),
        vector("anchor-v1", "the package points at an anchor /1 (no sealed head)",
               (P, P, NC, F, NC, NC), package="anchor-v1",
               codes={"n1p.anchor": "n1p.anchor.no_public_head"}),
        vector("anchor-v3-no-public", "anchor /3 without a sealed head", (P, P, NC, F, NC, NC),
               package="anchor-v3-no-public", codes={"n1p.anchor": "n1p.anchor.no_public_head"}),
        vector("anchor-other-environment", "an anchor of another environment on the topic",
               (P, P, NC, F, NC, NC), package="anchor-other-environment",
               codes={"n1p.anchor": "n1p.anchor.environment_mismatch"}),
        vector("anchor-not-an-anchor", "the message is not an anchor", (P, P, NC, F, NC, NC),
               package="anchor-not-an-anchor", codes={"n1p.anchor": "n1p.anchor.not_an_anchor"}),
        vector("anchor-unknown-version", "an anchor version this verifier does not know",
               (P, P, NC, U, NC, NC), package="anchor-unknown-version",
               codes={"n1p.anchor": "n1p.anchor.unsupported_format"}),
        vector("anchor-format-not-accepted", "the trust accepts /2 only; the anchor is /3",
               (P, P, NC, U, NC, NC), package="v3-leaf6", store="store-6", trust="only-v2",
               codes={"n1p.anchor": "n1p.anchor.format_not_accepted"}),
        vector("anchor-missing", "no message at the package's position", (P, P, NC, F, NC, NC),
               package="anchor-missing", codes={"n1p.anchor": "n1p.anchor.missing"}),
        vector("mirror-outage", "no mirror reachable", (P, P, NC, IND, NC, NC),
               recordings="outage", codes={"n1p.anchor": "n1p.anchor.mirror_unavailable"}),
        vector("mirror-outage-503", "every mirror answers 503", (P, P, NC, IND, NC, NC),
               recordings="outage-503", codes={"n1p.anchor": "n1p.anchor.mirror_unavailable"}),
        vector("mirror-partial-outage", "quorum 2 of 2, one mirror down", (P, P, NC, IND, NC, NC),
               recordings="partial-outage",
               codes={"n1p.anchor": "n1p.anchor.mirror_unavailable"}),
        vector("mirror-not-json", "one mirror answers HTML; quorum 2 of 2",
               (P, P, NC, IND, NC, NC), recordings="mirror-b-not-json",
               codes={"n1p.anchor": "n1p.anchor.mirror_unavailable"}),
        vector("mirror-disagreement", "the mirrors serve different message bytes",
               (P, P, NC, IND, NC, NC), recordings="disagreement",
               codes={"n1p.anchor": "n1p.anchor.mirrors_disagree"}),
        vector("running-hash-broken", "both mirrors serve a rewritten message whose running "
               "hash no longer links", (P, P, NC, IND, NC, NC), recordings="running-hash-broken",
               codes={"n1p.anchor": "n1p.anchor.running_hash_broken"}),
        vector("previous-message-missing", "the previous message is not served",
               (P, P, NC, IND, NC, NC), recordings="previous-missing",
               codes={"n1p.anchor": "n1p.anchor.mirror_unavailable"}),
        vector("topic-record-outage", "the topic record cannot be read", (P, P, P, P, IND, NC),
               recordings="topic-record-outage",
               codes={"n1p.topic_key": "n1p.topic_key.mirror_unavailable"}),
        vector("topic-record-missing", "the mirrors do not know the topic record",
               (P, P, P, P, IND, NC), recordings="topic-record-missing",
               codes={"n1p.topic_key": "n1p.topic_key.record_missing"}),
        vector("topic-record-disagreement", "the mirrors report different submit keys",
               (P, P, P, P, IND, NC), recordings="topic-record-disagreement",
               codes={"n1p.topic_key": "n1p.topic_key.mirrors_disagree"}),
        vector("unpinned-submit-key", "Hedera shows a key the trust does not pin",
               (P, P, P, P, F, NC), trust="unpinned-key",
               codes={"n1p.topic_key": "n1p.topic_key.not_pinned"}),
        vector("no-submit-key", "the topic has no submit key", (P, P, P, P, F, NC),
               recordings="no-submit-key", codes={"n1p.topic_key": "n1p.topic_key.no_submit_key"}),
        vector("rotated-key-outside-period", "Hedera shows key B in force since before the "
               "anchor; the trust pins key A for the anchor's time", (P, P, P, P, F, NC),
               trust="pinned-late", recordings="rotated-before-anchor",
               codes={"n1p.topic_key": "n1p.topic_key.not_pinned"}),
        vector("topic-changed-after-trust", "the key was rotated after the anchor; the trust "
               "knows only the old key", (P, P, P, P, IND, NC), recordings="rotated-after-anchors",
               codes={"n1p.topic_key": "n1p.topic_key.changed_after_trust"}),
        vector("rotated-wrong-start", "the trust's new period starts 1 ns after the update",
               (P, P, P, P, IND, NC), trust="rotated-wrong-start",
               recordings="rotated-after-anchors",
               codes={"n1p.topic_key": "n1p.topic_key.changed_after_trust"}),
        vector("history-too-short", "the trust's history does not reach back to the anchor",
               (P, P, P, P, IND, NC), trust="history-too-short",
               recordings="rotated-after-anchors",
               codes={"n1p.topic_key": "n1p.topic_key.unknown_at_anchor"}),
        vector("anchor-in-future", "the verifier's clock is an hour before the anchor",
               (P, P, P, P, P, F), now=_shift(STAMPS[2], -3600),
               codes={"n1p.evidence_time": "n1p.evidence_time.anchor_in_future"},
               established_by="hedera"),
        vector("claim-after-anchor", "the manifest claims a signing time 10 minutes after the "
               "anchor", (P, P, P, P, P, F), claimed=_shift(STAMPS[2], 600),
               codes={"n1p.evidence_time": "n1p.evidence_time.claim_after_anchor"},
               established_by="hedera"),
        vector("claim-within-skew", "the claimed signing time is 4 minutes after the anchor",
               ok, claimed=_shift(STAMPS[2], 240), evidence_time=t2, established_by="hedera"),
    ] + [
        vector(name, f"malformed package: {name}", (F, NC, NC, NC, NC, NC), package=name,
               codes={"n1p.package": "n1p.package.malformed"})
        for name in ("malformed-extra-field", "malformed-salt-padded",
                     "malformed-salt-noncanonical", "malformed-salt-base64",
                     "malformed-float-size", "malformed-index-range", "malformed-duplicate-key",
                     "malformed-not-json")
    ] + [
        vector(name, f"unsupported package: {name}", (U, NC, NC, NC, NC, NC), package=name,
               codes={"n1p.package": "n1p.package.unsupported_format"})
        for name in ("unsupported-version", "unsupported-historical-evidence")
    ]


# -- the files ------------------------------------------------------------------------------

def files() -> dict[str, bytes]:
    t = tree()
    out: dict[str, bytes] = {}
    for i in (2, 3, 6):
        out[f"stores/store-{i}.bin"] = t["stores"][i]
    out["stores/empty.bin"] = b""
    for name, data in packages(t).items():
        out[f"packages/{name}.json"] = data
    for name, rec in recordings(t).items():
        out[f"recordings/{name}.json"] = _dump(rec)
    for name, value in trusts().items():
        out[f"trust/{name}-TEST-ONLY.json"] = _dump(value)
    fields = anchor_fields(t)
    out["anchors.json"] = _dump({
        "note": f"{LABEL}. The synthetic topic's messages, in order, as served by the fake "
                "mirrors: the anchor fields, the canonical CBOR (hex) and the running hash "
                "(hex) after each message.",
        "topic_id": TOPIC, "payer_account_id": PAYER, "topic_created": T0,
        "messages": [{"sequence_number": m.sequence_number,
                      "consensus_timestamp": m.consensus_timestamp,
                      "fields": fields.get(m.sequence_number),
                      "message_hex": m.message.hex(), "running_hash_hex": m.running_hash.hex()}
                     for m in messages(t)]})
    out["tree.json"] = _dump({
        "note": f"{LABEL}. Seven synthetic captures of environment '{ENV}': salt, manifest "
                "store, commitment, leaf hash; and the tree's root for every size.",
        "environment": ENV,
        "leaves": [{"index": i, "salt_hex": s.hex(), "salt": salt_text(s),
                    "store_hex": b.hex(), "commitment_hex": c.hex(),
                    "leaf_hash_hex": h.hex()}
                   for i, (s, b, c, h) in enumerate(zip(t["salts"], t["stores"], t["leaves"],
                                                        t["hashes"], strict=True))],
        "roots_hex": {str(n): r.hex() for n, r in t["roots"].items()}})
    out["expected.json"] = _dump({
        "format": "onetime.n1p-verifier-vectors/1",
        "note": f"{LABEL}. Expected status of each N1-P check per vector, for "
                "onetime_verifier.n1p.verify_n1p. Paths are relative to this folder.",
        "check_ids": list(IDS), "vectors": vectors()})
    return out


def main(argv: list[str]) -> int:
    check = "--check" in argv
    stale = []
    for name, data in sorted(files().items()):
        path = HERE / name
        if check:
            if not path.exists() or path.read_bytes() != data:
                stale.append(name)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if stale:
        print("stale:", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
