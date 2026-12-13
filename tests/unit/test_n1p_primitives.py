"""N1-P byte formats: commitment, RFC 6962 tree, sealed head, package, anchors, running hash.

Known answers shared with OneTime's own N1-P implementation (values copied, not regenerated):
- ``test-vectors/n1p/kat/public-proof-vectors.json`` (synthetic; answers from an independent
  hashlib-only implementation of the specification);
- ``test-vectors/n1p/kat/hedera-running-hash-testnet.json`` (synthetic messages; running
  hashes also recomputed below by a from-the-specification implementation);
- the anchor /2 and /3 byte digests below (synthetic);
- the RFC 6962 reference roots below (the Certificate Transparency reference
  implementations' eight leaves).
Each answer is also recomputed here by a small from-the-specification implementation.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import itertools
import json
import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from onetime_verifier import cbor
from onetime_verifier.n1p import anchor as anchors
from onetime_verifier.n1p import commitment as cm
from onetime_verifier.n1p import hedera, merkle
from onetime_verifier.n1p import package as pk

KAT = Path(__file__).resolve().parents[2] / "test-vectors" / "n1p" / "kat"
PUBLIC = json.loads((KAT / "public-proof-vectors.json").read_text(encoding="utf-8"))
RUNNING = json.loads((KAT / "hedera-running-hash-testnet.json").read_text(encoding="utf-8"))


# -- an independent implementation, from the specification only ----------------------------

def frame(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def spec_commitment(environment: str, salt: bytes, store: bytes) -> bytes:
    return hashlib.sha256(frame(b"OneTime/N1-P/manifest-commitment/v1")
                          + frame(environment.encode("ascii")) + frame(salt)
                          + frame(hashlib.sha256(store).digest())).digest()


def spec_mth(data: list[bytes]) -> bytes:
    if len(data) == 1:
        return hashlib.sha256(b"\x00" + data[0]).digest()
    k = 1
    while k * 2 < len(data):
        k *= 2
    return hashlib.sha256(b"\x01" + spec_mth(data[:k]) + spec_mth(data[k:])).digest()


def spec_seal(environment: str, checkpoint_digest: str, size: int, root: bytes) -> bytes:
    return hashlib.sha256(frame(b"OneTime/N1-P/anchored-head/v1")
                          + frame(environment.encode("ascii"))
                          + frame(checkpoint_digest.encode("ascii"))
                          + frame(size.to_bytes(8, "big")) + frame(root)).digest()


# -- the commitment, the tree and the seal ----------------------------------------------------

def test_commitments_match_the_known_answers() -> None:
    for leaf, want in zip(PUBLIC["inputs"]["leaves"], PUBLIC["expected"]["commitments"]):
        args = (leaf["environment"], bytes.fromhex(leaf["salt"]), bytes.fromhex(leaf["store"]))
        assert cm.commitment(environment=args[0], salt=args[1], store=args[2]).hex() == want
        assert spec_commitment(*args).hex() == want
    for salt, text in zip(PUBLIC["inputs"]["leaves"], PUBLIC["expected"]["salt_text"]):
        assert pk.salt_text(bytes.fromhex(salt["salt"])) == text


def _commitments() -> list[bytes]:
    return [bytes.fromhex(c) for c in PUBLIC["expected"]["commitments"]]


def test_roots_paths_and_seals_match_the_known_answers() -> None:
    leaves = _commitments()
    hashes = [merkle.leaf_hash(c) for c in leaves]
    for n in PUBLIC["inputs"]["tree_sizes"]:
        assert merkle.merkle_root(hashes[:n]).hex() == PUBLIC["expected"]["roots"][str(n)]
        assert spec_mth(leaves[:n]).hex() == PUBLIC["expected"]["roots"][str(n)]
    for want in PUBLIC["expected"]["paths"]:
        m, n = want["leaf_index"], want["tree_size"]
        path = merkle.inclusion_proof(m, hashes[:n])
        assert [h.hex() for h in path] == want["audit_path"]
        assert merkle.root_from_inclusion(hashes[m], m, n, path) == \
            bytes.fromhex(PUBLIC["expected"]["roots"][str(n)])
    for spec, want in zip(PUBLIC["inputs"]["seals"], PUBLIC["expected"]["seals"]):
        root = merkle.merkle_root(hashes[:spec["size"]])
        assert cm.seal_digest(environment=spec["environment"],
                              checkpoint_digest=spec["checkpoint_digest"], size=spec["size"],
                              root=root).hex() == want
        assert spec_seal(spec["environment"], spec["checkpoint_digest"], spec["size"],
                         root).hex() == want


def test_the_package_matches_its_known_bytes_and_sealed_head() -> None:
    expected, inputs = PUBLIC["expected"]["package"], PUBLIC["inputs"]["package"]
    proof = pk.parse_package(expected["serialized"].encode())
    assert proof.serialize().decode() == expected["serialized"]
    assert hashlib.sha256(proof.serialize()).hexdigest() == expected["sha256"]
    leaf = PUBLIC["inputs"]["leaves"][inputs["leaf_index"]]
    c = cm.commitment(environment=proof.environment, salt=proof.salt,
                      store=bytes.fromhex(leaf["store"]))
    root = merkle.root_from_inclusion(merkle.leaf_hash(c), proof.leaf_index, proof.tree_size,
                                      proof.audit_path)
    assert root is not None
    assert cm.seal_digest(environment=proof.environment,
                          checkpoint_digest=inputs["checkpoint_digest"], size=proof.tree_size,
                          root=root).hex() == expected["sealed_head"]


CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657",
             "606162636465666768696a6b6c6d6e6f"]
CT_ROOTS = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]


def test_the_tree_is_rfc_6962() -> None:
    leaves = [bytes.fromhex(h) for h in CT_LEAVES]
    for n, want in enumerate(CT_ROOTS, start=1):
        hashes = [merkle.leaf_hash(x) for x in leaves[:n]]
        assert merkle.merkle_root(hashes).hex() == want
        for m in range(n):
            path = merkle.inclusion_proof(m, hashes)
            assert merkle.root_from_inclusion(hashes[m], m, n, path) == bytes.fromhex(want)
            if path:
                assert merkle.root_from_inclusion(hashes[m], m, n, path[:-1]) is None
                assert merkle.root_from_inclusion(hashes[m], m, n, [*path, path[0]]) is None


def test_root_from_inclusion_refuses_impossible_positions() -> None:
    h = merkle.leaf_hash(b"x")
    assert merkle.root_from_inclusion(h, 0, 0, []) is None
    assert merkle.root_from_inclusion(h, 1, 1, []) is None
    assert merkle.root_from_inclusion(h, -1, 2, [h]) is None
    assert merkle.root_from_inclusion(h, 0, 1, [h]) is None
    assert merkle.root_from_inclusion(h, 0, 2, [b"short"]) is None
    assert merkle.root_from_inclusion(b"short", 0, 1, []) is None


def test_any_one_changed_input_changes_the_seal() -> None:
    inputs = PUBLIC["inputs"]["package"]
    proof = pk.parse_package(PUBLIC["expected"]["package"]["serialized"].encode())
    store = bytes.fromhex(PUBLIC["inputs"]["leaves"][inputs["leaf_index"]]["store"])
    want = PUBLIC["expected"]["package"]["sealed_head"]

    def seal(environment: str, salt: bytes, store: bytes, index: int, size: int,
             digest: str) -> str | None:
        c = cm.commitment(environment=environment, salt=salt, store=store)
        root = merkle.root_from_inclusion(merkle.leaf_hash(c), index, size, proof.audit_path)
        if root is None:
            return None
        return cm.seal_digest(environment=environment, checkpoint_digest=digest, size=size,
                              root=root).hex()

    base = (proof.environment, proof.salt, store, proof.leaf_index, proof.tree_size,
            inputs["checkpoint_digest"])
    assert seal(*base) == want
    salt = bytearray(proof.salt)
    salt[-1] ^= 0x80
    for i, changed in ((0, "production"), (1, bytes(salt)), (2, store[:-1] + b"\x01"),
                       (3, proof.leaf_index + 1), (4, proof.tree_size + 1),
                       (5, "sha256:" + "cd" * 32)):
        args = list(base)
        args[i] = changed
        assert seal(*args) != want


@pytest.mark.parametrize("kwargs", [
    {"environment": "Staging", "salt": bytes(32), "store": b"x"},
    {"environment": "staging", "salt": bytes(31), "store": b"x"},
    {"environment": "staging", "salt": bytes(32), "store": b""},
    {"environment": "staging\n", "salt": bytes(32), "store": b"x"},
])
def test_commitment_refuses_bad_inputs(kwargs: dict) -> None:
    with pytest.raises(cm.CommitmentError):
        cm.commitment(**kwargs)


@pytest.mark.parametrize("kwargs", [
    {"checkpoint_digest": "sha256:" + "AB" * 32},
    {"checkpoint_digest": "sha256:" + "ab" * 32 + "\n"},
    {"size": 0}, {"size": True}, {"root": bytes(31)}, {"environment": "x" * 33},
])
def test_seal_refuses_bad_inputs(kwargs: dict) -> None:
    args = {"environment": "staging", "checkpoint_digest": "sha256:" + "ab" * 32, "size": 1,
            "root": bytes(32), **kwargs}
    with pytest.raises(cm.CommitmentError):
        cm.seal_digest(**args)


# -- the package ----------------------------------------------------------------------------

GOOD = PUBLIC["expected"]["package"]["serialized"]


def _set_salt(doc: dict[str, Any], *, salt: object) -> None:
    doc["commitment"]["salt"] = salt


def _set_format(doc: dict[str, Any], *, form: str) -> None:
    doc["format"] = form


def _variant(mutate: Callable[[Any], object]) -> bytes:
    doc = json.loads(GOOD)
    mutate(doc)
    return json.dumps(doc).encode()


def test_a_salt_has_exactly_one_written_form() -> None:
    text = json.loads(GOOD)["commitment"]["salt"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    value = alphabet.index(text[-1])
    bad = ["", text + "=", text[:-1], text + "A", " " + text[1:], text[:-1] + "=",
           "+" + text[1:], "/" + text[1:], text + "\n", base64.b64encode(bytes(32)).decode(),
           text[:-1] + alphabet[value ^ 1], text[:-1] + alphabet[value ^ 2], 12345, None]
    for salt in bad:
        with pytest.raises(pk.PackageError):
            pk.parse_package(_variant(functools.partial(_set_salt, salt=salt)))
    assert pk.parse_package(GOOD.encode()).salt == base64.urlsafe_b64decode(text + "=")


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(extra=1),
    lambda d: d.pop("environment"),
    lambda d: d.update(environment="Staging"),
    lambda d: d.update(environment="staging\n"),
    lambda d: d["commitment"].update(root="00" * 32),
    lambda d: d["commitment"].update(tree_size=0),
    lambda d: d["commitment"].update(tree_size=2**40 + 1),
    lambda d: d["commitment"].update(tree_size=True),
    lambda d: d["commitment"].update(leaf_index=5),
    lambda d: d["commitment"].update(leaf_index=-1),
    lambda d: d["commitment"].update(audit_path=["AB" * 32]),
    lambda d: d["commitment"].update(audit_path=["ab" * 32] * 65),
    lambda d: d["commitment"].update(audit_path="ab" * 32),
    lambda d: d["anchor"].update(network="previewnet"),
    lambda d: d["anchor"].update(topic_id="0.0.123\n"),
    lambda d: d["anchor"].update(topic_id="1.0.123"),
    lambda d: d["anchor"].update(consensus_timestamp="1797108600.12345678"),
    lambda d: d["anchor"].update(sequence_number=0),
    lambda d: d["anchor"].update(sequence_number=2**53 + 1),
    lambda d: d["anchor"].update(sequence_number=7.0),
    lambda d: d["anchor"].update(key="ab"),
])
def test_the_package_is_parsed_strictly(mutate: Callable[[Any], object]) -> None:
    with pytest.raises(pk.PackageError) as raised:
        pk.parse_package(_variant(mutate))
    assert not isinstance(raised.value, pk.PackageUnsupported)


@pytest.mark.parametrize("data", [
    GOOD.replace('{"anchor"', '{"environment":"staging","anchor"').encode(),
    b"\xef\xbb\xbf" + GOOD.encode(), GOOD.encode("utf-16"), b"[]", b"", b"{",
    GOOD.replace('"tree_size":5', '"tree_size":NaN').encode(),
    b"[" * 5000 + b"]" * 5000,
    (GOOD[:-1] + ',"pad":"' + "x" * 9000 + '"}').encode(),
])
def test_malformed_package_bytes_are_refused(data: bytes) -> None:
    with pytest.raises(pk.PackageError):
        pk.parse_package(data)


def test_whitespace_is_accepted_and_other_kinds_are_unsupported() -> None:
    pretty = json.dumps(json.loads(GOOD), indent=1).encode()
    assert pk.parse_package(pretty) == pk.parse_package(GOOD.encode())
    for form in ("onetime.proof-package/1", "onetime.proof-package/3",
                 "onetime.historical-evidence/1"):
        with pytest.raises(pk.PackageUnsupported):
            pk.parse_package(_variant(functools.partial(_set_format, form=form)))
    with pytest.raises(pk.PackageError):
        pk.parse_package(b"x" * (pk.MAX_SNIFF_BYTES + 1))


# -- anchors --------------------------------------------------------------------------------

def _d(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


_BASE = {"environment": "production", "origin": "onetime.integrity.v1",
         "checkpoint_digest": _d("cp"), "signed_checkpoint_digest": _d("scp"),
         "prev_checkpoint_digest": _d("prev"), "issued_at": "2026-12-12T16:30:23.945736Z"}
_PUBLIC = {"tree": cm.PUBLIC_TREE_ID, "head": hashlib.sha256(b"head").hexdigest()}
V3 = {**_BASE, "format": anchors.ANCHOR_V3}
V3_PUBLIC = {**V3, "public": _PUBLIC}
V2 = {**_BASE, "format": anchors.ANCHOR_V2, "tree_size": 18217, "public": _PUBLIC}
VECTOR_DIGESTS = {"v3": ("20aedd592b3212ead774afff016cdca316f1222aadf93977f3020cc5d25cfe24", 408),
                  "v3_public": ("5672ce86725350f2036a6ebf8b7c4348e5829063431b9ca21d08c7a60f52aa6f",
                                522),
                  "v2": ("600195d241a91704bea317cc7acaea46a728303e4ea5a07862e0eab5b9d225a9", 535)}


@pytest.mark.parametrize("name, fields", [("v3", V3), ("v3_public", V3_PUBLIC), ("v2", V2)])
def test_anchor_vectors_encode_to_fixed_bytes_and_decode_back(name: str, fields: dict) -> None:
    message = anchors.encode_anchor(fields)
    digest, length = VECTOR_DIGESTS[name]
    assert hashlib.sha256(message).hexdigest() == digest and len(message) == length
    decoded = anchors.decode_anchor(message)
    assert decoded.fields == fields
    assert decoded.has_public == ("public" in fields)
    assert decoded.tree_size == fields.get("tree_size")


@pytest.mark.parametrize("bad", [
    {**V3, "tree_size": 18217},
    {**_BASE, "format": anchors.ANCHOR_V1},
    {**_BASE, "format": anchors.ANCHOR_V2, "tree_size": 1},
    {**_BASE, "format": anchors.ANCHOR_V1, "tree_size": 1, "public": _PUBLIC},
    {**V3, "public": {**_PUBLIC, "tree": "another"}},
    {**V3, "public": {**_PUBLIC, "head": _PUBLIC["head"].upper()}},
    {**V3, "public": {**_PUBLIC, "size": 3}},
    {**V3, "public": {"tree": cm.PUBLIC_TREE_ID, "size": 9, "root": "ab" * 32}},
    {**V3, "extra": 1},
    {**V3, "origin": "elsewhere"},
    {**V3, "issued_at": "yesterday"},
    {**V3, "checkpoint_digest": "sha256:" + "AB" * 32},
    {**V2, "tree_size": -1},
    {**V2, "tree_size": True},
])
def test_every_malformed_anchor_is_refused_both_ways(bad: dict) -> None:
    with pytest.raises(anchors.AnchorError):
        anchors.encode_anchor(bad)
    with pytest.raises(anchors.AnchorError) as raised:
        anchors.decode_anchor(cbor.encode(bad))
    assert not isinstance(raised.value, anchors.AnchorUnsupported)


def test_non_canonical_or_foreign_messages_are_refused() -> None:
    good = anchors.encode_anchor(V3_PUBLIC)
    for message in (b"", b"\xa0", good + b"\x00", b"\xff" * 2000, b"not cbor",
                    cbor.encode([1, 2]), cbor.encode({1: "x"})):
        with pytest.raises(anchors.AnchorError):
            anchors.decode_anchor(message)
    # the same map with its keys out of canonical order: not canonical
    pairs = sorted(((cbor.encode(k), cbor.encode(v)) for k, v in V3_PUBLIC.items()),
                   reverse=True)
    shuffled = cbor.head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    with pytest.raises(anchors.AnchorError, match="canonical"):
        anchors.decode_anchor(shuffled)
    with pytest.raises(anchors.AnchorUnsupported):
        anchors.decode_anchor(cbor.encode({**V3_PUBLIC, "format": "onetime.hedera.anchor/4"}))


# -- the running hash -----------------------------------------------------------------------

def _messages() -> list[hedera.MirrorMessage]:
    return [hedera.parse_message(m) for m in RUNNING["messages"]]


def spec_running_hash_v3(previous: bytes, raw: dict[str, Any]) -> bytes:
    """Hedera's running hash version 3, from the byte table in specification 16."""
    seconds, nanos = (int(x) for x in raw["consensus_timestamp"].split("."))
    ids = [int(x) for x in (*raw["payer_account_id"].split("."), *raw["topic_id"].split("."))]
    data = bytes.fromhex("aced0005757200025b42acf317f8060854e00200007870")
    data += struct.pack(">i", 48) + previous + bytes.fromhex("774c") + struct.pack(">q", 3)
    data += b"".join(struct.pack(">q", x) for x in ids)
    data += struct.pack(">qiq", seconds, nanos, raw["sequence_number"])
    data += bytes.fromhex("7571007e0000") + struct.pack(">i", 48)
    data += hashlib.sha384(base64.b64decode(raw["message"])).digest()
    return hashlib.sha384(data).digest()


def test_the_running_hash_is_recomputed_byte_for_byte() -> None:
    previous = hedera.GENESIS_RUNNING_HASH
    messages = _messages()
    for raw, message in zip(RUNNING["messages"], messages, strict=True):
        assert hedera.running_hash_v3(previous, message) == message.running_hash
        assert spec_running_hash_v3(previous, raw) == message.running_hash
        previous = message.running_hash
        assert anchors.decode_anchor(message.message).format == anchors.ANCHOR_V1
    assert hedera.running_hash_links(None, messages[0])
    assert all(hedera.running_hash_links(a, b) for a, b in itertools.pairwise(messages))


@pytest.mark.parametrize("change", ["message", "consensus_timestamp", "payer_account_id",
                                    "sequence_number", "running_hash", "running_hash_version"])
def test_any_change_breaks_the_link(change: str) -> None:
    import dataclasses

    first, second = _messages()[:2]
    altered: dict[str, Any] = {"message": second.message[:-1] + b"x",
               "consensus_timestamp": second.consensus_timestamp[:-1]
               + str((int(second.consensus_timestamp[-1]) + 1) % 10),
               "payer_account_id": "0.0.2", "sequence_number": 3,
               "running_hash": first.running_hash, "running_hash_version": 2}
    changed = dataclasses.replace(second, **{change: altered[change]})
    assert not hedera.running_hash_links(first, changed)
    assert not hedera.running_hash_links(None, second)


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(message="not base64!"),
    lambda m: m.update(running_hash=base64.b64encode(bytes(47)).decode()),
    lambda m: m.update(sequence_number="1"),
    lambda m: m.update(sequence_number=True),
    lambda m: m.update(consensus_timestamp="1796990000.11111111"),
    lambda m: m.update(topic_id="0.0.x"),
    lambda m: m.pop("payer_account_id"),
    lambda m: m.update(running_hash_version=None),
])
def test_a_malformed_mirror_message_is_refused(mutate: Callable[[Any], object]) -> None:
    raw = dict(RUNNING["messages"][0])
    mutate(raw)
    with pytest.raises(ValueError):
        hedera.parse_message(raw)
