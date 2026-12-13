"""The manifest-store reader refuses malformed and ambiguous structure."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from onetime_verifier import jumbf


def _box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(body), kind) + body


def _jumd(label: str) -> bytes:
    return _box(b"jumd", b"\x00" * 16 + b"\x03" + label.encode() + b"\x00")


def _super(label: str, *children: bytes) -> bytes:
    return _box(b"jumb", _jumd(label) + b"".join(children))


def _manifest(label: str, claims: int = 1) -> bytes:
    claim = _super("c2pa.claim.v2", _box(b"cbor", b"\xa0"))
    sig = _super("c2pa.signature", _box(b"cbor", b"\xd2\x84"))
    return _super(label, _super("c2pa.assertions"), *([claim] * claims), sig)


def test_reads_a_minimal_store() -> None:
    store = _super("c2pa", _manifest("urn:c2pa:a"), _manifest("urn:c2pa:b"))
    found = jumbf.manifests(store)
    assert [m.label for m in found] == ["urn:c2pa:a", "urn:c2pa:b"]
    assert jumbf.active_manifest(store).label == "urn:c2pa:b"


def test_active_manifest_must_match_the_validator() -> None:
    store = _super("c2pa", _manifest("urn:c2pa:a"))
    with pytest.raises(jumbf.JumbfError):
        jumbf.active_manifest(store, "urn:c2pa:other")


def test_refuses_two_claims() -> None:
    with pytest.raises(jumbf.JumbfError, match="exactly one claim"):
        jumbf.manifests(_super("c2pa", _manifest("urn:c2pa:a", claims=2)))


def test_refuses_box_length_out_of_bounds() -> None:
    store = bytearray(_super("c2pa", _manifest("urn:c2pa:a")))
    store[40:44] = struct.pack(">I", 0x7FFFFFFF)
    with pytest.raises(jumbf.JumbfError):
        jumbf.manifests(bytes(store))


def test_refuses_deep_nesting() -> None:
    inner = _box(b"cbor", b"")
    for depth in range(jumbf.MAX_DEPTH + 2):
        inner = _super(f"l{depth}", inner)
    with pytest.raises(jumbf.JumbfError):
        jumbf.manifests(_super("c2pa", inner))


def test_refuses_a_store_that_is_not_c2pa() -> None:
    with pytest.raises(jumbf.JumbfError):
        jumbf.manifests(_super("other", _manifest("urn:c2pa:a")))


def test_jpeg_without_app11_has_no_store(tmp_path: Path) -> None:
    path = tmp_path / "plain.jpg"
    path.write_bytes(b"\xff\xd8\xff\xe0\x00\x04ab\xff\xda\x00\x02\xff\xd9")
    with pytest.raises(jumbf.NoManifestStore):
        jumbf.store_from_file(path, "image/jpeg")


def test_jpeg_with_broken_segment_length(tmp_path: Path) -> None:
    path = tmp_path / "broken.jpg"
    path.write_bytes(b"\xff\xd8\xff\xeb\x00\x01")
    with pytest.raises(jumbf.JumbfError):
        jumbf.store_from_file(path, "image/jpeg")


def test_mp4_box_past_end_of_file(tmp_path: Path) -> None:
    path = tmp_path / "broken.mp4"
    path.write_bytes(struct.pack(">I4s", 24, b"ftyp") + b"isom" + b"\x00" * 4
                     + struct.pack(">I4s", 1000, b"mdat"))
    with pytest.raises(jumbf.JumbfError):
        jumbf.store_from_file(path, "video/mp4")


def test_app11_out_of_sequence() -> None:
    first = b"JP" + b"\x00\x01" + struct.pack(">I", 2) + b"\x00" * 16
    with pytest.raises(jumbf.JumbfError, match="sequence"):
        jumbf.store_from_app11([first])
