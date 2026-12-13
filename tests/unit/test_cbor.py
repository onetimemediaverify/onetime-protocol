from __future__ import annotations

import pytest

from onetime_verifier import cbor


@pytest.mark.parametrize("value", [0, 23, 24, 255, 256, 65535, 65536, 2**32, -1, -25, b"", b"ab",
                                   "", "é", [], [1, [2]], {}, {1: -49, 4: b"\x00" * 32},
                                   {"a": 1, "b": [True, False, None]}])
def test_round_trip(value: object) -> None:
    encoded = cbor.encode(value)
    assert cbor.is_canonical(encoded)
    assert cbor.decode(encoded) == value


def test_map_keys_sorted_by_encoded_bytes() -> None:
    # RFC 8949 section 4.2.1: bytewise lexicographic order of the encoded keys.
    assert cbor.encode({4: b"", 1: -49}) == bytes.fromhex("a20138300440")
    assert cbor.encode({"b": 0, "a": 0, "aa": 0}) == bytes.fromhex("a3616100616200626161" "00")


def test_refuses_non_shortest_integer() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(bytes.fromhex("1817"))  # 23 encoded in two bytes


def test_refuses_indefinite_length() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(bytes.fromhex("9fff"))


def test_refuses_duplicate_map_keys() -> None:
    with pytest.raises(cbor.CborError, match="duplicate"):
        cbor.decode(bytes.fromhex("a2010201 03".replace(" ", "")))


def test_refuses_trailing_bytes() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(bytes.fromhex("0000"))


def test_refuses_truncated_input() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(bytes.fromhex("43aabb"))


def test_refuses_excessive_depth() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(b"\x81" * (cbor.MAX_DEPTH + 2) + b"\x00")


def test_refuses_huge_declared_length() -> None:
    with pytest.raises(cbor.CborError):
        cbor.decode(bytes.fromhex("5bffffffffffffffff"))


def test_tags_only_when_allowed() -> None:
    tagged = bytes.fromhex("d24100")
    with pytest.raises(cbor.CborError):
        cbor.decode(tagged)
    assert isinstance(cbor.decode(tagged, allow_tags=True), cbor.Tag)
