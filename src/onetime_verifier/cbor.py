"""CBOR: one deterministic encoder and one strict decoder.

Encoding is RFC 8949 section 4.2.1 *core deterministic encoding* for the types the OneTime
protocol builds: unsigned and negative integers, byte strings, text strings, arrays, maps
(keys sorted by their encoded bytes), ``null``, ``true`` and ``false``. Shortest-form heads
throughout, definite lengths only. No floats and no tags are ever encoded.

Decoding reads bytes that came out of a file someone else may have written, so it is a
security boundary and refuses rather than repairs:

- definite lengths only, shortest-form heads only (a non-shortest head is an alternative
  encoding of the same value, and two encodings of one value is how signatures get confused);
- no duplicate map keys;
- bounded nesting and bounded item counts;
- tags are returned as :class:`Tag` and accepted only where the caller allows them;
- floats are decoded (a C2PA claim generator may legitimately use them) but never encoded.
"""

from __future__ import annotations

import itertools
import struct
from dataclasses import dataclass
from typing import Any

MAX_DEPTH = 24
MAX_ITEMS = 65_536


class CborError(ValueError):
    """Malformed, non-canonical or out-of-bounds CBOR."""


@dataclass(frozen=True)
class Tag:
    number: int
    value: Any


# --------------------------------------------------------------------------------------
# Encoding
# --------------------------------------------------------------------------------------

def head(major: int, n: int) -> bytes:
    """The shortest CBOR head for major type ``major`` and argument ``n``."""
    if n < 0:
        raise CborError("negative length")
    if n < 24:
        return bytes([(major << 5) | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + n.to_bytes(width, "big")
    raise CborError("integer too large for CBOR")


def encode(value: Any) -> bytes:
    """Deterministic CBOR (RFC 8949 section 4.2.1) of a value built from the types above."""
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted(((encode(k), encode(v)) for k, v in value.items()), key=lambda kv: kv[0])
        for (a, _), (b, _) in itertools.pairwise(pairs):
            if a == b:
                raise CborError("duplicate map key")
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise CborError(f"cannot encode {type(value).__name__} deterministically")


# --------------------------------------------------------------------------------------
# Decoding
# --------------------------------------------------------------------------------------

def decode(data: bytes, *, allow_tags: bool = False) -> Any:
    """Decode exactly one item that spans all of ``data``."""
    value, end = item(memoryview(bytes(data)), 0, allow_tags=allow_tags)
    if end != len(data):
        raise CborError("trailing bytes after the CBOR item")
    return value


def is_canonical(data: bytes) -> bool:
    """True when ``data`` decodes and re-encodes to exactly the same bytes."""
    try:
        return encode(decode(data)) == bytes(data)
    except CborError:
        return False


def length(buf: memoryview, pos: int, ai: int) -> tuple[int, int]:
    """Read a head's argument (shortest form only); returns (value, next position)."""
    if ai < 24:
        return ai, pos
    widths = {24: 1, 25: 2, 26: 4, 27: 8}
    if ai not in widths:
        raise CborError("indefinite or reserved length")
    width = widths[ai]
    if pos + width > len(buf):
        raise CborError("truncated length")
    n = int.from_bytes(buf[pos:pos + width], "big")
    minimum = {1: 24, 2: 1 << 8, 4: 1 << 16, 8: 1 << 32}[width]
    if n < minimum:
        raise CborError("non-shortest length encoding")
    return n, pos + width


def item(buf: memoryview, pos: int, *, allow_tags: bool,
         depth: int = 0, count: list[int] | None = None) -> tuple[Any, int]:
    """Decode the item at ``pos``; returns (value, end position)."""
    if count is None:
        count = [0]
    if depth > MAX_DEPTH:
        raise CborError("CBOR nested too deeply")
    count[0] += 1
    if count[0] > MAX_ITEMS:
        raise CborError("too many CBOR items")
    if pos >= len(buf):
        raise CborError("truncated CBOR")
    initial = buf[pos]
    major, ai = initial >> 5, initial & 0x1F
    pos += 1
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        if ai in (25, 26, 27):
            width = {25: 2, 26: 4, 27: 8}[ai]
            if pos + width > len(buf):
                raise CborError("truncated float")
            raw = bytes(buf[pos:pos + width])
            fmt = {2: ">e", 4: ">f", 8: ">d"}[width]
            return struct.unpack(fmt, raw)[0], pos + width
        raise CborError("unsupported simple value")
    n, pos = length(buf, pos, ai)
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        if pos + n > len(buf):
            raise CborError("truncated string")
        raw = bytes(buf[pos:pos + n])
        if major == 3:
            try:
                return raw.decode("utf-8"), pos + n
            except UnicodeDecodeError:
                raise CborError("text string is not UTF-8") from None
        return raw, pos + n
    if major == 4:
        if n > MAX_ITEMS:
            raise CborError("array too long")
        items = []
        for _ in range(n):
            value, pos = item(buf, pos, allow_tags=allow_tags, depth=depth + 1, count=count)
            items.append(value)
        return items, pos
    if major == 5:
        if n > MAX_ITEMS:
            raise CborError("map too long")
        result: dict[Any, Any] = {}
        seen: set[Any] = set()
        for _ in range(n):
            key, pos = item(buf, pos, allow_tags=allow_tags, depth=depth + 1, count=count)
            if isinstance(key, (list, dict, Tag, float)) or isinstance(key, bool):
                raise CborError("unsupported map key type")
            marker = (type(key).__name__, key)
            if marker in seen:
                raise CborError("duplicate map key")
            seen.add(marker)
            value, pos = item(buf, pos, allow_tags=allow_tags, depth=depth + 1, count=count)
            result[key] = value
        return result, pos
    if major == 6:
        if not allow_tags:
            raise CborError("unexpected CBOR tag")
        value, pos = item(buf, pos, allow_tags=allow_tags, depth=depth + 1, count=count)
        return Tag(n, value), pos
    raise CborError("unknown CBOR major type")  # pragma: no cover - 3 bits, all handled


def span(buf: bytes, pos: int) -> int:
    """End offset of the CBOR item starting at ``pos`` (strict; tags allowed)."""
    _, end = item(memoryview(buf), pos, allow_tags=True)
    return end


__all__ = ["CborError", "MAX_DEPTH", "MAX_ITEMS", "Tag", "decode", "encode", "head",
           "is_canonical", "item", "length", "span"]
