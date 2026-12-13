"""Find the C2PA manifest store, its active manifest, claim and claim signature in a file.

TEST-VECTOR TOOLING ONLY: used to countersign and to derive damaged variants. It trusts the
files it reads (the generator made them); the verifier in ``src/`` is the strict reader.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

C2PA_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")


@dataclass(frozen=True)
class Box:
    kind: str
    start: int        # offset of the box header in the buffer it was parsed from
    end: int
    header: int

    @property
    def body(self) -> tuple[int, int]:
        return self.start + self.header, self.end


def boxes(buf: bytes, start: int = 0, end: int | None = None) -> list[Box]:
    end = len(buf) if end is None else end
    out = []
    pos = start
    while pos < end:
        size, kind = struct.unpack(">I4s", buf[pos:pos + 8])
        header = 8
        if size == 1:
            size = struct.unpack(">Q", buf[pos + 8:pos + 16])[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header or pos + size > end:
            raise ValueError(f"box {kind!r} at {pos} out of bounds")
        out.append(Box(kind.decode("latin-1"), pos, pos + size, header))
        pos += size
    return out


def superbox_label(buf: bytes, box: Box) -> str:
    body_start, _ = box.body
    jumd = boxes(buf, body_start, box.end)[0]
    if jumd.kind != "jumd":
        raise ValueError("superbox without a description box")
    d_start, d_end = jumd.body
    toggles = buf[d_start + 16]
    if not toggles & 0x02:
        return ""
    terminator = buf.index(b"\x00", d_start + 17, d_end)
    return buf[d_start + 17:terminator].decode("utf-8")


def children(buf: bytes, box: Box) -> list[Box]:
    body_start, _ = box.body
    return boxes(buf, body_start, box.end)[1:]          # skip the jumd description


@dataclass(frozen=True)
class ActiveManifest:
    label: str
    claim: bytes
    signature: bytes


def manifests(store: bytes) -> list[tuple[str, Box]]:
    (top,) = boxes(store)
    if top.kind != "jumb" or superbox_label(store, top) != "c2pa":
        raise ValueError("not a C2PA manifest store")
    return [(superbox_label(store, m), m) for m in children(store, top)]


def _content(store: bytes, superbox: Box, kind: str) -> bytes:
    (found,) = [b for b in children(store, superbox) if b.kind == kind]
    start, end = found.body
    return store[start:end]


def active_manifest(store: bytes) -> ActiveManifest:
    label, manifest = manifests(store)[-1]
    claim = signature = None
    for child in children(store, manifest):
        if child.kind != "jumb":
            continue
        name = superbox_label(store, child)
        if name in ("c2pa.claim.v2", "c2pa.claim"):
            claim = _content(store, child, "cbor")
        elif name == "c2pa.signature":
            signature = _content(store, child, "cbor")
    if claim is None or signature is None:
        raise ValueError("active manifest without claim or signature")
    return ActiveManifest(label=label, claim=claim, signature=signature)


# --------------------------------------------------------------------------------------
# The store inside a file
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class JpegSegment:
    marker: int
    start: int          # offset of the 0xFF marker
    end: int            # offset just past the segment


def jpeg_segments(data: bytes) -> list[JpegSegment]:
    """Marker segments up to (not including) SOS."""
    if data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG")
    out = []
    pos = 2
    while True:
        marker = data[pos + 1]
        if marker in (0xDA, 0xD9):
            out.append(JpegSegment(marker, pos, pos))      # SOS / EOI position
            return out
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        out.append(JpegSegment(marker, pos, pos + 2 + length))
        pos += 2 + length


def jpeg_insert_point(data: bytes) -> int:
    """After SOI and any leading APP0/APP1 (JFIF, EXIF) segments."""
    for segment in jpeg_segments(data):
        if segment.marker not in (0xE0, 0xE1):
            return segment.start
    raise ValueError("no insertion point")


def jpeg_app11_segments(data: bytes) -> list[JpegSegment]:
    return [s for s in jpeg_segments(data)
            if s.marker == 0xEB and data[s.start + 4:s.start + 6] == b"JP"]


def store_from_app11(bodies: list[bytes]) -> bytes:
    store = bytearray()
    for index, body in enumerate(bodies, start=1):
        if struct.unpack(">I", body[4:8])[0] != index:
            raise ValueError("APP11 segments out of sequence")
        store += body[8:] if index == 1 else body[16:]
    declared = struct.unpack(">I", store[:4])[0]
    return bytes(store[:declared])


def jpeg_store(data: bytes) -> bytes:
    groups: dict[int, list[bytes]] = {}
    for segment in jpeg_app11_segments(data):
        body = data[segment.start + 4:segment.end]
        groups.setdefault(struct.unpack(">H", body[2:4])[0], []).append(body)
    if len(groups) != 1:
        raise ValueError(f"{len(groups)} APP11 JUMBF groups")
    (bodies,) = groups.values()
    return store_from_app11(bodies)


def mp4_c2pa_box(data: bytes) -> Box:
    found = [b for b in boxes(data) if b.kind == "uuid"
             and data[b.start + 8:b.start + 24] == C2PA_UUID]
    if len(found) != 1:
        raise ValueError(f"{len(found)} C2PA uuid boxes")
    return found[0]


def mp4_store(data: bytes) -> bytes:
    box = mp4_c2pa_box(data)
    raw = data[box.start:box.end]
    end = raw.index(b"\x00", 28)
    if raw[28:end] != b"manifest":
        raise ValueError("C2PA uuid box does not hold a manifest")
    store = raw[end + 1 + 8:]
    return store[:struct.unpack(">I", store[:4])[0]]


def store_from_composed(composed: bytes, media_type: str) -> bytes:
    """The store inside the bytes c2pa-rs composed for the slot (APP11 segments, or one
    C2PA uuid box)."""
    if media_type == "video/mp4":
        return mp4_store(composed)
    bodies = []
    pos = 0
    while pos < len(composed):
        if composed[pos:pos + 2] != b"\xff\xeb":
            raise ValueError("composed JPEG manifest is not APP11 segments")
        length = struct.unpack(">H", composed[pos + 2:pos + 4])[0]
        bodies.append(composed[pos + 4:pos + 2 + length])
        pos += 2 + length
    return store_from_app11(bodies)


def store_of(data: bytes, media_type: str) -> bytes:
    return jpeg_store(data) if media_type == "image/jpeg" else mp4_store(data)


def replace_once(data: bytes, old: bytes, new: bytes) -> bytes:
    """``data`` with the one occurrence of ``old`` replaced by same-length ``new``."""
    if len(old) != len(new):
        raise ValueError("replacement changes the length")
    if data.count(old) != 1:
        raise ValueError(f"expected exactly one occurrence, found {data.count(old)}")
    return data.replace(old, new)
