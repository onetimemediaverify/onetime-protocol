"""Extract the exact bytes of a C2PA manifest store (JUMBF, ISO/IEC 19566-5) from a file.

The post-quantum countersignature covers the active manifest's *claim* and its *claim
signature* byte for byte, and the N1-P commitment covers the complete manifest store, so a
verifier needs those bytes exactly as they are embedded -- never a library's re-serialisation::

    manifest store (JUMBF superbox "c2pa")
      JPEG: APP11 segments          MP4: the top-level C2PA "uuid" box
      manifest  (superbox, label urn:c2pa:...)        -- the LAST one is the active manifest
        c2pa.assertions   (superbox)
        c2pa.claim.v2     (superbox) -> "cbor" box    -- the claim bytes
        c2pa.signature    (superbox) -> "cbor" box    -- the COSE_Sign1 bytes

This module is a security boundary: every length is checked, nothing is repaired, and
anything ambiguous (two claims in a manifest, two stores in a file) is refused. A large video
is read by seeking; it is never loaded into memory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

C2PA_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
MAX_STORE_BYTES = 4 * 1024 * 1024
MAX_BOXES = 4096
MAX_DEPTH = 8
MAX_JPEG_SEGMENTS = 65_536
MAX_MP4_TOP_LEVEL_BOXES = 100_000
CLAIM_LABELS = ("c2pa.claim.v2", "c2pa.claim")
SIGNATURE_LABEL = "c2pa.signature"


class JumbfError(ValueError):
    """The manifest store, or the file around it, is not exactly what C2PA writes."""


class NoManifestStore(JumbfError):
    """The file holds no C2PA manifest store."""


@dataclass(frozen=True)
class ManifestBoxes:
    label: str
    claim_label: str
    claim: bytes          # the claim's CBOR, exactly as embedded
    signature: bytes      # the COSE_Sign1_Tagged bytes, exactly as embedded


@dataclass
class _Super:
    label: str
    children: list


# --------------------------------------------------------------------------------------
# JUMBF boxes
# --------------------------------------------------------------------------------------

def _boxes(data: bytes, start: int, end: int, depth: int, counter: list[int]) -> list:
    if depth > MAX_DEPTH:
        raise JumbfError("JUMBF nested too deeply")
    out: list = []
    pos = start
    while pos < end:
        counter[0] += 1
        if counter[0] > MAX_BOXES:
            raise JumbfError("too many JUMBF boxes")
        if pos + 8 > end:
            raise JumbfError("truncated box header")
        size, kind = struct.unpack(">I4s", data[pos:pos + 8])
        header = 8
        if size == 1:
            if pos + 16 > end:
                raise JumbfError("truncated large box header")
            size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header or pos + size > end:
            raise JumbfError("box length out of bounds")
        body_start, body_end = pos + header, pos + size
        if kind == b"jumb":
            out.append(_superbox(data, body_start, body_end, depth, counter))
        else:
            out.append((kind.decode("latin-1"), data[body_start:body_end]))
        pos += size
    if pos != end:
        raise JumbfError("trailing bytes in a superbox")
    return out


def _superbox(data: bytes, start: int, end: int, depth: int, counter: list[int]) -> _Super:
    if start + 8 > end:
        raise JumbfError("superbox without a description")
    d_size, d_kind = struct.unpack(">I4s", data[start:start + 8])
    if d_kind != b"jumd" or d_size < 8 + 17 or start + d_size > end:
        raise JumbfError("superbox description is malformed")
    jumd = data[start + 8:start + d_size]
    toggles = jumd[16]
    label = ""
    if toggles & 0x02:
        terminator = jumd.find(b"\x00", 17)
        if terminator < 0:
            raise JumbfError("superbox label is not terminated")
        try:
            label = jumd[17:terminator].decode("utf-8")
        except UnicodeDecodeError:
            raise JumbfError("superbox label is not UTF-8") from None
    return _Super(label=label, children=_boxes(data, start + d_size, end, depth + 1, counter))


def _only(children: list, label: str) -> _Super:
    found = [c for c in children if isinstance(c, _Super) and c.label == label]
    if len(found) != 1:
        raise JumbfError(f"expected exactly one {label!r} box, found {len(found)}")
    return found[0]


def _content(box: _Super, kind: str) -> bytes:
    found = [payload for c in box.children if isinstance(c, tuple)
             for t, payload in [c] if t == kind]
    if len(found) != 1:
        raise JumbfError(f"{box.label!r} must hold exactly one {kind!r} box")
    return found[0]


def _is_store(store: bytes) -> bool:
    top = _boxes(store, 0, len(store), 0, [0])
    return len(top) == 1 and isinstance(top[0], _Super) and top[0].label == "c2pa"


def manifests(store: bytes) -> list[ManifestBoxes]:
    """Every manifest in a store, in order. The last one is the active manifest."""
    if not 8 <= len(store) <= MAX_STORE_BYTES:
        raise JumbfError("manifest store size out of bounds")
    top = _boxes(store, 0, len(store), 0, [0])
    if len(top) != 1 or not isinstance(top[0], _Super) or top[0].label != "c2pa":
        raise JumbfError("not a single C2PA manifest store")
    result: list[ManifestBoxes] = []
    for child in top[0].children:
        if not isinstance(child, _Super):
            raise JumbfError("unexpected plain box in the manifest store")
        claims = [c for c in child.children if isinstance(c, _Super) and c.label in CLAIM_LABELS]
        if len(claims) != 1:
            raise JumbfError(f"manifest {child.label!r} must hold exactly one claim")
        signature = _only(child.children, SIGNATURE_LABEL)
        result.append(ManifestBoxes(label=child.label, claim_label=claims[0].label,
                                    claim=_content(claims[0], "cbor"),
                                    signature=_content(signature, "cbor")))
    if not result:
        raise JumbfError("the manifest store holds no manifest")
    return result


def active_manifest(store: bytes, expected_label: str | None = None) -> ManifestBoxes:
    """The active (last) manifest; refused unless it is the one the C2PA validator reported."""
    active = manifests(store)[-1]
    if expected_label is not None and active.label != expected_label:
        raise JumbfError("the active manifest is not the one the C2PA validator reported")
    return active


# --------------------------------------------------------------------------------------
# The store inside a file
# --------------------------------------------------------------------------------------

def _trim(store: bytes) -> bytes:
    if len(store) < 8 or store[4:8] != b"jumb":
        raise JumbfError("not a JUMBF superbox")
    declared = struct.unpack(">I", store[:4])[0]
    if not 8 <= declared <= len(store) or declared > MAX_STORE_BYTES:
        raise JumbfError("JUMBF superbox length out of bounds")
    return store[:declared]


def store_from_app11(segments: list[bytes]) -> bytes:
    """Reassemble one JUMBF box from its APP11 segment bodies (each starting at "JP")."""
    store = bytearray()
    for expected, body in enumerate(segments, start=1):
        if len(body) < 16 or body[:2] != b"JP":
            raise JumbfError("malformed APP11 JUMBF segment")
        if struct.unpack(">I", body[4:8])[0] != expected:
            raise JumbfError("APP11 segments out of sequence")
        # The first segment carries the box header; continuations repeat its LBox/TBox.
        store += body[8:] if expected == 1 else body[16:]
        if len(store) > MAX_STORE_BYTES:
            raise JumbfError("manifest store too large")
    return _trim(bytes(store))


def store_from_bmff_uuid(box: bytes) -> bytes | None:
    """The store inside a C2PA ``uuid`` box, or None for a non-manifest (e.g. merkle) box."""
    if len(box) < 32 or box[4:8] != b"uuid" or box[8:24] != C2PA_UUID:
        raise JumbfError("not a C2PA uuid box")
    end = box.find(b"\x00", 28)
    if end < 0:
        raise JumbfError("C2PA uuid box purpose is not terminated")
    if box[28:end] != b"manifest":
        return None
    return _trim(box[end + 1 + 8:])


def store_from_file(path: str | Path, media_type: str) -> bytes:
    """The C2PA manifest store embedded in a JPEG or MP4 file. Bounded reads only.

    Raises :class:`NoManifestStore` when there is none, :class:`JumbfError` when the
    structure is malformed or ambiguous.
    """
    with open(path, "rb") as fh:
        if media_type == "image/jpeg":
            return _jpeg_store(fh)
        if media_type == "video/mp4":
            return _mp4_store(fh)
    raise JumbfError(f"no C2PA framing known for {media_type}")


def _jpeg_store(fh: BinaryIO) -> bytes:
    if fh.read(2) != b"\xff\xd8":
        raise JumbfError("not a JPEG")
    groups: dict[int, list[bytes]] = {}
    total = 0
    segments = 0
    while True:
        marker = fh.read(2)
        if len(marker) < 2 or marker[0] != 0xFF:
            raise JumbfError("JPEG marker structure is broken")
        if marker[1] in (0xD9, 0xDA):           # EOI, or SOS: no more metadata segments
            break
        if 0xD0 <= marker[1] <= 0xD7 or marker[1] == 0x01:
            continue
        segments += 1
        if segments > MAX_JPEG_SEGMENTS:
            raise JumbfError("too many JPEG segments")
        raw_len = fh.read(2)
        if len(raw_len) < 2:
            raise JumbfError("truncated JPEG segment")
        seg_len = struct.unpack(">H", raw_len)[0]
        if seg_len < 2:
            raise JumbfError("JPEG segment length out of bounds")
        if marker[1] != 0xEB:
            fh.seek(seg_len - 2, 1)
            continue
        body = fh.read(seg_len - 2)
        if len(body) != seg_len - 2:
            raise JumbfError("truncated JPEG segment")
        if body[:2] == b"JP":
            total += len(body)
            if total > MAX_STORE_BYTES:
                raise JumbfError("APP11 JUMBF too large")
            if len(body) < 4:
                raise JumbfError("malformed APP11 JUMBF segment")
            instance = struct.unpack(">H", body[2:4])[0]
            groups.setdefault(instance, []).append(body)
    stores = []
    for bodies in groups.values():
        store = store_from_app11(bodies)
        if _is_store(store):
            stores.append(store)
    if not stores:
        raise NoManifestStore("the file holds no C2PA manifest store")
    if len(stores) != 1:
        raise JumbfError(f"expected one C2PA manifest store, found {len(stores)}")
    return stores[0]


def _mp4_store(fh: BinaryIO) -> bytes:
    fh.seek(0, 2)
    file_size = fh.tell()
    fh.seek(0)
    stores = []
    pos = 0
    boxes = 0
    while pos < file_size:
        boxes += 1
        if boxes > MAX_MP4_TOP_LEVEL_BOXES:
            raise JumbfError("too many MP4 boxes")
        fh.seek(pos)
        header = fh.read(8)
        if len(header) < 8:
            raise JumbfError("truncated MP4 box header")
        size, kind = struct.unpack(">I4s", header)
        header_len = 8
        if size == 1:
            large = fh.read(8)
            if len(large) < 8:
                raise JumbfError("truncated MP4 large size")
            size = struct.unpack(">Q", large)[0]
            header_len = 16
        elif size == 0:
            size = file_size - pos
        if size < header_len or pos + size > file_size:
            raise JumbfError("MP4 box length out of bounds")
        if kind == b"uuid":
            fh.seek(pos + header_len)
            ident = fh.read(16)
            if ident == C2PA_UUID:
                if size > MAX_STORE_BYTES + 64:
                    raise JumbfError("C2PA uuid box too large")
                fh.seek(pos)
                store = store_from_bmff_uuid(fh.read(size))
                if store is not None:
                    stores.append(store)
        pos += size
    if not stores:
        raise NoManifestStore("the file holds no C2PA manifest store")
    if len(stores) != 1:
        raise JumbfError(f"expected one C2PA manifest store, found {len(stores)}")
    return stores[0]


__all__ = ["C2PA_UUID", "JumbfError", "ManifestBoxes", "NoManifestStore", "active_manifest",
           "manifests", "store_from_app11", "store_from_bmff_uuid", "store_from_file"]
