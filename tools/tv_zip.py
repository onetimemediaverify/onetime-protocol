"""ZIP archives for the archive test vectors, written byte by byte.

The valid case has the layout of a OneTime share ZIP: exactly two entries, the media first
(``onetime_<milliseconds>.jpg``) then ``README.md``; method STORE; no data descriptors, no
extra fields, no comments, no encryption, no ZIP64; local headers and data, then the central
directory, then the end record. The other cases change exactly one thing each.

Every archive is deterministic: a fixed MS-DOS time (2026-01-01 00:00:00) and fixed order.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

LOCAL = 0x04034B50
CENTRAL = 0x02014B50
END = 0x06054B50
ZIP64_END = 0x06064B50
ZIP64_LOCATOR = 0x07064B50
VERSION = 20
VERSION_ZIP64 = 45
DOS_TIME = 0
DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1


@dataclass
class Entry:
    name: str | bytes
    data: bytes
    method: int = 0               # 0 STORE, 8 DEFLATE
    flags: int = 0
    crc_override: int | None = None

    @property
    def name_bytes(self) -> bytes:
        return self.name if isinstance(self.name, bytes) else self.name.encode("utf-8")


def _compress(entry: Entry) -> bytes:
    if entry.method == 0:
        return entry.data
    if entry.method == 8:
        compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
        return compressor.compress(entry.data) + compressor.flush()
    raise ValueError("unsupported method")


def build(entries: list[Entry], *, zip64: bool = False) -> bytes:
    out = bytearray()
    central = bytearray()
    for entry in entries:
        payload = _compress(entry)
        crc = zlib.crc32(entry.data) if entry.crc_override is None else entry.crc_override
        name = entry.name_bytes
        offset = len(out)
        version = VERSION_ZIP64 if zip64 else VERSION
        if zip64:
            local_extra = struct.pack("<HHQQ", 1, 16, len(entry.data), len(payload))
            sizes = (0xFFFFFFFF, 0xFFFFFFFF)
            central_extra = struct.pack("<HHQQQ", 1, 24, len(entry.data), len(payload), offset)
            central_offset = 0xFFFFFFFF
        else:
            local_extra = central_extra = b""
            sizes = (len(payload), len(entry.data))
            central_offset = offset
        out += struct.pack("<IHHHHHIIIHH", LOCAL, version, entry.flags, entry.method, DOS_TIME,
                           DOS_DATE, crc, sizes[0], sizes[1], len(name), len(local_extra))
        out += name + local_extra + payload
        central += struct.pack("<IHHHHHHIIIHHHHHII", CENTRAL, version, version, entry.flags,
                               entry.method, DOS_TIME, DOS_DATE, crc, sizes[0], sizes[1],
                               len(name), len(central_extra), 0, 0, 0, 0, central_offset)
        central += name + central_extra
    directory_offset = len(out)
    out += central
    count = len(entries)
    if zip64:
        zip64_end_offset = len(out)
        out += struct.pack("<IQHHIIQQQQ", ZIP64_END, 44, VERSION_ZIP64, VERSION_ZIP64, 0, 0,
                           count, count, len(central), directory_offset)
        out += struct.pack("<IIQI", ZIP64_LOCATOR, 0, zip64_end_offset, 1)
        out += struct.pack("<IHHHHIIH", END, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    else:
        out += struct.pack("<IHHHHIIH", END, 0, 0, count, count, len(central),
                           directory_offset, 0)
    return bytes(out)
