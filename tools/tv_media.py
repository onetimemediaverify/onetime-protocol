"""Synthetic base media for the test vectors: a JPEG, a PNG and a non-fragmented MP4.

Everything here is generated from fixed parameters: a colour pattern with seeded noise, no
camera, no person, no place. The JPEG carries one EXIF field set, Make = "OneTime Test Camera
(synthetic)" (plus Model/Software naming it a test vector). The MP4 is built box by box: one
video track of Motion-JPEG frames (MPEG-4 Systems object type 0x6C, sample entry ``mp4v``),
``moov`` after ``mdat`` as phone cameras write it, all creation/modification times zero.
"""

from __future__ import annotations

import io
import random
import struct

from PIL import Image

JPEG_SIZE = (160, 120)
JPEG_MAKE = "OneTime Test Camera (synthetic)"
JPEG_MODEL = "TEST ONLY - NOT ONETIME"
JPEG_SOFTWARE = "onetime-protocol test-vector generator"


def _pattern(size: tuple[int, int], seed: int, shift: int = 0) -> Image.Image:
    width, height = size
    # Synthetic test pixels: a seeded generator is wanted here, not a secure one.
    rng = random.Random(seed)  # nosec B311
    image = Image.new("RGB", size)
    pixels = []
    for y in range(height):
        for x in range(width):
            noise = rng.randrange(-24, 25)
            r = (x * 255 // max(width - 1, 1) + noise) % 256
            g = (y * 255 // max(height - 1, 1) + shift * 7 + noise) % 256
            b = (((x // 16) + (y // 16) + shift) % 2) * 200 + 28
            pixels.append((r, g, b))
    image.putdata(pixels)
    return image


def synthetic_jpeg(seed: int = 1) -> bytes:
    image = _pattern(JPEG_SIZE, seed)
    exif = Image.Exif()
    exif[0x010F] = JPEG_MAKE        # Make
    exif[0x0110] = JPEG_MODEL       # Model
    exif[0x0131] = JPEG_SOFTWARE    # Software
    out = io.BytesIO()
    image.save(out, format="JPEG", quality=85, exif=exif.tobytes(), optimize=False)
    return out.getvalue()


def synthetic_png(seed: int = 3) -> bytes:
    out = io.BytesIO()
    _pattern((64, 48), seed).save(out, format="PNG")
    return out.getvalue()


# --------------------------------------------------------------------------------------
# MP4
# --------------------------------------------------------------------------------------

FRAME_SIZE = (96, 64)
FRAMES = 10
TIMESCALE = 1000
FRAME_DURATION = 200                # 5 frames per second: a 2-second clip
_MATRIX = struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)


def _box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(payload), kind) + payload


def _full(kind: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return _box(kind, struct.pack(">I", (version << 24) | flags) + payload)


def _descriptor(tag: int, payload: bytes) -> bytes:
    n = len(payload)
    if n >= 128:
        raise ValueError("descriptor too large for this writer")
    return bytes([tag, n]) + payload


def mp4_frames() -> list[bytes]:
    frames = []
    for index in range(FRAMES):
        out = io.BytesIO()
        _pattern(FRAME_SIZE, 100 + index, shift=index).save(out, format="JPEG", quality=70)
        frames.append(out.getvalue())
    return frames


def mp4_mdat_payload_bytes() -> int:
    return sum(len(f) for f in mp4_frames())


def synthetic_mp4(after_ftyp: bytes = b"") -> bytes:
    """ftyp, ``after_ftyp`` (e.g. a C2PA uuid box), mdat, moov -- with chunk offsets that
    account for ``after_ftyp``, so inserting a box after ftyp never needs a rewrite."""
    frames = mp4_frames()
    width, height = FRAME_SIZE
    duration = FRAMES * FRAME_DURATION
    ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")
    mdat = _box(b"mdat", b"".join(frames))
    chunk_offset = len(ftyp) + len(after_ftyp) + 8

    esds = _full(b"esds", 0, 0, _descriptor(0x03, struct.pack(">HB", 1, 0) + _descriptor(
        0x04, bytes([0x6C, 0x11]) + (max(len(f) for f in frames)).to_bytes(3, "big")
        + struct.pack(">II", 0, 0)) + _descriptor(0x06, b"\x02")))
    compressor = b"\x0aMotion JPEG".ljust(32, b"\x00")
    mp4v = _box(b"mp4v", bytes(6) + struct.pack(">H", 1) + bytes(16)
                + struct.pack(">HHII", width, height, 0x00480000, 0x00480000)
                + struct.pack(">IH", 0, 1) + compressor + struct.pack(">Hh", 0x18, -1) + esds)
    stbl = _box(b"stbl", b"".join([
        _full(b"stsd", 0, 0, struct.pack(">I", 1) + mp4v),
        _full(b"stts", 0, 0, struct.pack(">III", 1, FRAMES, FRAME_DURATION)),
        _full(b"stsc", 0, 0, struct.pack(">IIII", 1, 1, FRAMES, 1)),
        _full(b"stsz", 0, 0, struct.pack(">II", 0, FRAMES)
              + b"".join(struct.pack(">I", len(f)) for f in frames)),
        _full(b"stco", 0, 0, struct.pack(">II", 1, chunk_offset)),
    ]))
    url = _full(b"url ", 0, 1, b"")
    minf = _box(b"minf", _full(b"vmhd", 0, 1, bytes(8))
                + _box(b"dinf", _full(b"dref", 0, 0, struct.pack(">I", 1) + url)) + stbl)
    mdia = _box(b"mdia", _full(b"mdhd", 0, 0, struct.pack(">IIIIHH", 0, 0, TIMESCALE, duration,
                                                          0x55C4, 0))
                + _full(b"hdlr", 0, 0, struct.pack(">I4s", 0, b"vide") + bytes(12)
                        + b"VideoHandler\x00")
                + minf)
    tkhd = _full(b"tkhd", 0, 3, struct.pack(">IIIII", 0, 0, 1, 0, duration) + bytes(8)
                 + struct.pack(">hhhH", 0, 0, 0, 0) + _MATRIX
                 + struct.pack(">II", width << 16, height << 16))
    mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", 0, 0, TIMESCALE, duration)
                 + struct.pack(">IH", 0x00010000, 0x0100) + bytes(10) + _MATRIX + bytes(24)
                 + struct.pack(">I", 2))
    moov = _box(b"moov", mvhd + _box(b"trak", tkhd + mdia))
    return ftyp + after_ftyp + mdat + moov


def plain_text() -> bytes:
    return (b"This is a plain text file. It is not a photo.\n"
            b"TEST VECTOR (synthetic): a text file renamed with a .jpg extension.\n")
