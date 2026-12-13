"""Identify a file by its bytes, never by its name."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .limits import READ_CHUNK

JPEG = "image/jpeg"
MP4 = "video/mp4"
ZIP = "application/zip"
SUPPORTED = (JPEG, MP4)


def sniff(path: str | Path) -> str:
    """The media type the first bytes show: JPEG, MP4 (ISO BMFF with ``ftyp`` first), ZIP or
    a description of something unsupported."""
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head[:3] == b"\xff\xd8\xff":
        return JPEG
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return MP4
    if head[:4] == b"PK\x03\x04":
        return ZIP
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return "application/octet-stream"


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(READ_CHUNK):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


__all__ = ["JPEG", "MP4", "SUPPORTED", "ZIP", "sha256_file", "sniff"]
