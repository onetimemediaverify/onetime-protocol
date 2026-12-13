"""Read the OneTime app's share ZIP safely.

The OneTime app shares a capture as a ZIP holding exactly the signed original, stored byte for
byte, followed by an informational ``README.md``. The README is never parsed or trusted; only
the media file is verified, exactly as if it had been supplied on its own.

The archive is attacker-controlled. This reader accepts only that shape and refuses anything
else: more than two entries, names with paths or drive letters, nested archives, encryption,
ZIP64, compression other than stored or deflated, deflate ratios that suggest a ZIP bomb,
declared sizes over the limits, CRC mismatches, and local headers that disagree with the
central directory. The media entry is streamed to a private temporary file, never extracted
under a name the archive chose.
"""

from __future__ import annotations

import os
import re
import struct
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from . import limits

MEDIA_SUFFIXES = (".jpg", ".jpeg", ".mp4")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class ArchiveError(ValueError):
    """The archive is not a OneTime share ZIP this verifier will open."""


@dataclass
class ExtractedMedia:
    path: Path
    name: str
    size: int
    readme_present: bool
    directory: tempfile.TemporaryDirectory

    def cleanup(self) -> None:
        self.directory.cleanup()


def _check_entry(info: zipfile.ZipInfo) -> None:
    name = info.filename
    if not _NAME.match(name) or ".." in name:
        raise ArchiveError(f"entry name {name!r} is not a plain file name")
    if info.flag_bits & 0x1:
        raise ArchiveError("encrypted entries are not accepted")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ArchiveError(f"compression method {info.compress_type} is not accepted")
    if info.file_size >= 0xFFFFFFFF or info.compress_size >= 0xFFFFFFFF \
            or info.header_offset >= 0xFFFFFFFF:
        raise ArchiveError("ZIP64 archives are not accepted")
    if _has_zip64_extra(info.extra):
        raise ArchiveError("ZIP64 archives are not accepted")
    if info.is_dir():
        raise ArchiveError("directories are not accepted")
    if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
        raise ArchiveError("a stored entry's sizes disagree")
    if info.compress_type == zipfile.ZIP_DEFLATED:
        if info.compress_size == 0 and info.file_size > 0:
            raise ArchiveError("a deflated entry declares no compressed data")
        if info.file_size > limits.MAX_ARCHIVE_DEFLATE_RATIO * max(info.compress_size, 1):
            raise ArchiveError("deflate ratio too high (possible ZIP bomb)")


def _has_zip64_extra(extra: bytes) -> bool:
    pos = 0
    while pos + 4 <= len(extra):
        header_id, size = struct.unpack("<HH", extra[pos:pos + 4])
        if header_id == 0x0001:
            return True
        pos += 4 + size
    return False


def extract_media(path: str | Path) -> ExtractedMedia:
    """Validate a share ZIP and copy its single media entry to a private temporary file."""
    path = Path(path)
    if path.stat().st_size > limits.MAX_ARCHIVE_BYTES:
        raise ArchiveError("archive too large")
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ArchiveError(f"not a readable ZIP archive: {exc}") from None
    with zf:
        infos = zf.infolist()
        if not infos or len(infos) > limits.MAX_ARCHIVE_ENTRIES:
            raise ArchiveError("a OneTime share ZIP holds one media file and an optional README.md")
        central = sum(46 + len(i.filename.encode()) + len(i.extra) + len(i.comment) for i in infos)
        if central > limits.MAX_ARCHIVE_CENTRAL_DIRECTORY:
            raise ArchiveError("central directory too large")
        media, readme = [], []
        for info in infos:
            _check_entry(info)
            lower = info.filename.lower()
            if lower == "readme.md":
                readme.append(info)
            elif lower.endswith(MEDIA_SUFFIXES):
                media.append(info)
            else:
                raise ArchiveError(f"unexpected entry {info.filename!r}")
        if len(media) != 1 or len(readme) > 1:
            raise ArchiveError("a OneTime share ZIP holds exactly one media file")
        if readme and readme[0].file_size > limits.MAX_ARCHIVE_README_BYTES:
            raise ArchiveError("README.md too large")
        entry = media[0]
        if entry.file_size > limits.MAX_MEDIA_BYTES:
            raise ArchiveError("media entry too large")
        directory = tempfile.TemporaryDirectory(prefix="onetime-verify-")
        suffix = Path(entry.filename).suffix.lower()
        target = Path(directory.name) / ("media" + suffix)
        try:
            written = 0
            crc = 0
            with zf.open(entry) as src, open(target, "xb") as dst:
                os.chmod(target, 0o600)
                while chunk := src.read(limits.READ_CHUNK):
                    written += len(chunk)
                    if written > entry.file_size:
                        raise ArchiveError("media entry is larger than declared")
                    crc = zlib.crc32(chunk, crc)
                    dst.write(chunk)
            if written != entry.file_size or (crc & 0xFFFFFFFF) != entry.CRC:
                raise ArchiveError("media entry size or CRC does not match the archive")
            if readme:
                with zf.open(readme[0]) as src:  # CRC-checked, never parsed
                    while src.read(limits.READ_CHUNK):
                        pass
        except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ArchiveError) as exc:
            directory.cleanup()
            if isinstance(exc, ArchiveError):
                raise
            raise ArchiveError(f"archive entry cannot be read: {exc}") from None
        return ExtractedMedia(path=target, name=entry.filename, size=written,
                              readme_present=bool(readme), directory=directory)


__all__ = ["ArchiveError", "ExtractedMedia", "extract_media"]
