"""The share-ZIP reader refuses everything but the OneTime app's exact shape."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from onetime_verifier import archive

JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 200 + b"\xff\xd9"


def _zip(tmp_path: Path, entries: list[tuple[str, bytes]], *,
         method: int = zipfile.ZIP_STORED) -> Path:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = method
            zf.writestr(info, data)
    path = tmp_path / "share.zip"
    path.write_bytes(buffer.getvalue())
    return path


def test_extracts_the_media_entry(tmp_path: Path) -> None:
    path = _zip(tmp_path, [("onetime_1.jpg", JPEG), ("README.md", b"# hello")])
    media = archive.extract_media(path)
    try:
        assert media.path.read_bytes() == JPEG
        assert media.readme_present and media.name == "onetime_1.jpg"
        assert media.path.parent != tmp_path  # never extracted under the archive's name
    finally:
        media.cleanup()
    assert not media.path.exists()


@pytest.mark.parametrize("name", ["../evil.jpg", "a/b.jpg", "/abs.jpg", "C:evil.jpg",
                                  "..\\evil.jpg", ".hidden.jpg", "x" * 200 + ".jpg"])
def test_refuses_unsafe_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(_zip(tmp_path, [(name, JPEG)]))


def test_refuses_extra_entries(tmp_path: Path) -> None:
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(_zip(tmp_path, [("a.jpg", JPEG), ("README.md", b""),
                                              ("b.txt", b"")]))


def test_refuses_two_media_entries(tmp_path: Path) -> None:
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(_zip(tmp_path, [("a.jpg", JPEG), ("b.mp4", b"x")]))


def test_refuses_unexpected_entry_type(tmp_path: Path) -> None:
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(_zip(tmp_path, [("inner.zip", b"PK\x03\x04")]))


def test_refuses_deflate_bomb(tmp_path: Path) -> None:
    with pytest.raises(archive.ArchiveError, match="ratio"):
        archive.extract_media(_zip(tmp_path, [("a.jpg", b"\x00" * 2_000_000)],
                                   method=zipfile.ZIP_DEFLATED))


def test_refuses_encrypted_entry(tmp_path: Path) -> None:
    path = _zip(tmp_path, [("a.jpg", JPEG)])
    data = bytearray(path.read_bytes())
    # Set the "encrypted" bit in the local header and in the central directory entry.
    local, central = data.find(b"PK\x03\x04"), data.find(b"PK\x01\x02")
    data[local + 6] |= 0x01
    data[central + 8] |= 0x01
    path.write_bytes(bytes(data))
    with pytest.raises(archive.ArchiveError, match="encrypted"):
        archive.extract_media(path)


def test_refuses_crc_mismatch(tmp_path: Path) -> None:
    path = _zip(tmp_path, [("a.jpg", JPEG)])
    data = bytearray(path.read_bytes())
    offset = data.find(JPEG)
    data[offset + 50] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(path)


def test_refuses_oversized_readme(tmp_path: Path) -> None:
    with pytest.raises(archive.ArchiveError, match="README"):
        archive.extract_media(_zip(tmp_path, [("a.jpg", JPEG),
                                              ("README.md", b"x" * (64 * 1024 + 1))]))


def test_refuses_garbage(tmp_path: Path) -> None:
    path = tmp_path / "x.zip"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    with pytest.raises(archive.ArchiveError):
        archive.extract_media(path)
