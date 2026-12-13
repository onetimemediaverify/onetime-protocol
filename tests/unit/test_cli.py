"""Command-line behaviour that does not depend on signed vectors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from onetime_verifier import cli
from onetime_verifier.result import EXIT_USAGE


def test_usage_error_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main([])
    assert info.value.code == EXIT_USAGE


def test_json_and_verbose_are_exclusive() -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(["--json", "--verbose", "x.jpg"])
    assert info.value.code == EXIT_USAGE


def test_online_and_offline_are_exclusive() -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(["--online", "--offline", "x.jpg"])
    assert info.value.code == EXIT_USAGE


def test_unsupported_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "x.png"
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    assert cli.main(["--json", str(path)]) == 3
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "UNSUPPORTED_FORMAT"
    assert report["checks"][0]["status"] == "UNSUPPORTED"
    assert all(c["status"] != "PASS" for c in report["checks"][1:])


def test_jpeg_without_credentials(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "plain.jpg"
    path.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
                     b"\xff\xd9")
    assert cli.main([str(path)]) == 3
    out = capsys.readouterr().out
    assert "does not mean the file is fake" in out


def test_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(tmp_path / "nope.jpg")]) == 5


def test_terminal_control_characters_are_neutralised() -> None:
    assert cli._clean("a\x1b[31mred\x07") == "a?[31mred?"
    assert cli._clean("café") == "café"


def test_bad_trust_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--trust", str(tmp_path), str(tmp_path / "x.jpg")]) == 70
