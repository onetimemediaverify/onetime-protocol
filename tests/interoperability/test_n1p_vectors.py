"""Every synthetic N1-P vector in test-vectors/n1p/expected.json, replayed with no socket.

The mirror answers are recorded files (``RecordedTransport``); every socket is refused while
the vectors run, so an online vector that tried the network would fail loudly.
"""

from __future__ import annotations

import datetime as dt
import json
import runpy
import socket
from pathlib import Path
from typing import Any

import pytest

from onetime_verifier.n1p import parse_n1p_trust, verify_n1p
from onetime_verifier.n1p.hedera import RecordedTransport

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors" / "n1p"
EXPECTED = json.loads((VECTORS / "expected.json").read_text(encoding="utf-8"))


def _when(value: str | None) -> dt.datetime | None:
    return None if value is None else _at(value)


def _at(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


@pytest.fixture
def no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a vector opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def run(vector: dict[str, Any]) -> tuple[Any, RecordedTransport | None]:
    spec = vector["input"]
    trust = None
    if spec["trust"] is not None:
        trust = parse_n1p_trust(json.loads((VECTORS / spec["trust"]).read_text(encoding="utf-8")))
    transport = None
    if spec["recordings"] is not None:
        transport = RecordedTransport(json.loads((VECTORS / spec["recordings"]).read_text(
            encoding="utf-8")))
    result = verify_n1p((VECTORS / spec["package"]).read_bytes(),
                        (VECTORS / spec["store"]).read_bytes(), trust,
                        now=_at(spec["now"]), online=spec["online"], transport=transport,
                        claimed_signing_time=_when(spec["claimed_signing_time"]))
    return result, transport


@pytest.mark.interop
@pytest.mark.parametrize("vector", EXPECTED["vectors"], ids=lambda v: v["name"])
def test_vector(vector: dict[str, Any], no_socket: None) -> None:
    result, transport = run(vector)
    want = vector["expected"]
    got = {c.id: c.status.value for c in result.checks}
    assert list(got) == EXPECTED["check_ids"]
    assert got == want["checks"], [c.to_dict() for c in result.checks]
    for check_id, code in want["codes"].items():
        assert result.check(check_id).code == code, result.check(check_id).to_dict()
    for check in result.checks:
        assert check.summary, check.id
        assert check.status.value != "PASS" or check.code is None
    if want["evidence_time"] is None:
        assert result.evidence_time is None
    else:
        assert result.evidence_time == _when(want["evidence_time"])
        assert result.established and result.status.value == "PASS"
        assert result.consensus_timestamp is not None
    assert result.key_established_by == want["key_established_by"]
    if not vector["input"]["online"] and transport is not None:
        assert transport.requested == []


def test_the_online_vectors_read_only_the_trusted_mirrors(no_socket: None) -> None:
    for vector in EXPECTED["vectors"]:
        if not vector["input"]["online"] or vector["input"]["trust"] is None:
            continue
        _, transport = run(vector)
        assert transport is not None
        assert all(u.startswith(("https://mirror-a.n1p.test/api/v1/topics/0.0.7000001",
                                 "https://mirror-b.n1p.test/api/v1/topics/0.0.7000001"))
                   for u in transport.requested), transport.requested


def test_the_vectors_regenerate_byte_for_byte() -> None:
    generator = runpy.run_path(str(VECTORS / "generate.py"))
    for name, data in generator["files"]().items():
        assert (VECTORS / name).read_bytes() == data, name


def test_mirror_agreement_is_never_called_a_network_proof(no_socket: None) -> None:
    valid = next(v for v in EXPECTED["vectors"] if v["name"] == "valid-v2")
    result, _ = run(valid)
    anchor = result.check("n1p.anchor")
    assert "Neither is a cryptographic proof from the Hedera network" in anchor.summary
    assert "third-party corroboration" in anchor.details["corroboration"]
    assert "not the capture time" in result.check("n1p.evidence_time").summary
