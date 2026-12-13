"""Every published test vector gives its expected verdict and check statuses.

The vectors are signed with TEST-ONLY keys (``test-vectors/trust/``). The same files must never
verify against OneTime's built-in production trust.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from onetime_verifier import cli, postquantum
from onetime_verifier.result import Status, Verdict
from onetime_verifier.trust import load_trust
from onetime_verifier.verify import verify_file

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors"
EXPECTED = json.loads((VECTORS / "expected.json").read_text(encoding="utf-8"))
CASES = EXPECTED["vectors"]


def _time(value: str | None) -> datetime:
    value = value or EXPECTED["verify_at"]
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


@pytest.fixture(scope="module")
def test_trust():  # type: ignore[no-untyped-def]
    trust = load_trust(VECTORS / EXPECTED["trust_directory"])
    assert trust.profile == "test" and not trust.is_builtin_production
    return trust


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_vector(case: dict[str, Any], test_trust) -> None:  # type: ignore[no-untyped-def]
    path = VECTORS / case["file"]
    assert "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() == case["sha256"]
    report = verify_file(path, trust=test_trust, now=_time(case.get("verify_at")))
    statuses = {c.id: c.status.value for c in report.checks}
    assert report.verdict.value == case["expected_verdict"], statuses
    for check_id, status in case["expected_checks"].items():
        assert statuses.get(check_id) == status, (check_id, statuses)
    for check_id in case.get("expected_not_pass", []):
        assert statuses.get(check_id) != "PASS", check_id
    reason = case.get("post_quantum_reason")
    pq = report.check("signature.post_quantum")
    if reason and pq is not None and pq.status != Status.NOT_CHECKED:
        assert pq.code == getattr(postquantum, reason)
    if report.verdict != Verdict.VERIFIED:
        assert report.statements == {} or report.check("certificate.chain").status == Status.PASS
    assert any("TEST" in w for w in report.warnings)


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_vector_never_verifies_under_production_trust(case: dict[str, Any]) -> None:
    report = verify_file(VECTORS / case["file"], now=_time(case.get("verify_at")))
    assert report.verdict != Verdict.VERIFIED
    chain = report.check("certificate.chain")
    assert chain is None or chain.status != Status.PASS
    assert report.warnings == []


def test_cli_json_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    trust_dir = str(VECTORS / EXPECTED["trust_directory"])
    valid = next(c for c in CASES if c["expected_verdict"] == "VERIFIED")
    assert cli.main(["--json", "--trust", trust_dir, str(VECTORS / valid["file"])]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == "onetime.verifier-report/1"
    assert report["verdict_text"] == "VERIFIED -- Signed by OneTime, unchanged since capture."
    assert report["trust"]["profile"] == "test"
    altered = next(c for c in CASES if c["expected_verdict"] == "ALTERED_OR_DAMAGED")
    assert cli.main(["--trust", trust_dir, str(VECTORS / altered["file"])]) == 1


def test_expired_signer_is_never_other_signer(test_trust) -> None:  # type: ignore[no-untyped-def]
    case = next(c for c in CASES if c["id"] == "jpeg-expired-signer")
    report = verify_file(VECTORS / case["file"], trust=test_trust, now=_time(case["verify_at"]))
    assert report.check("certificate.chain").status == Status.PASS
    assert report.check("certificate.validity").status == Status.INDETERMINATE
    assert report.check("historical.validity").code == "historical.no_proof"
    assert report.verdict == Verdict.INDETERMINATE
