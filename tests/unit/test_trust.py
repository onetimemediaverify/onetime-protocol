"""Trust material: the built-in production copy, and refusal of malformed material."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from onetime_verifier.trust import TrustError, builtin_production_path, load_trust

PRODUCTION_ROOT = "sha256:2b660dd2f88c9e8caf7d452c608b9ccfe167a41578941e41216ce77771bd4b59"
PRODUCTION_SIGNER = "sha256:8cd4a07af22b9bb2357e59761060bb3e568332149328400a5a7388f00b6ddc8b"
PRODUCTION_PQ = {"sha256:0755a5fcbb41ff41347dfd5f03b14ca4b0ded2b7720c42a7979237cafd4400b9",
                 "sha256:6fb64590a8246b081a861d6cb439547f13e076b101c599ea774009a0f9af05a8"}


def test_builtin_production_trust() -> None:
    trust = load_trust()
    assert trust.is_builtin_production
    assert trust.summary()["roots"] == [PRODUCTION_ROOT]
    assert set(trust.signers) == {PRODUCTION_SIGNER}
    assert trust.signers[PRODUCTION_SIGNER].generation == "pq"
    assert {k.kid for k in trust.pq.keys} == PRODUCTION_PQ
    assert all(k.purpose == "provenance" for k in trust.pq.keys)
    assert trust.n1p is None  # long-term proofs are not deployed in production


def test_production_bundle_publishes_no_operational_fields() -> None:
    text = (builtin_production_path() / "pq-trust-bundle.json").read_text(encoding="utf-8")
    for forbidden in ("kms", "projects/", "keyRings", "cryptoKeys", "locations/"):
        assert forbidden not in text


def _copy(tmp_path: Path) -> Path:
    target = tmp_path / "trust"
    shutil.copytree(builtin_production_path(), target)
    return target


def _edit(path: Path, change) -> None:  # type: ignore[no-untyped-def]
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_copy_is_not_builtin(tmp_path: Path) -> None:
    trust = load_trust(_copy(tmp_path))
    assert not trust.is_builtin_production


def test_refuses_kid_that_is_not_the_key_hash(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "pq-trust-bundle.json",
          lambda d: d["keys"][0].update(kid="sha256:" + "0" * 64))
    with pytest.raises(TrustError, match="SHA-256"):
        load_trust(base)


def test_refuses_unknown_fields(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "trust.json", lambda d: d.update(extra_roots=["x.pem"]))
    with pytest.raises(TrustError):
        load_trust(base)


def test_refuses_file_names_outside_the_directory(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "trust.json", lambda d: d["c2pa"].update(roots=["../root-ca.pem"]))
    with pytest.raises(TrustError, match="plain file name"):
        load_trust(base)


def test_refuses_a_non_ca_root(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    shutil.copy(base / "signer-prod-2026-10-pq-v1.pem", base / "root-ca.pem")
    with pytest.raises(TrustError):
        load_trust(base)


def test_refuses_pinned_certificate_file_that_does_not_match(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "trust.json",
          lambda d: d["c2pa"]["signers"][0].update(certificate_sha256="sha256:" + "1" * 64))
    with pytest.raises(TrustError, match="does not match"):
        load_trust(base)


def test_refuses_conflicting_generation(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "trust.json", lambda d: d["c2pa"]["signers"][0].update(generation="classical"))
    with pytest.raises(TrustError, match="generation"):
        load_trust(base)


def test_refuses_compromised_without_time(tmp_path: Path) -> None:
    base = _copy(tmp_path)
    _edit(base / "pq-trust-bundle.json", lambda d: d["keys"][0].update(status="compromised"))
    with pytest.raises(TrustError, match="compromised"):
        load_trust(base)
