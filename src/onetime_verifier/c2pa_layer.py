"""The C2PA layer: the Content Authenticity Initiative's open-source validator (c2pa-rs, through
c2pa-python) reads the manifest and checks every hash the C2PA specification defines -- the
hard binding over the media bytes and each assertion's hashed URI in the claim.

Configuration (all stated, never left to a library default):

* the ONLY trust anchors are the pinned OneTime roots, as ``manifest`` anchors;
* no timestamp-authority anchors: OneTime files carry no timestamp token and the verifier
  trusts no timestamp authority;
* the validator's trust decision is never used alone: :mod:`certificates` independently
  requires the signing certificate to be a pinned OneTime signer that chains to a pinned
  root;
* no remote manifest fetch and no OCSP fetch: reading a file never makes a request the file
  chose;
* no thumbnail generation.

The media type is passed explicitly from the file's bytes, never guessed from its name.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .trust import TrustStore

#: c2pa-rs codes for a hard binding that matched, per media type.
BINDING_MATCH = {"image/jpeg": "assertion.dataHash.match", "video/mp4": "assertion.bmffHash.match"}
#: c2pa-rs codes meaning the media bytes are not the bytes that were signed.
BINDING_FAILURES = frozenset({"assertion.dataHash.mismatch", "assertion.bmffHash.mismatch",
                              "assertion.boxesHash.mismatch", "assertion.dataHash.missing",
                              "assertion.bmffHash.missing", "assertion.dataHash.malformed",
                              "assertion.bmffHash.malformed", "algorithm.unsupported"})
#: c2pa-rs codes meaning an assertion is not the one the signed claim references.
ASSERTION_FAILURES_PREFIX = ("assertion.", "claim.", "manifest.")
#: c2pa-rs codes meaning the claim signature does not verify.
SIGNATURE_FAILURES = frozenset({"claimSignature.mismatch", "claimSignature.missing",
                                "claimSignature.invalid"})
#: c2pa-rs codes about the signing certificate's time validity -- a question of *when*, answered
#: separately (see ``verify.historical_validity``), never evidence of alteration.
VALIDITY_CODES = frozenset({"signingCredential.expired", "claimSignature.outsideValidity",
                            "signingCredential.notYetValid"})
#: c2pa-rs codes about the signing certificate's trust. Recorded, never relied on alone.
CREDENTIAL_CODES = frozenset({"signingCredential.untrusted", "signingCredential.invalid",
                              "signingCredential.revoked", "signingCredential.ocsp.revoked"})

_ABSENCE_MARKERS = ("no claim", "jumbfnotfound", "manifestnotfound", "no manifest",
                    "provenancemissing", "not found")


@dataclass
class C2paRead:
    available: bool                     # the validator could be loaded at all
    absent: bool = False                # no C2PA manifest store in the file
    error: str | None = None            # the validator refused to read the file
    sdk_version: str | None = None
    state: str | None = None            # c2pa-rs validation state (Valid, Trusted, Invalid)
    success: set[str] = field(default_factory=set)
    informational: list[dict[str, Any]] = field(default_factory=list)
    failure: list[dict[str, Any]] = field(default_factory=list)
    manifest_json: dict[str, Any] = field(default_factory=dict)

    @property
    def active_label(self) -> str | None:
        label = self.manifest_json.get("active_manifest")
        return label if isinstance(label, str) and label else None

    @property
    def failure_codes(self) -> set[str]:
        return {str(item.get("code")) for item in self.failure if isinstance(item, dict)}

    @property
    def ingredient_count(self) -> int:
        manifests = self.manifest_json.get("manifests") or {}
        active = manifests.get(self.active_label) or {}
        return len(active.get("ingredients") or [])


def settings(trust: TrustStore) -> dict[str, Any]:
    anchors = b"\n".join(pem.strip() for pem in trust.root_pems).decode("ascii")
    return {
        "builder": {"thumbnail": {"enabled": False}},
        "verify": {
            "verify_trust": True,
            "verify_timestamp_trust": True,
            "remote_manifest_fetch": False,
            "ocsp_fetch": False,
        },
        # Manifest anchors only. Never a "tsa" entry (see the module docstring).
        "trust": {"anchors": [{"trust_kind": "manifest", "trust_anchors": anchors}]},
    }


def _codes(entries: Any) -> list[dict[str, Any]]:
    return [e for e in (entries or []) if isinstance(e, dict) and e.get("code")]


def read(path: str | Path, media_type: str, trust: TrustStore) -> C2paRead:
    """Validate the file's C2PA manifest with c2pa-rs, offline, against pinned trust only."""
    try:
        import c2pa
    except ImportError as exc:  # pragma: no cover - a broken installation
        return C2paRead(available=False, error=f"the C2PA validator is not installed: {exc}")
    version = None
    try:
        version = c2pa.sdk_version()
    except Exception:  # pragma: no cover  # noqa: BLE001, S110  # nosec B110
        pass
    try:
        context = c2pa.Context.builder().with_settings(
            c2pa.Settings.from_dict(settings(trust))).build()
    except Exception as exc:  # noqa: BLE001 - a configuration the library refuses
        return C2paRead(available=False, sdk_version=version,
                        error=f"the C2PA validator refused its configuration: {exc}")
    reader = None
    try:
        with open(path, "rb") as fh:
            reader = c2pa.Reader(media_type, stream=fh, context=context)
            raw = json.loads(reader.json() or "{}")
            state = str(reader.get_validation_state())
            results = reader.get_validation_results() or {}
    except Exception as exc:  # noqa: BLE001 - c2pa.C2paError and anything the binding raises
        text = str(exc)
        lowered = text.lower().replace(" ", "")
        if any(marker.replace(" ", "") in lowered for marker in _ABSENCE_MARKERS):
            return C2paRead(available=True, absent=True, sdk_version=version)
        return C2paRead(available=True, error=text or type(exc).__name__, sdk_version=version)
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception:  # pragma: no cover  # noqa: BLE001, S110  # nosec B110
                pass
    if isinstance(results, str):
        try:
            results = json.loads(results)
        except ValueError:
            results = {}
    active = results.get("activeManifest") if isinstance(results, dict) else None
    if isinstance(active, dict):
        success = {str(e["code"]) for e in _codes(active.get("success"))}
        informational = _codes(active.get("informational"))
        failure = _codes(active.get("failure"))
    else:  # older layout: one flat list of problems
        success = set()
        informational = []
        failure = _codes(raw.get("validation_status"))
    return C2paRead(available=True, sdk_version=version, state=state, success=success,
                    informational=informational, failure=failure, manifest_json=raw)


__all__ = ["ASSERTION_FAILURES_PREFIX", "BINDING_FAILURES", "BINDING_MATCH", "C2paRead",
           "CREDENTIAL_CODES", "SIGNATURE_FAILURES", "VALIDITY_CODES", "read", "settings"]
