"""OneTime's signed statements inside the claim, and the identity-disclosure rule.

Only assertions referenced by the signed claim are read here (the C2PA validator has already
checked each one's hash against the claim). Unsigned metadata such as EXIF or XMP outside the
manifest is never read and never shown as signed.

Each statement is shown with the class OneTime gave it (``SYSTEM_DERIVED``,
``PERMISSION_DEPENDENT``, ``USER_DECLARED``, ``DEVICE_REPORTED``, ``CARRIER_CORROBORATED``).
A ``DEVICE_REPORTED`` or ``CARRIER_CORROBORATED`` value is never presented as observed by
OneTime.
"""

from __future__ import annotations

from typing import Any

PROVENANCE = "com.onetime.provenance"
IDENTITY = "com.onetime.identity"
CAPTURE = "com.onetime.capture"
PLACE = "stds.schema-org.Place"
EXIF = "stds.exif"

DEVICE_ASSURANCE = {
    0: "No acceptable attestation could be obtained from the platform",
    1: "Possession of the app installation's key proven; hardware protection not established",
    2: "Android: a validated attestation chain shows the key is in the Trusted Execution Environment",
    3: "Android: a validated attestation chain shows the key is in StrongBox",
    4: "Attestation evidence was supplied and rejected",
    5: "iPhone: an Apple App Attest attestation binds the Secure Enclave key to a genuine OneTime app",
}
PLATFORM_INTEGRITY = {0: "not checked", 1: "verified", 2: "failed", 3: "unavailable",
                      4: "unsupported", 5: "error"}

# --- identity disclosure (provenance schema v5) ---------------------------------------------
DISCLOSURE_VOCABULARY = "onetime.identity-disclosure.v1"
INCLUDED = "INCLUDED"
OMITTED_BY_USER_SETTING = "OMITTED_BY_USER_SETTING"
DISCLOSURE_POLICIES = (INCLUDED, OMITTED_BY_USER_SETTING)
SNAPSHOT_VERSION = 3
DISCLOSURE_KEY = "social_identity_disclosure"


def active_assertions(manifest_json: dict[str, Any]) -> dict[str, Any]:
    """``{label: data}`` for the active manifest's assertions, as the C2PA validator read them.

    A label that appears twice is refused (returned under the key ``"__duplicate__"``) because
    two statements with one name is ambiguous.
    """
    manifests = manifest_json.get("manifests") or {}
    active = manifests.get(manifest_json.get("active_manifest")) or {}
    found: dict[str, Any] = {}
    for entry in active.get("assertions") or []:
        if not isinstance(entry, dict):
            continue
        label = entry.get("label")
        if not isinstance(label, str):
            continue
        if label in found:
            found.setdefault("__duplicate__", []).append(label)
            continue
        found[label] = entry.get("data")
    return found


def disclosure(provenance: dict[str, Any] | None,
               identity: dict[str, Any] | None) -> tuple[str | None, bool, str | None]:
    """``(policy, claim_level, problem)``; any ``problem`` is a verification failure.

    Provenance v5 carries the creator's choice to include or omit connected accounts inside
    the claim (``social_identity_disclosure``). The ``com.onetime.identity`` assertion must
    agree with it, so an identity cannot be stripped to make the creator appear to have chosen
    omission, and an omission cannot be made to look like "no accounts".
    """
    snapshot = (identity or {}).get("capture_identity")
    snapshot = snapshot if isinstance(snapshot, dict) else None
    accounts = (identity or {}).get("linked_accounts") or []

    claim_policy: str | None = None
    version = _schema_version((provenance or {}).get("schema"))
    if version is not None and version >= 5:
        declared = (provenance or {}).get(DISCLOSURE_KEY)
        if declared is None:
            return None, False, "disclosure_statement_missing"
        if not isinstance(declared, dict) or set(declared) != {"policy", "vocabulary"} \
                or declared.get("vocabulary") != DISCLOSURE_VOCABULARY \
                or declared.get("policy") not in DISCLOSURE_POLICIES:
            return None, False, "disclosure_statement_unsupported"
        claim_policy = declared["policy"]
        if identity is None or snapshot is None:
            return claim_policy, True, "identity_assertion_missing"
        if snapshot.get("version") != SNAPSHOT_VERSION:
            return claim_policy, True, "identity_snapshot_version"

    if snapshot is None or snapshot.get("version") != SNAPSHOT_VERSION:
        return None, False, None

    policy = snapshot.get("disclosure_policy")
    if policy not in DISCLOSURE_POLICIES or snapshot.get("disclosure_vocabulary") != DISCLOSURE_VOCABULARY:
        return claim_policy, claim_policy is not None, "identity_snapshot_policy"
    if claim_policy is not None and policy != claim_policy:
        return claim_policy, True, "disclosure_policy_mismatch"
    if policy == OMITTED_BY_USER_SETTING:
        if accounts or snapshot.get("identity_count") is not None \
                or snapshot.get("display_source") == "PRIMARY_IDENTITY" \
                or (identity or {}).get("assurance_tier") == "A2":
            return policy, claim_policy is not None, "omitted_identities_present"
    else:
        count = snapshot.get("identity_count")
        if not isinstance(count, int) or isinstance(count, bool) or count != len(accounts):
            return policy, claim_policy is not None, "identity_count_mismatch"
    return policy, claim_policy is not None, None


def _schema_version(schema: Any) -> int | None:
    text = str(schema or "")
    if not text.startswith("onetime.provenance."):
        return None
    head, _, number = text.rpartition(".v")
    return int(number) if head and number.isdigit() else None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def statements(assertions: dict[str, Any]) -> dict[str, Any]:
    """A plain summary of what OneTime signed about the capture, for display."""
    provenance = _dict(assertions.get(PROVENANCE))
    identity = _dict(assertions.get(IDENTITY))
    capture = _dict(assertions.get(CAPTURE))
    out: dict[str, Any] = {}
    if provenance:
        device = _dict(provenance.get("device"))
        platform = _dict(provenance.get("platform_integrity"))
        code = _int(device.get("assurance_code"))
        pcode = _int(platform.get("code"))
        out["provenance"] = {
            "schema": provenance.get("schema"),
            "processing_mode": provenance.get("processing_mode"),
            "capture_kind": provenance.get("capture_kind"),
            "provenance_kind": provenance.get("provenance_kind"),
            "kind_caveat": provenance.get("kind_caveat"),
            "scope_statement": provenance.get("scope_statement"),
            "server_inspected_media": provenance.get("server_inspected_media"),
            "session_issued_at": provenance.get("session_issued_at"),
            "device_assurance": {"code": code, "meaning": DEVICE_ASSURANCE.get(code)}
            if code is not None else None,
            "platform_integrity": {"code": pcode, "meaning": PLATFORM_INTEGRITY.get(pcode)}
            if pcode is not None else None,
            "identity_disclosure": provenance.get(DISCLOSURE_KEY),
        }
        claims = []
        for item in provenance.get("claims") or []:
            if isinstance(item, dict):
                claims.append({k: item.get(k) for k in ("key", "label", "value", "class",
                                                        "source", "precision")})
        out["claims"] = claims
    if capture:
        out["capture"] = {k: capture.get(k) for k in capture
                          if k in ("claimed_time", "time_assurance", "timezone_offset",
                                   "timezone", "timezone_name", "location_disclosure",
                                   "location_assurance", "media_kind", "duration")}
    if identity:
        accounts = []
        for account in identity.get("linked_accounts") or []:
            if isinstance(account, dict):
                accounts.append({k: account.get(k) for k in ("network", "provider", "handle",
                                                             "display_handle", "proof_method",
                                                             "verified_at", "email")
                                 if account.get(k) is not None})
        out["identity"] = {
            "display_name": identity.get("display_name"),
            "assurance_tier": identity.get("assurance_tier"),
            "assurance_wording": identity.get("assurance_wording"),
            "linked_accounts": accounts,
            "disclaimer": identity.get("disclaimer"),
        }
    if isinstance(assertions.get(PLACE), dict):
        out["place"] = assertions[PLACE]
    if isinstance(assertions.get(EXIF), dict):
        gps = {k: v for k, v in assertions[EXIF].items() if "GPS" in str(k)}
        if gps:
            out["exact_location"] = gps
    return out


__all__ = ["CAPTURE", "DEVICE_ASSURANCE", "IDENTITY", "PLATFORM_INTEGRITY", "PROVENANCE",
           "active_assertions", "disclosure", "statements"]
