"""The manifest definitions of the test vectors: OneTime's assertion SHAPES, synthetic values.

Each definition has the assertions OneTime puts in a device-attested capture, in OneTime's
order -- ``c2pa.actions.v2``, ``com.onetime.provenance``, ``com.onetime.identity``,
``com.onetime.capture``, ``stds.schema-org.CreativeWork`` and the hard binding last -- with
values that are obviously synthetic: a "Test Creator (synthetic)" display name, test session
ids, no location (``location_disclosure`` "none"), fixed digests derived from labels.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Any

from tv_cose import DECLARATION

ZERO_DIGEST = "sha256:" + "0" * 64
DIGITAL_CAPTURE = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
GENERATOR = {"name": "onetime-protocol test vectors (synthetic)", "version": "0.1.0"}
SESSION_ID = "vs_TEST_ONLY_synthetic_0001"
ISSUED_AT = "2026-01-01T00:00:00Z"
DISPLAY_NAME = "Test Creator (synthetic)"
DISCLOSURE_VOCABULARY = "onetime.identity-disclosure.v1"
SCHEMA_V4 = "onetime.provenance.device-attested.v4"
SCHEMA_V5 = "onetime.provenance.device-attested.v5"
BMFF_EXCLUSIONS: list[dict[str, Any]] = [
    {"xpath": "/uuid", "data": [{"offset": 8, "value": list(
        bytes.fromhex("d8fec3d61b0e483c92975828877ec481"))}]},
    {"xpath": "/ftyp"},
    {"xpath": "/mfra"},
    {"xpath": "/mdat", "subset": [{"offset": 16, "length": 0}]},
]


def digest_of(label: str) -> str:
    return "sha256:" + hashlib.sha256(b"TEST-ONLY synthetic digest: " + label.encode()).hexdigest()


def _claim(key: str, label: str, value: Any, klass: str, source: str) -> dict[str, Any]:
    labels = {"SYSTEM_DERIVED": "System-derived", "DEVICE_REPORTED": "Device-reported"}
    return {"key": key, "label": label, "value": value, "class": klass,
            "class_label": labels[klass], "source": source,
            "authenticated": klass == "SYSTEM_DERIVED", "precision": None}


CLAIMS = [
    _claim("os_version", "os_version", "TestOS 1.0 (synthetic)", "SYSTEM_DERIVED",
           "device.platform"),
    _claim("app_version", "app_version", "0.0.0-test", "SYSTEM_DERIVED", "onetime.app"),
    _claim("device_assurance", "Device key assurance", "REGISTERED_KEY", "SYSTEM_DERIVED",
           "onetime.server"),
    _claim("platform_integrity", "Platform integrity", "NOT_CONFIGURED", "SYSTEM_DERIVED",
           "onetime.server"),
    _claim("verification_session_issued_at", "Verification started", ISSUED_AT,
           "SYSTEM_DERIVED", "onetime.server"),
    _claim("device_reported_capture_time", "Device-reported capture time",
           "2026-01-01T00:00:00.000Z", "DEVICE_REPORTED", "device.clock"),
    _claim("location_assurance", "Location assurance", "NOT_DISCLOSED", "SYSTEM_DERIVED",
           "onetime.capture"),
]
CLASSIFICATION_POLICY = {
    "SYSTEM_DERIVED": "TEST VECTOR (synthetic): collected by the capture pipeline and covered "
                      "by the signature.",
    "DEVICE_REPORTED": "TEST VECTOR (synthetic): reported by the capturing device; signed as "
                       "reported, not observed.",
}


def provenance(*, schema: str, kid: str, disclosure: str | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "schema": schema,
        "version": 1,
        "provenance_kind": "CAPTURE",
        "kind_caveat": "TEST VECTOR (synthetic). Not a OneTime capture.",
        "claims": copy.deepcopy(CLAIMS),
        "classification_policy": dict(CLASSIFICATION_POLICY),
        "scope_statement": "TEST VECTOR (synthetic). A verified file shows where it came from "
                           "and that it is unchanged, not that what it shows is true.",
        "verification_session": SESSION_ID,
        "processing_mode": "DEVICE_ATTESTED",
        "capture_kind": "CAPTURE",
        "policy_version": "test-policy-v1",
        "media_hash_policy": "onetime.media-hash.2026-10.v1",
        "session_issued_at": ISSUED_AT,
        "server_inspected_media": False,
        "device": {"assurance_code": 1, "assurance_vocabulary": "onetime.device-assurance.v1",
                   "key_fingerprint": digest_of("device key fingerprint"),
                   "evidence_digest": digest_of("device evidence")},
        "platform_integrity": {"code": 0, "vocabulary": "onetime.platform-integrity.v1",
                               "evidence_digest": ZERO_DIGEST},
        "protection": {"post_quantum": dict(DECLARATION, kid=kid)},
        "capture_evidence_digest": digest_of("capture evidence"),
    }
    if disclosure is not None:
        statement["social_identity_disclosure"] = {"policy": disclosure,
                                                   "vocabulary": DISCLOSURE_VOCABULARY}
    return statement


def identity(*, policy: str) -> dict[str, Any]:
    """The ``com.onetime.identity`` assertion with a version-3 capture identity snapshot."""
    snapshot: dict[str, Any] = {
        "version": 3,
        "snapshot_id": "cis_TEST_ONLY_0001",
        "as_of": ISSUED_AT,
        "as_of_basis": "VERIFICATION_START",
        "relation": "captured_by",
        "provenance_kind": "CAPTURE",
        "account_authenticated": True,
        "display_source": "ONETIME_ACCOUNT",
        "account_reference": None,
        "reference_version": None,
        "inclusion_rule": "OMITTED_BY_USER_SETTING",
        "disclosure_policy": policy,
        "disclosure_vocabulary": DISCLOSURE_VOCABULARY,
    }
    accounts: list[dict[str, Any]] = []
    tier, evidence, wording, disclaimer = ("A1", "Authenticated OneTime account",
                                           "Signed by OneTime account", None)
    if policy == "INCLUDED":
        accounts = [{
            "provider": "example",
            "handle": "@test_creator_synthetic",
            "control_verified": True,
            "assurance": "account_control",
            "proof_method": "oauth2",
            "verified_at": ISSUED_AT,
            "expires_at": None,
            "account_reference": None,
            "reference_version": None,
            "display_name": DISPLAY_NAME,
            "primary": True,
            "linked_at": ISSUED_AT,
        }]
        snapshot.update({"display_source": "PRIMARY_IDENTITY", "identity_count": len(accounts),
                         "inclusion_rule": "ALL_CONNECTED"})
        tier = "A2"
        evidence = "Supported OAuth/challenge proving control of a named social account"
        wording = "Control of @test_creator_synthetic verified"
        disclaimer = "Proof of social-account control is not legal-identity verification."
    return {
        "display_name": DISPLAY_NAME,
        "assurance_tier": tier,
        "assurance_evidence": evidence,
        "assurance_wording": wording,
        "organization": None,
        "credential_issuer": None,
        "linked_accounts": accounts,
        "capture_identity": snapshot,
        "disclaimer": disclaimer,
    }


CAPTURE = {
    "provenance_kind": "CAPTURE",
    "capture_session_id": SESSION_ID,
    "device": None,
    "workflow": None,
    "claimed_time": None,
    "trusted_timestamp": None,
    "time_assurance": "DEVICE_CLAIMED",
    "capture_timezone_id": "UTC",
    "capture_timezone_offset_minutes": 0,
    "key_assurance": "software_key_storage",
    "offline_signed": False,
    "location_present": False,
    "location_disclosure": "none",
    "location_assurance": None,
    "location_city": None,
    "location_country": None,
    "location_precision": None,
    "location_horizontal_accuracy_m": None,
}

CREATIVE_WORK = {"@context": "https://schema.org", "@type": "CreativeWork",
                 "author": [{"@type": "Person", "name": DISPLAY_NAME}]}


def jpeg_binding(*, placeholder_offset: int, slot_size: int, digest: bytes) -> dict[str, Any]:
    return {"label": "c2pa.hash.data", "data": {
        "name": "jumbf manifest", "alg": "sha256", "hash": list(digest), "pad": [],
        "exclusions": [{"start": placeholder_offset, "length": slot_size}]}}


def mp4_binding(*, digest: bytes, leaves: list[bytes]) -> dict[str, Any]:
    return {"label": "c2pa.hash.bmff.v3", "data": {
        "name": "jumbf manifest", "alg": "sha256", "hash": list(digest),
        "exclusions": copy.deepcopy(BMFF_EXCLUSIONS),
        "merkle": [{"uniqueId": 0, "localId": 0, "count": len(leaves), "alg": "sha256",
                    "hashes": [list(leaf) for leaf in leaves],
                    "fixedBlockSize": 4 * 1024 * 1024}]}}


def definition(*, media_type: str, provenance_data: dict[str, Any],
               identity_data: dict[str, Any], binding: dict[str, Any]) -> dict[str, Any]:
    return {
        "claim_generator_info": [dict(GENERATOR)],
        "title": "Test capture (synthetic)",
        "format": media_type,
        "assertions": [
            {"label": "c2pa.actions.v2", "data": {"actions": [{
                "action": "c2pa.created", "digitalSourceType": DIGITAL_CAPTURE,
                "softwareAgent": GENERATOR["name"]}]}},
            {"label": "com.onetime.provenance", "data": provenance_data},
            {"label": "com.onetime.identity", "data": identity_data},
            {"label": "com.onetime.capture", "data": dict(CAPTURE)},
            {"label": "stds.schema-org.CreativeWork", "kind": "Json", "data": CREATIVE_WORK},
            binding,
        ],
    }
