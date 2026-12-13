#!/usr/bin/env python3
"""Generate the TEST-ONLY test vectors for the OneTime verifier.

    python tools/generate_test_vectors.py --out test-vectors

Writes (and only writes) these parts of ``--out``:

    keys/          TEST-ONLY private keys and certificates (created once, then reused)
    trust/         a test trust directory: trust.json (onetime.verifier-trust/1, profile "test"),
                   root-ca.pem, signer certificates, pq-trust-bundle.json
    media/valid/   signed files that must verify against trust/
    media/invalid/ files that must not, one defect each
    archives/      ZIP cases
    expected.json  the expected verdict and check statuses of every vector

``n1p/`` is never touched. Every valid vector is read back with c2pa-rs (the test root as the
ONLY manifest trust anchor, no TSA anchors, no remote fetch, no OCSP) and its ML-DSA-65
countersignature is verified independently; the generator fails if any valid vector does not
validate or any invalid vector does not show its defect.

Determinism: keys, certificates, trust files, the base media and every ZIP layout are
byte-identical across runs. Signed media are not: c2pa-rs puts a random manifest label,
instance id and per-assertion salt in every manifest, and ML-DSA-65 signing is randomised
(hedged). ES256 signatures are deterministic (RFC 6979) but sign those changing claims.
Re-running replaces every signed file and its digest; the verdicts never change.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import tv_c2pa
import tv_cose
import tv_jumbf
import tv_manifest
import tv_media
import tv_pki
import tv_sign
import tv_zip

FORMAT = "onetime.test-vectors/1"
VERIFY_AT = "2026-12-12T00:00:00Z"
BUNDLE_ISSUED_AT = "2026-01-01T00:00:00Z"
COMPROMISED_AT = "2026-06-01T00:00:00Z"
SHARE_MS = 1767225600000          # 2026-01-01T00:00:00Z, the media name inside the ZIPs
ACTIVE, STANDBY = "mldsa65-provenance-active", "mldsa65-provenance-standby"
COMPROMISED, UNTRUSTED = "mldsa65-provenance-compromised", "mldsa65-untrusted"
REGISTRATION = "mldsa65-registration"
JPEG, MP4 = "image/jpeg", "video/mp4"
OMITTED, INCLUDED = "OMITTED_BY_USER_SETTING", "INCLUDED"
PASS, FAIL, NOT_AVAILABLE = "PASS", "FAIL", "NOT_AVAILABLE"
INDETERMINATE, UNSUPPORTED = "INDETERMINATE", "UNSUPPORTED"

#: The checks of a file that must verify (v5 adds identity.disclosure).
VALID_CHECKS = {
    "input.format": PASS, "credentials.present": PASS, "credentials.structure": PASS,
    "media.integrity": PASS, "signature.classical": PASS, "assertions.integrity": PASS,
    "certificate.chain": PASS, "certificate.validity": PASS, "signature.post_quantum": PASS,
    "device.attestation": NOT_AVAILABLE, "timestamp.trusted": NOT_AVAILABLE,
}
READABLE = {"input.format": PASS, "credentials.present": PASS, "credentials.structure": PASS}
CLASSICAL_OK = dict(READABLE, **{"media.integrity": PASS, "signature.classical": PASS,
                                 "assertions.integrity": PASS, "certificate.chain": PASS,
                                 "certificate.validity": PASS})

KEYS_README = """# TEST-ONLY keys -- NOT ONETIME

Every private key in this folder is a TEST key, published on purpose so that anyone can make new
test vectors. Each one is derived from a fixed public label (see `tools/tv_pki.py`); knowing it
proves nothing. Every certificate subject here contains `TEST ONLY - NOT ONETIME`.

- Never use these keys to sign anything real.
- Never add `TEST-ONLY-root-ca.cert.pem` (or anything else here) to a production trust store.
- A file that verifies against `../trust/` says nothing about OneTime: the verifier prints a
  loud warning whenever a non-production trust directory is selected.

| File | What it is |
| --- | --- |
| `TEST-ONLY-root-ca.*` | Test root CA (P-256, CA:TRUE). The only root in `../trust/`. |
| `TEST-ONLY-signer.*` | Pinned test signer: ES256, EKU emailProtection + documentSigning. |
| `TEST-ONLY-signer-expired.*` | Pinned test signer, valid only 2020-01-01 to 2021-01-01. |
| `TEST-ONLY-signer-unpinned.*` | Issued by the test root but NOT pinned in `../trust/`. |
| `TEST-ONLY-other-root-ca.*`, `TEST-ONLY-other-signer.*` | A root and signer in no trust directory. |
| `TEST-ONLY-mldsa65-provenance-active.key.pem` | ML-DSA-65 provenance key, `active` in the test bundle. |
| `TEST-ONLY-mldsa65-provenance-standby.key.pem` | ML-DSA-65 provenance key, `standby` in the test bundle. |
| `TEST-ONLY-mldsa65-provenance-compromised.key.pem` | ML-DSA-65 provenance key, `compromised`. |
| `TEST-ONLY-mldsa65-untrusted.key.pem` | ML-DSA-65 key in no bundle. |
| `TEST-ONLY-mldsa65-registration.key.pem` | ML-DSA-65 `registration` key: never valid for media. |
"""

TEST_README_MD = (
    "# TEST VECTOR (synthetic)\n\n"
    "This archive is a test vector for the OneTime verifier. It has the layout of a OneTime\n"
    "share ZIP (the media first, then this README), but the media inside was signed with\n"
    "TEST-ONLY keys. It is not OneTime's README and it is not evidence.\n")


# ======================================================================================
# The context: keys, trust and how to sign
# ======================================================================================

@dataclass
class Vector:
    id: str
    file: str
    kind: str                                  # media | archive
    description: str
    expected_verdict: str
    expected_checks: dict[str, str]
    data: bytes
    media_type: str | None = None
    expected_not_pass: list[str] = field(default_factory=list)
    verify_at: str | None = None
    notes: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    observed: dict[str, Any] = field(default_factory=dict)


class Generator:
    def __init__(self, out: Path) -> None:
        self.out = out
        self.pki = tv_pki.load_or_create(out / "keys")
        (out / "keys" / "README.md").write_text(KEYS_README, encoding="utf-8", newline="\n")
        self.root_pem = self.pki.credentials["root-ca"].certificate_pem.decode("ascii")
        self.base_jpeg = tv_media.synthetic_jpeg()
        self.vectors: list[Vector] = []
        self.cache: dict[str, bytes] = {}

    # -- trust -------------------------------------------------------------------------
    def write_trust(self) -> None:
        trust_dir = self.out / "trust"
        trust_dir.mkdir(parents=True, exist_ok=True)
        creds = self.pki.credentials
        (trust_dir / "root-ca.pem").write_bytes(creds["root-ca"].certificate_pem)
        pinned = [("signer", "test-pq-v1"), ("signer-expired", "test-pq-expired-v1")]
        signers = []
        for name, profile in pinned:
            cred = creds[name]
            (trust_dir / f"{name}.pem").write_bytes(cred.certificate_pem)
            signers.append({
                "certificate_sha256": cred.certificate_sha256, "generation": "pq",
                "profile_id": profile, "subject": cred.certificate.subject.rfc4514_string(),
                "certificate": f"{name}.pem",
                "not_before": tv_pki.rfc3339(cred.certificate.not_valid_before_utc),
                "not_after": tv_pki.rfc3339(cred.certificate.not_valid_after_utc)})
        trust = {
            "format": "onetime.verifier-trust/1",
            "profile": "test",
            "environment": "test",
            "description": "TEST ONLY - NOT ONETIME. Synthetic trust material for the test "
                           "vectors in this repository. Never trust it outside tests.",
            "c2pa": {"roots": ["root-ca.pem"], "signers": signers},
            "pq_bundle": "pq-trust-bundle.json",
            "n1p": None,
        }

        def key(name: str, purpose: str, status: str, **times: str | None) -> dict[str, Any]:
            public = self.pki.pq_public(name)
            return {"kid": tv_cose.kid_text(tv_cose.kid_for(public)), "purpose": purpose,
                    "algorithm": "ML-DSA-65", "cose_alg": tv_cose.ML_DSA_65,
                    "public_key": base64.b64encode(public).decode("ascii"), "status": status,
                    "signing_not_before": times.get("signing_not_before"),
                    "signing_not_after": times.get("signing_not_after"),
                    "compromised_at": times.get("compromised_at")}

        bundle = {
            "format": "onetime.pq-trust-bundle/1",
            "bundle_id": "test-vectors-1",
            "environment": "test",
            "issued_at": BUNDLE_ISSUED_AT,
            "note": "TEST ONLY - NOT ONETIME. Synthetic post-quantum trust bundle for the test "
                    "vectors.",
            "keys": [
                key(ACTIVE, "provenance", "active", signing_not_before=BUNDLE_ISSUED_AT),
                key(STANDBY, "provenance", "standby"),
                key(COMPROMISED, "provenance", "compromised",
                    signing_not_before=BUNDLE_ISSUED_AT, compromised_at=COMPROMISED_AT),
                key(REGISTRATION, "registration", "active", signing_not_before=BUNDLE_ISSUED_AT),
            ],
            "classical_signers": [{"certificate_sha256": creds[name].certificate_sha256,
                                   "generation": "pq", "profile_id": profile}
                                  for name, profile in pinned],
            "legacy_closure": None,
        }
        for name, document in (("trust.json", trust), ("pq-trust-bundle.json", bundle)):
            (trust_dir / name).write_text(json.dumps(document, indent=2) + "\n",
                                          encoding="utf-8", newline="\n")

    # -- signing -----------------------------------------------------------------------
    def kid(self, name: str) -> bytes:
        return tv_cose.kid_for(self.pki.pq_public(name))

    def countersigner(self, name: str | None) -> tv_sign.Finish | None:
        if name is None:
            return None
        key = self.pki.ml_dsa[name]
        return lambda cose, claim, label: tv_cose.countersign(cose, claim=claim,
                                                              manifest_label=label,
                                                              private_key=key)

    def definition_for(self, media_type: str, *, schema: str, declared: str,
                       claim_disclosure: str | None, snapshot: str,
                       ) -> Callable[[dict[str, Any]], dict[str, Any]]:
        provenance = tv_manifest.provenance(schema=schema,
                                            kid=tv_cose.kid_text(self.kid(declared)),
                                            disclosure=claim_disclosure)
        identity = tv_manifest.identity(policy=snapshot)
        return lambda binding: tv_manifest.definition(media_type=media_type,
                                                      provenance_data=provenance,
                                                      identity_data=identity, binding=binding)

    def sign(self, media_type: str = JPEG, *, schema: str = tv_manifest.SCHEMA_V4,
             declared: str = ACTIVE, countersign_with: str | None = ACTIVE,
             claim_disclosure: str | None = None, snapshot: str = OMITTED,
             signer: str = "signer", base: bytes | None = None,
             finish: tv_sign.Finish | None = None) -> bytes:
        cred = self.pki.credentials[signer]
        definition = self.definition_for(media_type, schema=schema, declared=declared,
                                         claim_disclosure=claim_disclosure, snapshot=snapshot)
        finish = finish or self.countersigner(countersign_with)
        if media_type == JPEG:
            return tv_sign.sign_jpeg(self.base_jpeg if base is None else base, definition,
                                     key=cred.key, chain_pem=cred.chain_pem, finish=finish)
        return tv_sign.sign_mp4(definition, key=cred.key, chain_pem=cred.chain_pem,
                                finish=finish)

    def sign_expired(self) -> bytes:
        """A file signed by the pinned EXPIRED signer.

        c2pa-rs refuses to sign with a certificate that is not valid at signing time, so the
        manifest is first signed with a stand-in certificate for the SAME key (valid now,
        never published), then the claim signature's protected header gets the real expired
        certificate and is re-signed with ES256 over the unchanged claim -- exactly what
        signing while the certificate was valid would have produced -- and countersigned.
        """
        expired = self.pki.credentials["signer-expired"]
        root = self.pki.credentials["root-ca"]
        standin = _standin_certificate(expired, root)
        standin_der = standin.public_bytes(serialization.Encoding.DER)
        expired_der = expired.certificate.public_bytes(serialization.Encoding.DER)
        active = self.pki.ml_dsa[ACTIVE]

        def finish(cose: bytes, claim: bytes, label: str) -> bytes:
            parsed = tv_cose.parse_claim_signature(cose)
            old, new = tv_cose.encode(standin_der), tv_cose.encode(expired_der)
            if parsed.protected.count(old) != 1:
                raise RuntimeError("stand-in certificate not found in the protected header")
            protected = parsed.protected.replace(old, new)
            to_sign = tv_cose.encode(["Signature1", protected, b"", claim])
            r, s = decode_dss_signature(expired.key.sign(
                to_sign, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
            resigned = tv_cose.ClaimSignature(protected=protected,
                                              target_signature=r.to_bytes(32, "big")
                                              + s.to_bytes(32, "big"),
                                              entries=parsed.entries)
            rebuilt = tv_cose.build_same_length(cose, resigned, tv_cose.kept_entries(parsed))
            return tv_cose.countersign(rebuilt, claim=claim, manifest_label=label,
                                       private_key=active)

        chain = standin.public_bytes(serialization.Encoding.PEM) + root.certificate_pem
        definition = self.definition_for(JPEG, schema=tv_manifest.SCHEMA_V4, declared=ACTIVE,
                                         claim_disclosure=None, snapshot=OMITTED)
        return tv_sign.sign_jpeg(self.base_jpeg, definition, key=expired.key, chain_pem=chain,
                                 finish=finish)

    def add(self, vector: Vector) -> None:
        self.vectors.append(vector)


def _standin_certificate(expired: tv_pki.Credential, root: tv_pki.Credential) -> Any:
    from cryptography import x509

    builder = (x509.CertificateBuilder()
               .subject_name(expired.certificate.subject)
               .issuer_name(root.certificate.subject)
               .public_key(expired.key.public_key())
               .serial_number(expired.certificate.serial_number + 2)
               .not_valid_before(tv_pki.utc("2025-01-01T00:00:00Z"))
               .not_valid_after(tv_pki.utc("2045-01-01T00:00:00Z")))
    for extension in expired.certificate.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    return builder.sign(root.key, hashes.SHA256(), ecdsa_deterministic=True)


# ======================================================================================
# Byte-level edits used by the invalid vectors
# ======================================================================================

def flip_scan_byte(data: bytes) -> bytes:
    """One byte of JPEG entropy-coded data changed (never creating or breaking a marker)."""
    sos = next(s for s in tv_jumbf.jpeg_segments(data) if s.marker == 0xDA).start
    length = int.from_bytes(data[sos + 2:sos + 4], "big")
    start, end = sos + 2 + length, len(data) - 2
    at = start + (end - start) // 2
    while data[at] in (0xFF, 0xFE) or data[at - 1] == 0xFF:
        at += 1
    out = bytearray(data)
    out[at] ^= 0x01
    return bytes(out)


def flip_mdat_byte(data: bytes) -> bytes:
    mdat = next(b for b in tv_jumbf.boxes(data) if b.kind == "mdat")
    at = mdat.start + mdat.header + (mdat.end - mdat.start - mdat.header) // 2
    out = bytearray(data)
    out[at] ^= 0x01
    return bytes(out)


def change_in_store(data: bytes, old: bytes, new: bytes) -> bytes:
    return tv_jumbf.replace_once(data, old, new)


def strip_app11(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    for segment in tv_jumbf.jpeg_app11_segments(data):
        out += data[pos:segment.start]
        pos = segment.end
    return bytes(out + data[pos:])


def corrupt_jumbf_length(data: bytes) -> bytes:
    """The LBox of the active manifest's assertion store set past the end of its parent."""
    store = tv_jumbf.jpeg_store(data)
    _, manifest = tv_jumbf.manifests(store)[-1]
    target = next(c for c in tv_jumbf.children(store, manifest)
                  if c.kind == "jumb" and tv_jumbf.superbox_label(store, c) == "c2pa.assertions")
    header = store[target.start:target.start + 8]
    window = store[target.start:target.start + 64]
    corrupted = (0x7FFFFF00).to_bytes(4, "big") + header[4:] + window[8:]
    return change_in_store(data, window, corrupted)


def app11_segments_for(store: bytes, instance: int) -> bytes:
    """A JUMBF store as JPEG APP11 segments with JPEG-XT box instance number ``instance``."""
    lbox_tbox = store[:8]
    out = bytearray()
    pos, sequence = 0, 1
    while pos < len(store):
        # The first segment starts with the box's own LBox/TBox; each continuation repeats it.
        prefix = b"" if sequence == 1 else lbox_tbox
        room = 65533 - 8 - len(prefix)
        chunk = store[pos:pos + room]
        body = (b"JP" + instance.to_bytes(2, "big") + sequence.to_bytes(4, "big") + prefix
                + chunk)
        out += b"\xff\xeb" + (len(body) + 2).to_bytes(2, "big") + body
        pos += len(chunk)
        sequence += 1
    return bytes(out)


def rebuild_unprotected(cose: bytes, *, drop: tuple[Any, ...] = (),
                        add: list[bytes] | None = None) -> bytes:
    parsed = tv_cose.parse_claim_signature(cose)
    return tv_cose.build_same_length(cose, parsed,
                                     tv_cose.kept_entries(parsed, drop) + list(add or []))


def countersignature_entry_value(cose: bytes) -> bytes:
    parsed = tv_cose.parse_claim_signature(cose)
    return next(v for key, _, v in parsed.entries if key == tv_cose.COUNTERSIGNATURE_LABEL)


# ======================================================================================
# The generator's own checks
# ======================================================================================

def disclosure_problem(provenance: dict[str, Any] | None,
                       identity: dict[str, Any] | None) -> str | None:
    """OneTime's identity-disclosure consistency rule, for the generator's self-check."""
    vocabulary = "onetime.identity-disclosure.v1"
    policies = (INCLUDED, OMITTED)
    schema = str((provenance or {}).get("schema") or "")
    version = int(schema.rsplit(".v", 1)[1]) if ".v" in schema else 0
    snapshot = (identity or {}).get("capture_identity")
    snapshot = snapshot if isinstance(snapshot, dict) else None
    accounts = (identity or {}).get("linked_accounts") or []
    claim_policy = None
    if version >= 5:
        declared = (provenance or {}).get("social_identity_disclosure")
        if declared is None:
            return "disclosure_statement_missing"
        if not isinstance(declared, dict) or set(declared) != {"policy", "vocabulary"} \
                or declared.get("vocabulary") != vocabulary or declared.get("policy") not in policies:
            return "disclosure_statement_unsupported"
        claim_policy = declared["policy"]
        if snapshot is None:
            return "identity_assertion_missing"
        if snapshot.get("version") != 3:
            return "identity_snapshot_version"
    if snapshot is None or snapshot.get("version") != 3:
        return None
    policy = snapshot.get("disclosure_policy")
    if policy not in policies or snapshot.get("disclosure_vocabulary") != vocabulary:
        return "identity_snapshot_policy"
    if claim_policy is not None and policy != claim_policy:
        return "disclosure_policy_mismatch"
    if policy == OMITTED:
        if accounts or snapshot.get("identity_count") is not None \
                or snapshot.get("display_source") == "PRIMARY_IDENTITY" \
                or (identity or {}).get("assurance_tier") == "A2":
            return "omitted_identities_present"
    elif snapshot.get("identity_count") != len(accounts):
        return "identity_count_mismatch"
    return None


def pq_status(gen: Generator, data: bytes, media_type: str) -> str:
    """The generator's own post-quantum verdict (OneTime's policy, simplified to what the
    vectors exercise): VALID or the failure name."""
    try:
        store = tv_jumbf.store_of(data, media_type)
        active = tv_jumbf.active_manifest(store)
        parsed = tv_cose.parse_claim_signature(active.signature)
    except Exception:  # noqa: BLE001
        return "MALFORMED"
    report = tv_c2pa.read(data, media_type, gen.root_pem)
    manifest = (report.get("manifests") or {}).get(report.get("active_manifest"), {})
    provenance: dict[str, Any] = next((a.get("data") for a in manifest.get("assertions", [])
                                       if a.get("label") == "com.onetime.provenance"), {})
    declared = ((provenance or {}).get("protection") or {}).get("post_quantum", {}).get("kid")
    keys = [key for key, _, _ in parsed.entries]
    if tv_cose.COUNTERSIGNATURE0_LABEL in keys:
        return "MALFORMED"
    if tv_cose.COUNTERSIGNATURE_LABEL not in keys:
        return "MISSING"
    if keys.count(tv_cose.COUNTERSIGNATURE_LABEL) != 1:
        return "MALFORMED"
    value = cbor2.loads(countersignature_entry_value(active.signature))
    if not (isinstance(value, list) and len(value) == 3 and isinstance(value[0], bytes)):
        return "MALFORMED"
    header = cbor2.loads(value[0])
    kid = tv_cose.kid_text(header.get(4, b""))
    if kid != declared:
        return "COMMITMENT_MISMATCH"
    bundle = json.loads((gen.out / "trust" / "pq-trust-bundle.json").read_text("utf-8"))
    entry = next((k for k in bundle["keys"] if k["kid"] == kid
                  and k["purpose"] == "provenance"), None)
    if entry is None:
        return "UNTRUSTED_KEY"
    if entry["status"] == "compromised":
        return "KEY_COMPROMISED"
    ok = tv_cose.verify_countersignature(active.signature, claim=active.claim,
                                         manifest_label=active.label,
                                         public_key_raw=base64.b64decode(entry["public_key"]))
    return "VALID" if ok else "INVALID"


def observe(gen: Generator, vector: Vector) -> None:
    if vector.kind == "archive":
        return                       # c2pa-rs does not open ZIPs; the media inside is checked
    if vector.media_type not in (JPEG, MP4):
        report = tv_c2pa.read(vector.data, vector.media_type or "application/octet-stream",
                              gen.root_pem)
        vector.observed = {"c2pa_rs": tv_c2pa.summarize(report)}
        return
    report = tv_c2pa.read(vector.data, vector.media_type, gen.root_pem)
    observed: dict[str, Any] = {"c2pa_rs": tv_c2pa.summarize(report)}
    if "error" not in report:
        observed["post_quantum"] = pq_status(gen, vector.data, vector.media_type)
        manifest = report["manifests"][report["active_manifest"]]
        found = {a["label"]: a.get("data") for a in manifest.get("assertions", [])}
        observed["identity_disclosure_problem"] = disclosure_problem(
            found.get("com.onetime.provenance"), found.get("com.onetime.identity"))
        observed["manifest_count"] = len(report.get("manifests") or {})
    vector.observed = observed


def require(condition: bool, vector: Vector, what: str) -> None:
    if not condition:
        raise SystemExit(f"vector {vector.id}: {what}\nobserved: "
                         f"{json.dumps(vector.observed, indent=1)}")


def check_vector(vector: Vector) -> None:
    """Fail the generator unless the vector shows exactly what it is meant to."""
    c2pa = vector.observed.get("c2pa_rs", {})
    state, failures = c2pa.get("validation_state"), set(c2pa.get("failure_codes") or [])
    pq = vector.observed.get("post_quantum")
    expect = vector.extra.get("self_check")
    if vector.expected_verdict == "VERIFIED":
        require(state == "Trusted" and not failures, vector, "c2pa-rs must report Trusted")
        require(pq == "VALID", vector, "the ML-DSA-65 countersignature must verify")
        require(vector.observed.get("identity_disclosure_problem") is None, vector,
                "identity disclosure must be consistent")
        require(vector.observed.get("manifest_count") == 1, vector, "one manifest")
        return
    if expect == "data_hash":
        require("assertion.dataHash.mismatch" in failures, vector, "data hash mismatch expected")
    elif expect == "bmff_hash":
        require(any(c.startswith("assertion.bmffHash.mismatch") for c in failures), vector,
                "BMFF hash mismatch expected")
    elif expect == "assertion_hash":
        require("assertion.hashedURI.mismatch" in failures, vector, "assertion mismatch expected")
    elif expect == "no_manifest":
        require("reader_error" in c2pa, vector, "c2pa-rs must find no manifest")
    elif expect and expect.startswith("pq:"):
        require(state == "Trusted" and not failures, vector,
                "the classical layer must stay intact")
        require(pq == expect[3:], vector, f"post-quantum {expect[3:]} expected")
    elif expect == "untrusted_root":
        require("signingCredential.untrusted" in failures, vector, "untrusted signer expected")
        require(pq == "VALID", vector, "only the classical signer may be wrong")
    elif expect == "unpinned":
        require(state == "Trusted" and pq == "VALID", vector,
                "c2pa-rs must accept the chain; only the pin may be missing")
    elif expect == "expired":
        require("signingCredential.expired" in failures, vector, "expired signer expected")
        require(pq == "VALID", vector, "only the certificate validity may be wrong")
    elif expect == "disclosure":
        require(state == "Trusted" and pq == "VALID", vector, "signatures must be intact")
        require(vector.observed.get("identity_disclosure_problem") is not None, vector,
                "an identity-disclosure inconsistency expected")
    elif expect == "unreadable":
        require("reader_error" in c2pa or bool(failures), vector,
                "c2pa-rs must not read this cleanly")
    elif expect == "pq_malformed":
        require(pq in (None, "MALFORMED"), vector, "a malformed countersignature expected")
        parsed = tv_cose.parse_claim_signature(
            tv_jumbf.active_manifest(tv_jumbf.jpeg_store(vector.data)).signature)
        require([k for k, _, _ in parsed.entries].count(11) == 2, vector, "two label-11 keys")
    elif expect == "two_stores":
        groups = {vector.data[s.start + 6:s.start + 8]
                  for s in tv_jumbf.jpeg_app11_segments(vector.data)}
        require(len(groups) == 2, vector, "two APP11 JUMBF groups expected")
    elif expect is not None:
        raise SystemExit(f"unknown self-check {expect}")


# ======================================================================================
# The vectors
# ======================================================================================

def media_vectors(gen: Generator) -> None:
    v5_checks = dict(VALID_CHECKS, **{"identity.disclosure": PASS})

    jpeg_v4 = gen.sign()
    gen.cache["jpeg-v4"] = jpeg_v4
    gen.add(Vector("valid-jpeg-v4", "media/valid/jpeg-v4.jpg", "media",
                   "JPEG, provenance v4, signed by the pinned test signer and countersigned "
                   "with the active ML-DSA-65 provenance key.",
                   "VERIFIED", dict(VALID_CHECKS), jpeg_v4, JPEG))
    gen.add(Vector("valid-jpeg-v5-identity-included", "media/valid/jpeg-v5-identity-included.jpg",
                   "media", "JPEG, provenance v5: the claim states INCLUDED and the identity "
                   "assertion carries one (synthetic) linked account with identity_count 1.",
                   "VERIFIED", dict(v5_checks),
                   gen.sign(schema=tv_manifest.SCHEMA_V5, claim_disclosure=INCLUDED,
                            snapshot=INCLUDED), JPEG))
    gen.add(Vector("valid-jpeg-v5-identity-omitted", "media/valid/jpeg-v5-identity-omitted.jpg",
                   "media", "JPEG, provenance v5: the claim states OMITTED_BY_USER_SETTING and "
                   "the identity assertion carries no account and no identity count.",
                   "VERIFIED", dict(v5_checks),
                   gen.sign(schema=tv_manifest.SCHEMA_V5, claim_disclosure=OMITTED,
                            snapshot=OMITTED), JPEG))
    mp4_v4 = gen.sign(MP4)
    gen.add(Vector("valid-mp4-v4", "media/valid/mp4-v4.mp4", "media",
                   "Non-fragmented MP4 (Motion-JPEG frames, moov after mdat, the C2PA uuid box "
                   "right after ftyp), provenance v4, c2pa.hash.bmff.v3 with one 4 MiB Merkle "
                   "leaf.", "VERIFIED", dict(VALID_CHECKS), mp4_v4, MP4))
    gen.add(Vector("valid-jpeg-v4-standby-key", "media/valid/jpeg-v4-standby-key.jpg", "media",
                   "JPEG, provenance v4, declaring and countersigned with the STANDBY provenance "
                   "key (pre-pinned successor): must verify.", "VERIFIED", dict(VALID_CHECKS),
                   gen.sign(declared=STANDBY, countersign_with=STANDBY), JPEG))

    # -- the media changed ----------------------------------------------------------
    gen.add(Vector("jpeg-image-byte-changed", "media/invalid/jpeg-image-byte-changed.jpg",
                   "media", "valid-jpeg-v4 with one byte of entropy-coded image data changed.",
                   "ALTERED_OR_DAMAGED", dict(READABLE, **{"media.integrity": FAIL}),
                   flip_scan_byte(jpeg_v4), JPEG, extra={"self_check": "data_hash"}))
    gen.add(Vector("mp4-mdat-byte-changed", "media/invalid/mp4-mdat-byte-changed.mp4", "media",
                   "valid-mp4-v4 with one byte inside mdat changed.", "ALTERED_OR_DAMAGED",
                   dict(READABLE, **{"media.integrity": FAIL}), flip_mdat_byte(mp4_v4), MP4,
                   extra={"self_check": "bmff_hash"}))
    gen.add(Vector("jpeg-assertion-byte-changed", "media/invalid/jpeg-assertion-byte-changed.jpg",
                   "media", "valid-jpeg-v4 with one byte changed inside the com.onetime.provenance "
                   "assertion (policy_version \"test-policy-v1\" -> \"test-policy-v2\"; the CBOR "
                   "stays well formed).", "ALTERED_OR_DAMAGED",
                   dict(READABLE, **{"media.integrity": PASS, "assertions.integrity": FAIL}),
                   change_in_store(jpeg_v4, b"test-policy-v1", b"test-policy-v2"), JPEG,
                   extra={"self_check": "assertion_hash"}))
    stripped = strip_app11(jpeg_v4)
    if stripped != gen.base_jpeg:
        raise SystemExit("stripping the manifest did not give back the base image")
    gen.add(Vector("jpeg-no-credentials", "media/invalid/jpeg-no-credentials.jpg", "media",
                   "The same image with its manifest (APP11 segments) removed: byte-identical to "
                   "the unsigned base image.", "NO_CREDENTIALS",
                   {"input.format": PASS}, stripped, JPEG,
                   expected_not_pass=["credentials.present"],
                   extra={"self_check": "no_manifest"}))

    # -- the post-quantum layer -----------------------------------------------------
    pq_checks = dict(CLASSICAL_OK, **{"signature.post_quantum": FAIL})

    #: Post-quantum outcomes that show the file was changed after signing. A countersignature
    #: by a key the bundle does not trust for provenance (unknown, compromised, other purpose)
    #: does not show that: the classical signature, binding and claim are intact, so no
    #: conclusion can be drawn -- INDETERMINATE, never VERIFIED.
    alteration = {"MISSING", "INVALID", "MALFORMED", "COMMITMENT_MISMATCH"}

    def pq_vector(vid: str, description: str, reason: str, data: bytes) -> None:
        verdict = "ALTERED_OR_DAMAGED" if reason in alteration else "INDETERMINATE"
        gen.add(Vector(vid, f"media/invalid/{vid}.jpg", "media", description, verdict,
                       dict(pq_checks), data, JPEG,
                       extra={"self_check": f"pq:{reason}", "post_quantum_reason": reason}))

    def edit_cose(data: bytes, transform: Callable[[bytes], bytes]) -> bytes:
        active = tv_jumbf.active_manifest(tv_jumbf.jpeg_store(data))
        return tv_jumbf.replace_once(data, active.signature, transform(active.signature))

    pq_vector("jpeg-v4-countersignature-removed",
              "valid-jpeg-v4 with the label-11 countersignature removed and the pad restored to "
              "the same length. Both ES256 and the hard binding still verify; the claim "
              "declares post-quantum protection required.", "MISSING",
              edit_cose(jpeg_v4, lambda c: rebuild_unprotected(c, drop=(11,))))

    def flip_ml_dsa(cose: bytes) -> bytes:
        value = cbor2.loads(countersignature_entry_value(cose))
        signature = bytearray(value[2])
        signature[100] ^= 0x01
        entry = tv_cose.encode(11) + tv_cose.encode([value[0], {}, bytes(signature)])
        return rebuild_unprotected(cose, drop=(11,), add=[entry])

    pq_vector("jpeg-v4-countersignature-invalid",
              "valid-jpeg-v4 with one bit of the ML-DSA-65 signature flipped.", "INVALID",
              edit_cose(jpeg_v4, flip_ml_dsa))
    pq_vector("jpeg-v4-countersignature-untrusted-key",
              "Declares and is countersigned by an ML-DSA-65 key that is not in the bundle "
              "(what someone holding only the classical key could make).", "UNTRUSTED_KEY",
              gen.sign(declared=UNTRUSTED, countersign_with=UNTRUSTED))
    pq_vector("jpeg-v4-countersignature-compromised-key",
              "Declares and is countersigned by the provenance key the bundle marks "
              f"compromised (compromised_at {COMPROMISED_AT}).", "KEY_COMPROMISED",
              gen.sign(declared=COMPROMISED, countersign_with=COMPROMISED))
    pq_vector("jpeg-v4-countersignature-registration-key",
              "Declares and is countersigned by the bundle's REGISTRATION-purpose key, which "
              "never verifies media (purpose separation).", "UNTRUSTED_KEY",
              gen.sign(declared=REGISTRATION, countersign_with=REGISTRATION))

    active_key = gen.pki.ml_dsa[ACTIVE]

    def add_label12(cose: bytes) -> bytes:
        active = tv_jumbf.active_manifest(tv_jumbf.jpeg_store(jpeg_v4))
        parsed = tv_cose.parse_claim_signature(cose)
        signature, _ = tv_cose.ml_dsa_countersignature(parsed, claim=active.claim,
                                                       manifest_label=active.label,
                                                       private_key=active_key)
        return rebuild_unprotected(cose, add=[tv_cose.encode(12) + tv_cose.encode(signature)])

    pq_vector("jpeg-v4-countersignature0-label12",
              "valid-jpeg-v4 (its valid label-11 countersignature kept) plus an abbreviated "
              "countersignature under label 12 (a bare ML-DSA-65 signature bstr).", "MALFORMED",
              edit_cose(jpeg_v4, add_label12))

    def two_in_array(cose: bytes) -> bytes:
        active = tv_jumbf.active_manifest(tv_jumbf.jpeg_store(jpeg_v4))
        parsed = tv_cose.parse_claim_signature(cose)
        first = cbor2.loads(countersignature_entry_value(cose))
        signature, kid = tv_cose.ml_dsa_countersignature(parsed, claim=active.claim,
                                                         manifest_label=active.label,
                                                         private_key=active_key)
        second = tv_cose.countersignature_value(kid, signature)
        entry = tv_cose.encode(11) + tv_cose.encode([first, second])
        return rebuild_unprotected(cose, drop=(11,), add=[entry])

    pq_vector("jpeg-v4-two-countersignatures-array",
              "valid-jpeg-v4 whose label 11 holds an ARRAY of two COSE_Countersignatures, both "
              "valid signatures by the active key. Exactly one is required.", "MALFORMED",
              edit_cose(jpeg_v4, two_in_array))

    def duplicate_label(cose: bytes) -> bytes:
        entry = tv_cose.encode(11) + countersignature_entry_value(cose)
        return rebuild_unprotected(cose, add=[entry])

    gen.add(Vector("jpeg-v4-two-countersignatures-duplicate-label",
                   "media/invalid/jpeg-v4-two-countersignatures-duplicate-label.jpg", "media",
                   "valid-jpeg-v4 whose unprotected header has label 11 TWICE (two map entries "
                   "with the same key, both its valid countersignature). A map "
                   "with a duplicate key is not well-formed CBOR, so the claim signature cannot "
                   "be read.", "UNREADABLE",
                   {"input.format": PASS, "credentials.present": PASS},
                   edit_cose(jpeg_v4, duplicate_label), JPEG,
                   expected_not_pass=["credentials.structure", "signature.post_quantum"],
                   notes="c2pa-rs 0.91 refuses the whole store (Reader error, recorded in "
                         "observed). A verifier that parses the claim signature itself must "
                         "refuse the duplicate key, never pick one of the two entries.",
                   extra={"post_quantum_reason": "MALFORMED", "self_check": "pq_malformed"}))

    def kid_mismatch(cose: bytes, claim: bytes, label: str) -> bytes:
        return tv_cose.countersign(cose, claim=claim, manifest_label=label,
                                   private_key=gen.pki.ml_dsa[STANDBY])

    pq_vector("jpeg-v4-kid-mismatch",
              "The claim declares the ACTIVE key's kid; the countersignature is a valid "
              "signature by the (trusted) STANDBY key.", "COMMITMENT_MISMATCH",
              gen.sign(declared=ACTIVE, finish=kid_mismatch))

    # -- the classical signer -------------------------------------------------------
    gen.add(Vector("jpeg-other-root-signer", "media/invalid/jpeg-other-root-signer.jpg", "media",
                   "A complete v4 file (active ML-DSA countersignature) whose ES256 signer chains "
                   "to a root that is not in the trust directory.", "OTHER_SIGNER",
                   dict(READABLE, **{"media.integrity": PASS, "signature.classical": PASS,
                                     "certificate.chain": FAIL}),
                   gen.sign(signer="other-signer"), JPEG, extra={"self_check": "untrusted_root"}))
    gen.add(Vector("jpeg-unpinned-signer", "media/invalid/jpeg-unpinned-signer.jpg", "media",
                   "A complete v4 file whose ES256 signer chains to the TEST ROOT but is not "
                   "pinned in trust.json. c2pa-rs reports it Trusted; the verifier must not.",
                   "OTHER_SIGNER",
                   dict(READABLE, **{"media.integrity": PASS, "signature.classical": PASS,
                                     "certificate.chain": FAIL}),
                   gen.sign(signer="signer-unpinned"), JPEG, extra={"self_check": "unpinned"}))
    gen.add(Vector("jpeg-expired-signer", "media/invalid/jpeg-expired-signer.jpg", "media",
                   "A complete v4 file signed by the PINNED signer whose certificate was valid "
                   "only from 2020-01-01 to 2021-01-01. No RFC 3161 timestamp and no other "
                   "historical evidence, so validity at signing time cannot be established.",
                   "INDETERMINATE",
                   dict(READABLE, **{"media.integrity": PASS, "signature.classical": PASS,
                                     "assertions.integrity": PASS,
                                     "signature.post_quantum": PASS,
                                     "timestamp.trusted": NOT_AVAILABLE}),
                   gen.sign_expired(), JPEG, expected_not_pass=["certificate.validity"],
                   verify_at=VERIFY_AT,
                   notes="The signer is pinned, so certificate.chain must not FAIL (that would "
                         "make it OTHER_SIGNER). "
                         "Verify at any time after 2021-01-01T00:00:00Z (the vectors use "
                         f"{VERIFY_AT}). c2pa-rs refuses to sign with an expired certificate, so "
                         "the file was signed with a stand-in certificate for the same key and "
                         "its x5chain then replaced with the expired certificate and re-signed "
                         "(ES256 over the unchanged claim, then the ML-DSA countersignature).",
                   extra={"self_check": "expired"}))

    # -- identity disclosure --------------------------------------------------------
    gen.add(Vector("jpeg-v5-identity-inconsistent", "media/invalid/jpeg-v5-identity-inconsistent.jpg",
                   "media", "Provenance v5 whose claim states INCLUDED while the identity "
                   "snapshot states OMITTED_BY_USER_SETTING. Both signatures are valid, so the "
                   "file is unchanged since signing, but what it says about the creator's "
                   "identity is self-contradictory: no conclusion.",
                   "INDETERMINATE",
                   dict(CLASSICAL_OK, **{"signature.post_quantum": PASS,
                                         "identity.disclosure": FAIL}),
                   gen.sign(schema=tv_manifest.SCHEMA_V5, claim_disclosure=INCLUDED,
                            snapshot=OMITTED), JPEG,
                   extra={"self_check": "disclosure",
                          "identity_disclosure_problem": "disclosure_policy_mismatch"}))

    # -- structure ------------------------------------------------------------------
    gen.add(Vector("jpeg-malformed-jumbf", "media/invalid/jpeg-malformed-jumbf.jpg", "media",
                   "valid-jpeg-v4 with the LBox of the active manifest's c2pa.assertions "
                   "superbox set to 0x7FFFFF00, far past the end of its parent box.",
                   "UNREADABLE", {"input.format": PASS, "credentials.structure": FAIL},
                   corrupt_jumbf_length(jpeg_v4), JPEG, extra={"self_check": "unreadable"}))
    foreign = tv_jumbf.jpeg_store(jpeg_v4)
    insert_at = tv_jumbf.jpeg_insert_point(gen.base_jpeg)
    two_store_base = (gen.base_jpeg[:insert_at] + app11_segments_for(foreign, instance=7)
                      + gen.base_jpeg[insert_at:])
    gen.add(Vector("jpeg-two-c2pa-stores", "media/invalid/jpeg-two-c2pa-stores.jpg", "media",
                   "A JPEG carrying two C2PA manifest stores in two APP11 groups (JPEG-XT box "
                   "instances 7 and the signer's own). The newer store is a complete, valid v4 "
                   "manifest whose data hash covers the other store's bytes; the older one is a "
                   "copy of valid-jpeg-v4's store. Ambiguous, so refused.",
                   "UNREADABLE", {"input.format": PASS, "credentials.structure": FAIL},
                   gen.sign(base=two_store_base), JPEG, extra={"self_check": "two_stores"}))

    # -- formats --------------------------------------------------------------------
    gen.add(Vector("png-unsigned", "media/invalid/png-unsigned.png", "media",
                   "A synthetic PNG. OneTime signs JPEG and MP4 only.", "UNSUPPORTED_FORMAT",
                   {}, tv_media.synthetic_png(), "image/png",
                   expected_not_pass=["input.format"]))
    gen.add(Vector("text-renamed-jpg", "media/invalid/text-renamed.jpg", "media",
                   "A plain-text file named .jpg. The format is decided from the bytes, never "
                   "from the extension: UNSUPPORTED_FORMAT, not UNREADABLE.",
                   "UNSUPPORTED_FORMAT", {}, tv_media.plain_text(), "text/plain",
                   expected_not_pass=["input.format"]))


def archive_vectors(gen: Generator) -> None:
    media = gen.cache["jpeg-v4"]
    name = f"onetime_{SHARE_MS}.jpg"
    readme = TEST_README_MD.encode("utf-8")

    def ok_entries(media_name: str | bytes = name) -> list[tv_zip.Entry]:
        return [tv_zip.Entry(media_name, media), tv_zip.Entry("README.md", readme)]

    share = tv_zip.build(ok_entries())
    gen.add(Vector("zip-share-valid", "archives/share-valid.zip", "archive",
                   f"A OneTime-style share ZIP: STORE, exactly two entries ({name} = "
                   "valid-jpeg-v4, then README.md), no extra fields, comments, descriptors, "
                   "encryption or ZIP64.", "VERIFIED", dict(VALID_CHECKS), share,
                   "application/zip"))

    def refused(vid: str, description: str, problem: str, data: bytes) -> None:
        gen.add(Vector(vid, f"archives/{vid[4:]}.zip", "archive", description, "UNREADABLE", {},
                       data, "application/zip", expected_not_pass=["input.format"],
                       extra={"zip_problem": problem}))

    refused("zip-path-traversal", f"The media entry is named ../{name}.", "unsafe_name",
            tv_zip.build(ok_entries(f"../{name}")))
    refused("zip-absolute-path", f"The media entry is named /{name}.", "unsafe_name",
            tv_zip.build(ok_entries(f"/{name}")))
    refused("zip-backslash-path", f"The media entry is named media\\{name}.", "unsafe_name",
            tv_zip.build(ok_entries(f"media\\{name}")))
    refused("zip-drive-letter", f"The media entry is named C:{name}.", "unsafe_name",
            tv_zip.build(ok_entries(f"C:{name}")))
    bomb = tv_zip.build([tv_zip.Entry(name, bytes(4 * 1024 * 1024), method=8),
                         tv_zip.Entry("README.md", readme)])
    refused("zip-bomb", f"{name} is 4 MiB of zeros, DEFLATE-compressed to a few kilobytes "
            "(expansion ratio far above 10).", "expansion", bomb)
    refused("zip-nested", f"The first entry is a ZIP (onetime_{SHARE_MS}.zip = share-valid.zip), "
            "then README.md.", "nested_archive",
            tv_zip.build([tv_zip.Entry(f"onetime_{SHARE_MS}.zip", share),
                          tv_zip.Entry("README.md", readme)]))
    refused("zip-two-media", f"Two media entries ({name} and onetime_{SHARE_MS + 1}.jpg), both "
            "valid-jpeg-v4.", "multiple_media",
            tv_zip.build([tv_zip.Entry(name, media),
                          tv_zip.Entry(f"onetime_{SHARE_MS + 1}.jpg", media)]))
    refused("zip-encrypted-flag", "The media entry has general-purpose flag bit 0 (encrypted) "
            "set; its bytes are not actually encrypted.", "encrypted",
            tv_zip.build([tv_zip.Entry(name, media, flags=0x0001),
                          tv_zip.Entry("README.md", readme)]))
    refused("zip-zip64", "Both entries carry ZIP64 extra fields, and the archive ends with a "
            "ZIP64 end record and locator (counts/sizes 0xFFFF/0xFFFFFFFF in the end record).",
            "zip64", tv_zip.build(ok_entries(), zip64=True))
    refused("zip-crc-mismatch", "The media entry's CRC-32 (local and central headers agree) "
            "does not match its bytes.", "checksum",
            tv_zip.build([tv_zip.Entry(name, media, crc_override=zlib.crc32(media) ^ 1),
                          tv_zip.Entry("README.md", readme)]))


# ======================================================================================
# Output
# ======================================================================================

OWNED_DIRS = ("media/valid", "media/invalid", "archives")


def write_all(gen: Generator) -> None:
    written = set()
    for vector in gen.vectors:
        path = gen.out / vector.file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(vector.data)
        written.add(path.resolve())
    for folder in OWNED_DIRS:                      # idempotent: drop vectors no longer made
        for path in (gen.out / folder).glob("*"):
            if path.is_file() and path.resolve() not in written:
                path.unlink()
    trust_files = sorted(p.name for p in (gen.out / "trust").iterdir() if p.is_file())
    vectors: list[dict[str, Any]] = []
    document: dict[str, Any] = {
        "format": FORMAT,
        "warning": "TEST ONLY - NOT ONETIME. Every vector is signed with TEST-ONLY keys; "
                   "verify with --trust test-vectors/trust (profile \"test\").",
        "generator": "tools/generate_test_vectors.py",
        "trust_directory": "trust",
        "trust_files": trust_files,
        "verify_at": VERIFY_AT,
        "verify_at_note": "Valid vectors verify at any time from 2025-01-01T00:00:00Z to "
                          "2045-01-01T00:00:00Z (the test signer's validity). verify_at only "
                          "matters where a vector sets it.",
        "check_ids": sorted({*VALID_CHECKS, "identity.disclosure"}),
        "statuses_note": "expected_checks lists only the checks whose outcome is unambiguous; "
                         "expected_not_pass lists checks that must not be PASS. Checks not "
                         "listed depend on where the verifier stops.",
        "vectors": vectors,
    }
    for vector in gen.vectors:
        entry: dict[str, Any] = {
            "id": vector.id, "file": vector.file, "kind": vector.kind,
            "media_type": vector.media_type, "description": vector.description,
            "expected_verdict": vector.expected_verdict,
            "expected_checks": vector.expected_checks,
        }
        if vector.expected_not_pass:
            entry["expected_not_pass"] = vector.expected_not_pass
        entry["verify_at"] = vector.verify_at
        for key in ("post_quantum_reason", "identity_disclosure_problem", "zip_problem"):
            if key in vector.extra:
                entry[key] = vector.extra[key]
        if vector.notes:
            entry["notes"] = vector.notes
        entry["sha256"] = "sha256:" + hashlib.sha256(vector.data).hexdigest()
        entry["bytes"] = len(vector.data)
        if vector.observed:
            entry["observed"] = vector.observed
        vectors.append(entry)
    (gen.out / "expected.json").write_text(json.dumps(document, indent=2) + "\n",
                                           encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=Path("test-vectors"),
                        help="the test-vectors directory (default: ./test-vectors)")
    args = parser.parse_args(argv)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    gen = Generator(out)
    gen.write_trust()
    media_vectors(gen)
    archive_vectors(gen)
    for vector in gen.vectors:
        observe(gen, vector)
        if vector.kind == "media":
            check_vector(vector)
    # The share ZIP's media must be exactly the valid vector it claims to carry.
    if gen.cache["jpeg-v4"] not in next(v.data for v in gen.vectors if v.id == "zip-share-valid"):
        raise SystemExit("the share ZIP does not carry valid-jpeg-v4 verbatim")
    write_all(gen)
    for vector in gen.vectors:
        c2pa = vector.observed.get("c2pa_rs", {})
        print(f"{vector.expected_verdict:20} {vector.file:62} "
              f"{c2pa.get('validation_state')} {c2pa.get('failure_codes') or c2pa.get('reader_error', '')}"
              f" pq={vector.observed.get('post_quantum')}")
    print(f"{len(gen.vectors)} vectors written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
