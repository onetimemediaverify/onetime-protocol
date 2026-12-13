"""The post-quantum policy against synthetic claim signatures (TEST-ONLY keys made per test)."""

from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from onetime_verifier import cbor, cose, postquantum
from onetime_verifier.trust import parse_bundle

LABEL = "urn:c2pa:00000000-0000-4000-8000-000000000000"
LEAF = b"TEST-ONLY leaf certificate bytes"
LEAF_SHA = "sha256:" + hashlib.sha256(LEAF).hexdigest()
CLAIM = cbor.encode({"claim_generator_info": [{"name": "test"}], "alg": "sha256"})
PROTECTED = cbor.encode({1: -7, 33: LEAF})
TARGET = bytes(range(64))


def _bundle(public: bytes, *, status: str = "active", generation: str = "pq",
            purpose: str = "provenance") -> object:
    kid = "sha256:" + hashlib.sha256(public).hexdigest()
    return parse_bundle({
        "format": "onetime.pq-trust-bundle/1", "bundle_id": "test", "environment": "test",
        "issued_at": "2026-01-01T00:00:00Z",
        "keys": [{"kid": kid, "purpose": purpose, "algorithm": "ML-DSA-65", "cose_alg": -49,
                  "public_key": base64.b64encode(public).decode(), "status": status,
                  "signing_not_before": None, "signing_not_after": None,
                  "compromised_at": "2026-06-01T00:00:00Z" if status == "compromised" else None}],
        "classical_signers": [{"certificate_sha256": LEAF_SHA, "generation": generation,
                               "profile_id": "test"}],
        "legacy_closure": None})


def _signed(key: mldsa.MLDSA65PrivateKey, *, label: str = LABEL, extra_cs: bool = False,
            tamper: bool = False) -> tuple[cose.ClaimSignature, str]:
    kid = cose.kid_for(key.public_key().public_bytes_raw())
    message = cose.countersignature_to_be_signed(body_protected=PROTECTED, claim=CLAIM,
                                                 target_signature=TARGET, kid=kid,
                                                 manifest_label=label)
    signature = bytearray(key.sign(message))
    if tamper:
        signature[10] ^= 1
    cs = [cose.sign_protected(kid), {}, bytes(signature)]
    unprotected: dict = {11: [cs, cs] if extra_cs else cs}
    raw = b"\xd2" + cbor.encode([PROTECTED, unprotected, None, TARGET])
    return cose.parse_claim_signature(raw), cose.kid_text(kid)


def _provenance(kid: str, schema: str = "onetime.provenance.device-attested.v5") -> dict:
    return {"schema": schema, "protection": {"post_quantum": {**postquantum.DECLARATION, "kid": kid}}}


@pytest.fixture(scope="module")
def key() -> mldsa.MLDSA65PrivateKey:
    return mldsa.MLDSA65PrivateKey.generate()


def test_valid(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.VALID and result.required


def test_tampered_signature(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key, tamper=True)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.INVALID


def test_other_manifest_label_breaks_domain_separation(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key, label="urn:c2pa:other")
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.INVALID


def test_stripped_countersignature_is_detected(key: mldsa.MLDSA65PrivateKey) -> None:
    raw = b"\xd2" + cbor.encode([PROTECTED, {}, None, TARGET])
    sig = cose.parse_claim_signature(raw)
    kid = cose.kid_text(cose.kid_for(key.public_key().public_bytes_raw()))
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.MISSING


def test_required_by_signer_generation_even_without_declaration(
        key: mldsa.MLDSA65PrivateKey) -> None:
    sig, _ = _signed(key)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance={"schema": "onetime.provenance.device-attested.v3"},
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.required and result.code == postquantum.COMMITMENT_MISMATCH


def test_not_required_for_classical_generation(key: mldsa.MLDSA65PrivateKey) -> None:
    raw = b"\xd2" + cbor.encode([PROTECTED, {}, None, TARGET])
    result = postquantum.evaluate(claim_signature=cose.parse_claim_signature(raw), claim=CLAIM,
                                  manifest_label=LABEL,
                                  provenance={"schema": "onetime.provenance.device-attested.v3"},
                                  bundle=_bundle(key.public_key().public_bytes_raw(),
                                                 generation="classical"))
    assert result.code == postquantum.NOT_REQUIRED and not result.required


def test_two_countersignatures_refused(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key, extra_cs=True)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.MALFORMED


def test_unknown_key(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key)
    other = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid), bundle=_bundle(other))
    assert result.code == postquantum.UNTRUSTED_KEY


def test_compromised_key(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw(),
                                                 status="compromised"))
    assert result.code == postquantum.KEY_COMPROMISED


def test_registration_key_cannot_sign_provenance(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key)
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=_provenance(kid),
                                  bundle=_bundle(key.public_key().public_bytes_raw(),
                                                 purpose="registration"))
    assert result.code == postquantum.UNTRUSTED_KEY


def test_altered_declaration_is_unsupported(key: mldsa.MLDSA65PrivateKey) -> None:
    sig, kid = _signed(key)
    provenance = _provenance(kid)
    provenance["protection"]["post_quantum"]["policy"] = "something-else"
    result = postquantum.evaluate(claim_signature=sig, claim=CLAIM, manifest_label=LABEL,
                                  provenance=provenance,
                                  bundle=_bundle(key.public_key().public_bytes_raw()))
    assert result.code == postquantum.UNSUPPORTED_POLICY


def test_abbreviated_countersignature_refused() -> None:
    raw = b"\xd2" + cbor.encode([PROTECTED, {12: b"x"}, None, TARGET])
    with pytest.raises(cose.CoseError) as info:
        cose.read_countersignature(cose.parse_claim_signature(raw))
    assert info.value.code == "conflicting"
