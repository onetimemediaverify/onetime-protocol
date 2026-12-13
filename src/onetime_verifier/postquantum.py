"""OneTime's post-quantum verification policy (``onetime.pq-policy.v1``).

Is post-quantum protection required?
------------------------------------
Required when ANY of these holds. Each is authenticated, so none can be removed without
breaking a signature:

1. the claim's ``com.onetime.provenance`` assertion declares ``protection.post_quantum``;
2. the provenance schema is ``onetime.provenance.*.v4`` or later;
3. the classical signing certificate is listed in the trusted bundle as a
   *post-quantum-generation* signer.

Otherwise the file predates OneTime's post-quantum generation and is protected by its
classical signature only (``pq.not_required``). It is reported as such, never as altered.

What "valid" means when it is required
--------------------------------------
All of: exactly one label-11 countersignature and no label 12; ML-DSA-65 (``-49``); the exact
declaration this policy defines; a key id equal to the one the claim declares; that key in the
trusted bundle for the ``provenance`` purpose and not compromised; and the ML-DSA-65 signature
verifying over the RFC 9338 structure built from the embedded bytes. One layer never stands in
for the other.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from . import cose
from .trust import PqBundle

VALID = "pq.signature_valid"
NOT_REQUIRED = "pq.not_required"
INVALID = "pq.signature_invalid"
MISSING = "pq.signature_missing"
MALFORMED = "pq.signature_malformed"
UNTRUSTED_KEY = "pq.key_untrusted"
KEY_COMPROMISED = "pq.key_compromised"
UNSUPPORTED_ALGORITHM = "pq.algorithm_unsupported"
UNSUPPORTED_POLICY = "pq.policy_unsupported"
COMMITMENT_MISMATCH = "pq.commitment_mismatch"
VERIFIER_UNAVAILABLE = "pq.verifier_unavailable"

#: The only declaration this verifier understands, apart from its ``kid``.
DECLARATION = {"required": True, "carrier": cose.CARRIER,
               "cose_header": cose.COUNTERSIGNATURE_LABEL, "algorithm": cose.ML_DSA_65_NAME,
               "cose_alg": cose.ML_DSA_65, "domain": cose.DOMAIN,
               "domain_version": cose.DOMAIN_VERSION, "policy": cose.POLICY}
_KID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SCHEMA_VERSION_RE = re.compile(r"\.v(\d+)$")
_COSE_CODES = {"missing": MISSING, "duplicate": MALFORMED, "conflicting": MALFORMED,
               "malformed": MALFORMED, "unsupported_algorithm": UNSUPPORTED_ALGORITHM}


@dataclass
class PostQuantumResult:
    code: str
    summary: str
    required: bool
    kid: str | None = None
    key_status: str | None = None
    signer_generation: str | None = None

    def details(self) -> dict[str, Any]:
        return {"required": self.required, "kid": self.kid, "key_status": self.key_status,
                "signer_generation": self.signer_generation,
                "algorithm": cose.ML_DSA_65_NAME if self.required else None}


def schema_version(schema: Any) -> int | None:
    text = str(schema or "")
    match = _SCHEMA_VERSION_RE.search(text)
    if not text.startswith("onetime.provenance.") or not match:
        return None
    return int(match.group(1))


def declaration_of(provenance: dict[str, Any] | None) -> Any:
    protection = (provenance or {}).get("protection")
    if isinstance(protection, dict):
        return protection.get("post_quantum")
    return protection


def evaluate(*, claim_signature: cose.ClaimSignature, claim: bytes, manifest_label: str,
             provenance: dict[str, Any] | None, bundle: PqBundle) -> PostQuantumResult:
    declaration = declaration_of(provenance)
    version = schema_version((provenance or {}).get("schema"))
    generation = bundle.signer_generation(claim_signature.leaf_fingerprint)
    required = bool(declaration is not None or (version is not None and version >= 4)
                    or generation == "pq")
    if not required:
        return PostQuantumResult(NOT_REQUIRED, "This file predates OneTime's post-quantum "
                                 "generation; it is protected by its classical signature only.",
                                 False, signer_generation=generation)

    def fail(code: str, summary: str, **extra: Any) -> PostQuantumResult:
        return PostQuantumResult(code, summary, True, signer_generation=generation, **extra)

    if declaration is None:
        return fail(COMMITMENT_MISMATCH, "Post-quantum protection is required for this file, "
                    "but its signed claim does not declare it.")
    if not isinstance(declaration, dict):
        return fail(UNSUPPORTED_POLICY, "The post-quantum declaration is not understood.")
    declared_kid = declaration.get("kid")
    rest = {k: v for k, v in declaration.items() if k != "kid"}
    if rest != DECLARATION or not (isinstance(declared_kid, str) and _KID_RE.match(declared_kid)):
        if declaration.get("algorithm") != cose.ML_DSA_65_NAME \
                or declaration.get("cose_alg") != cose.ML_DSA_65:
            return fail(UNSUPPORTED_ALGORITHM, "The declared post-quantum algorithm is not "
                        "ML-DSA-65.")
        return fail(UNSUPPORTED_POLICY, "The post-quantum declaration is not one this verifier "
                    "understands.")
    if generation != "pq":
        return fail(COMMITMENT_MISMATCH, "The file declares post-quantum protection but its "
                    "classical signer is not a post-quantum-generation signer.")
    try:
        countersig = cose.read_countersignature(claim_signature)
    except cose.CoseError as exc:
        return fail(_COSE_CODES.get(exc.code, MALFORMED), str(exc))
    kid = cose.kid_text(countersig.kid)
    if kid != declared_kid:
        return fail(COMMITMENT_MISMATCH, "The countersignature's key is not the key the claim "
                    "declares.", kid=kid)
    key = bundle.key(countersig.kid, purpose="provenance")
    if key is None:
        return fail(UNTRUSTED_KEY, "The countersignature's key is not a trusted OneTime "
                    "provenance key.", kid=kid)
    if key.status == "compromised":
        return fail(KEY_COMPROMISED, f"The key was marked compromised at {key.compromised_at}.",
                    kid=kid, key_status=key.status)
    if not key.trusted_for_verification:
        return fail(UNTRUSTED_KEY, f"Key status {key.status!r} is not trusted.", kid=kid,
                    key_status=key.status)
    message = cose.countersignature_to_be_signed(
        body_protected=claim_signature.protected, claim=claim,
        target_signature=claim_signature.target_signature, kid=countersig.kid,
        manifest_label=manifest_label)
    ok = cose.verify_ml_dsa_65(key.public_key, countersig.signature, message)
    if ok is None:
        return fail(VERIFIER_UNAVAILABLE, "No ML-DSA-65 implementation is available "
                    "(cryptography >= 48 built with OpenSSL 3.5 or later is required).",
                    kid=kid, key_status=key.status)
    if not ok:
        return fail(INVALID, "The ML-DSA-65 countersignature does not verify.", kid=kid,
                    key_status=key.status)
    return PostQuantumResult(VALID, "The ML-DSA-65 countersignature by a trusted OneTime "
                             "provenance key verifies over the claim and its classical "
                             "signature.", True, kid=kid, key_status=key.status,
                             signer_generation=generation)


__all__ = ["COMMITMENT_MISMATCH", "DECLARATION", "INVALID", "KEY_COMPROMISED", "MALFORMED",
           "MISSING", "NOT_REQUIRED", "PostQuantumResult", "UNSUPPORTED_ALGORITHM",
           "UNSUPPORTED_POLICY", "UNTRUSTED_KEY", "VALID", "VERIFIER_UNAVAILABLE",
           "declaration_of", "evaluate", "schema_version"]
