"""The C2PA claim signature (COSE_Sign1, RFC 9052) and OneTime's ML-DSA-65 countersignature
(COSE Countersignature version 2, RFC 9338).

What is signed
--------------
The C2PA claim signature is a ``COSE_Sign1_Tagged`` (CBOR tag 18) with a detached payload: the
claim. ES256 signs ``["Signature1", protected, h'', claim]``. OneTime's post-quantum layer
countersigns that signature with the RFC 9338 ``Countersign_structure``::

    ["CounterSignatureV2",
     body_protected,   # the COSE_Sign1 protected header, exactly as embedded (alg, x5chain)
     sign_protected,   # deterministic CBOR {1: -49, 4: kid}  -- ML-DSA-65, key id
     external_aad,     # OneTime's domain statement (below)
     payload,          # the claim bytes, exactly as embedded
     [signature]]      # the ES256 signature being countersigned

with ``external_aad`` the deterministic CBOR of::

    {"domain": "onetime.pq.provenance", "version": 1, "manifest": <active manifest label>,
     "policy": "onetime.pq-policy.v1"}

The ML-DSA context string (FIPS 204) is empty; domain separation is inside the signed message.
The countersignature lives under COSE header label 11 in the claim signature's *unprotected*
header. Removing it is detected because the claim, which both signatures cover, declares that
it is required (see ``postquantum.py``).

Nothing is re-encoded: every structure is built from the bytes embedded in the file.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import cbor

COSE_SIGN1_TAG = 18
COSE_ALG_ES256 = -7
COSE_HEADER_ALG = 1
COSE_HEADER_KID = 4
COSE_HEADER_X5CHAIN = 33
COUNTERSIGNATURE_LABEL = 11          # RFC 9338: Countersignature version 2
COUNTERSIGNATURE0_LABEL = 12         # RFC 9338: abbreviated form; never used by OneTime
CONTEXT = "CounterSignatureV2"
ML_DSA_65 = -49                      # IANA COSE Algorithms
ML_DSA_65_NAME = "ML-DSA-65"
ML_DSA_65_SIGNATURE_BYTES = 3309     # FIPS 204, Table 2
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
KID_BYTES = 32                       # SHA-256 of the raw FIPS 204 public key
DOMAIN = "onetime.pq.provenance"
DOMAIN_VERSION = 1
POLICY = "onetime.pq-policy.v1"
CARRIER = "cose-countersignature-v2"


class CoseError(ValueError):
    """The claim signature, or its countersignature, is not well formed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def kid_for(public_key: bytes) -> bytes:
    """A key id: SHA-256 of the raw FIPS 204 public key."""
    return hashlib.sha256(public_key).digest()


def kid_text(kid: bytes) -> str:
    return "sha256:" + kid.hex()


def external_aad(manifest_label: str) -> bytes:
    return cbor.encode({"domain": DOMAIN, "version": DOMAIN_VERSION,
                        "manifest": manifest_label, "policy": POLICY})


def sign_protected(kid: bytes) -> bytes:
    if len(kid) != KID_BYTES:
        raise CoseError("malformed", "a key id is 32 bytes")
    return cbor.encode({COSE_HEADER_ALG: ML_DSA_65, COSE_HEADER_KID: kid})


def countersignature_to_be_signed(*, body_protected: bytes, claim: bytes,
                                  target_signature: bytes, kid: bytes,
                                  manifest_label: str) -> bytes:
    """The exact bytes ML-DSA-65 signs (RFC 9338 section 3.3)."""
    return cbor.encode([CONTEXT, body_protected, sign_protected(kid),
                        external_aad(manifest_label), claim, [target_signature]])


def sig_structure(*, body_protected: bytes, claim: bytes) -> bytes:
    """The exact bytes ES256 signs (RFC 9052 section 4.4, detached payload)."""
    return cbor.encode(["Signature1", body_protected, b"", claim])


# --------------------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ClaimSignature:
    """A parsed C2PA claim signature, keeping the raw bytes each signature covers."""

    protected: bytes                 # the protected header bstr's content, as embedded
    protected_map: dict
    target_signature: bytes          # the ES256 signature (raw r || s)
    unprotected: dict
    countersignatures: list          # every label-11 COSE_Countersignature found
    countersignature0_present: bool

    @property
    def algorithm(self) -> Any:
        return self.protected_map.get(COSE_HEADER_ALG)

    @property
    def certificate_chain(self) -> list[bytes]:
        """The x5chain certificates (DER), leaf first. Empty when absent or malformed."""
        chain = self.protected_map.get(COSE_HEADER_X5CHAIN)
        if isinstance(chain, bytes):
            return [chain]
        if isinstance(chain, list) and chain and all(isinstance(c, bytes) for c in chain):
            return list(chain)
        return []

    @property
    def leaf_certificate(self) -> bytes | None:
        chain = self.certificate_chain
        return chain[0] if chain else None

    @property
    def leaf_fingerprint(self) -> str | None:
        leaf = self.leaf_certificate
        return "sha256:" + hashlib.sha256(leaf).hexdigest() if leaf else None


def parse_claim_signature(cose: bytes) -> ClaimSignature:
    """Strictly parse a C2PA ``COSE_Sign1_Tagged`` claim signature with a detached payload."""
    if len(cose) < 2 or cose[0] != 0xD2:            # tag 18, one-byte head
        raise CoseError("malformed", "not a COSE_Sign1_Tagged structure")
    try:
        body = cbor.decode(cose[1:], allow_tags=True)
    except cbor.CborError as exc:
        code = "duplicate" if "duplicate map key" in str(exc) else "malformed"
        raise CoseError(code, f"claim signature is not strict CBOR: {exc}") from None
    if not (isinstance(body, list) and len(body) == 4 and isinstance(body[0], bytes)
            and isinstance(body[1], dict) and body[2] is None and isinstance(body[3], bytes)):
        raise CoseError("malformed", "claim signature is not a detached COSE_Sign1")
    protected, unprotected, _payload, target = body
    try:
        protected_map = cbor.decode(protected, allow_tags=True) if protected else {}
    except cbor.CborError as exc:
        raise CoseError("malformed", f"protected header is not strict CBOR: {exc}") from None
    if not isinstance(protected_map, dict):
        raise CoseError("malformed", "protected header is not a map")

    raw_cs = unprotected.get(COUNTERSIGNATURE_LABEL)
    countersignatures: list = []
    if raw_cs is not None:
        if isinstance(raw_cs, list) and raw_cs and all(isinstance(x, list) for x in raw_cs):
            countersignatures = list(raw_cs)           # an array of countersignatures
        else:
            countersignatures = [raw_cs]
    return ClaimSignature(protected=protected, protected_map=protected_map,
                          target_signature=target, unprotected=unprotected,
                          countersignatures=countersignatures,
                          countersignature0_present=COUNTERSIGNATURE0_LABEL in unprotected)


@dataclass(frozen=True)
class Countersignature:
    kid: bytes
    alg: int
    signature: bytes
    sign_protected: bytes


def read_countersignature(parsed: ClaimSignature) -> Countersignature:
    """The single OneTime countersignature, or a :class:`CoseError` naming what is wrong.

    Exactly one label-11 entry holding exactly one ``COSE_Countersignature``; no label 12;
    protected header exactly ``{1: -49, 4: <32-byte kid>}`` in deterministic CBOR; no
    unprotected parameters; a signature of exactly the ML-DSA-65 length.
    """
    if parsed.countersignature0_present:
        raise CoseError("conflicting", "an abbreviated countersignature (label 12) is present")
    if not parsed.countersignatures:
        raise CoseError("missing", "no post-quantum countersignature")
    if len(parsed.countersignatures) != 1:
        raise CoseError("duplicate", "more than one countersignature")
    cs = parsed.countersignatures[0]
    if not (isinstance(cs, list) and len(cs) == 3 and isinstance(cs[0], bytes)
            and isinstance(cs[1], dict) and isinstance(cs[2], bytes)):
        raise CoseError("malformed", "countersignature is not a COSE_Signature")
    protected, unprotected, signature = cs
    if unprotected:
        raise CoseError("malformed", "countersignature carries unprotected parameters")
    if not cbor.is_canonical(protected):
        raise CoseError("malformed", "countersignature protected header is not deterministic CBOR")
    header = cbor.decode(protected)
    if not isinstance(header, dict) or set(header) != {COSE_HEADER_ALG, COSE_HEADER_KID}:
        raise CoseError("malformed", "countersignature protected header must be exactly alg + kid")
    alg, kid = header[COSE_HEADER_ALG], header[COSE_HEADER_KID]
    if alg != ML_DSA_65:
        raise CoseError("unsupported_algorithm", f"countersignature algorithm {alg!r} is not ML-DSA-65")
    if not isinstance(kid, bytes) or len(kid) != KID_BYTES:
        raise CoseError("malformed", "countersignature key id is not 32 bytes")
    if len(signature) != ML_DSA_65_SIGNATURE_BYTES:
        raise CoseError("malformed", "countersignature is not an ML-DSA-65 signature length")
    return Countersignature(kid=kid, alg=alg, signature=signature, sign_protected=protected)


# --------------------------------------------------------------------------------------
# Signature verification
# --------------------------------------------------------------------------------------

def verify_es256(public_key: object, signature: bytes, message: bytes) -> bool:
    """Verify a COSE ES256 signature (raw r || s, 64 bytes) over ``message``.

    Only P-256 keys are accepted. No time is involved: this proves who signed, not when.
    """
    if not isinstance(public_key, ec.EllipticCurvePublicKey) \
            or not isinstance(public_key.curve, ec.SECP256R1) or len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    try:
        public_key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def verify_ml_dsa_65(public_key: bytes, signature: bytes, message: bytes) -> bool | None:
    """Verify an ML-DSA-65 signature with an empty context. None: no implementation available."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:  # pragma: no cover - cryptography < 48
        return None
    try:
        key = mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
    except Exception as exc:  # noqa: BLE001 - an unsupported backend, or a malformed key
        if type(exc).__name__ == "UnsupportedAlgorithm":
            return None
        return False
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


__all__ = [
    "CARRIER", "CONTEXT", "COSE_ALG_ES256", "COUNTERSIGNATURE0_LABEL", "COUNTERSIGNATURE_LABEL",
    "ClaimSignature", "CoseError", "Countersignature", "DOMAIN", "DOMAIN_VERSION", "KID_BYTES",
    "ML_DSA_65", "ML_DSA_65_NAME", "ML_DSA_65_PUBLIC_KEY_BYTES", "ML_DSA_65_SIGNATURE_BYTES",
    "POLICY", "countersignature_to_be_signed", "external_aad", "kid_for", "kid_text",
    "parse_claim_signature", "read_countersignature", "sig_structure", "sign_protected",
    "verify_es256", "verify_ml_dsa_65",
]
