"""Deterministic CBOR, the C2PA claim signature (COSE_Sign1) and the ML-DSA-65 countersignature.

TEST-VECTOR TOOLING ONLY. This module writes the post-quantum countersignature into a C2PA
claim signature the way OneTime files carry it, so that test vectors have the same shape:

* The claim signature is a ``COSE_Sign1_Tagged`` (tag 18) with a detached payload (the claim).
* The countersignature is an RFC 9338 ``COSE_Countersignature`` (version 2) stored in the claim
  signature's UNPROTECTED header under label 11. Its value is
  ``[sign_protected, {}, signature]`` with ``sign_protected`` = deterministic CBOR
  ``{1: -49, 4: kid}`` (ML-DSA-65, kid = SHA-256 of the raw 1,952-byte public key).
* The signed message is deterministic CBOR
  ``["CounterSignatureV2", body_protected, sign_protected, external_aad, claim, [es256_sig]]``
  with ``external_aad`` = deterministic CBOR
  ``{"domain": "onetime.pq.provenance", "version": 1, "manifest": <active manifest label>,
  "policy": "onetime.pq-policy.v1"}``; the ML-DSA context string is empty.
* The countersignature's bytes come out of the ``pad`` entry c2pa-rs leaves in the unprotected
  header, so the COSE structure keeps exactly its length and nothing around it moves.

Decoding uses ``cbor2`` (a development dependency of these tools only).
"""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass
from typing import Any

import cbor2

COUNTERSIGNATURE_LABEL = 11
COUNTERSIGNATURE0_LABEL = 12
CONTEXT = "CounterSignatureV2"
ML_DSA_65 = -49
ML_DSA_65_SIGNATURE_BYTES = 3309
KID_BYTES = 32
DOMAIN = "onetime.pq.provenance"
DOMAIN_VERSION = 1
POLICY = "onetime.pq-policy.v1"
CARRIER = "cose-countersignature-v2"

#: The post-quantum declaration a v4/v5 provenance assertion carries (plus "kid").
DECLARATION: dict[str, Any] = {
    "required": True, "carrier": CARRIER, "cose_header": COUNTERSIGNATURE_LABEL,
    "algorithm": "ML-DSA-65", "cose_alg": ML_DSA_65, "domain": DOMAIN,
    "domain_version": DOMAIN_VERSION, "policy": POLICY,
}


# --------------------------------------------------------------------------------------
# Deterministic CBOR (RFC 8949 section 4.2.1), for the types these tools build
# --------------------------------------------------------------------------------------

def head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + n.to_bytes(width, "big")
    raise ValueError("integer too large for CBOR")


def encode(value: Any) -> bytes:
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return head(4, len(value)) + b"".join(encode(v) for v in value)
    if isinstance(value, dict):
        pairs = sorted((encode(k), encode(v)) for k, v in value.items())
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise TypeError(f"cannot encode {type(value).__name__} deterministically")


def _span(buf: bytes, pos: int) -> int:
    """End offset of the one CBOR item that starts at ``pos``."""
    stream = io.BytesIO(buf)
    stream.seek(pos)
    cbor2.CBORDecoder(stream).decode()
    return stream.tell()


# --------------------------------------------------------------------------------------
# The claim signature
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ClaimSignature:
    protected: bytes                          # the protected header bstr's content
    target_signature: bytes                   # the ES256 signature (r || s)
    entries: list[tuple[Any, bytes, bytes]]   # unprotected (key, raw key, raw value)

    @property
    def x5chain(self) -> list[bytes]:
        header = cbor2.loads(self.protected)
        chain = header.get(33)
        return [chain] if isinstance(chain, bytes) else list(chain or [])


def parse_claim_signature(cose: bytes) -> ClaimSignature:
    if cose[:2] != b"\xd2\x84":
        raise ValueError("not a COSE_Sign1_Tagged array of four")
    buf = cose[1:]
    pos = 1
    end = _span(buf, pos)
    protected = cbor2.loads(buf[pos:end])
    pos = end
    initial = buf[pos]
    if initial >> 5 != 5:
        raise ValueError("unprotected header is not a map")
    ai = initial & 0x1F
    if ai < 24:
        count, pos = ai, pos + 1
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        count, pos = int.from_bytes(buf[pos + 1:pos + 1 + width], "big"), pos + 1 + width
    entries = []
    for _ in range(count):
        key_end = _span(buf, pos)
        value_end = _span(buf, key_end)
        entries.append((cbor2.loads(buf[pos:key_end]), buf[pos:key_end], buf[key_end:value_end]))
        pos = value_end
    if buf[pos] != 0xF6:
        raise ValueError("the claim signature payload is not detached")
    sig_end = _span(buf, pos + 1)
    if sig_end != len(buf):
        raise ValueError("trailing bytes after the claim signature")
    target = cbor2.loads(buf[pos + 1:sig_end])
    return ClaimSignature(protected=protected, target_signature=target, entries=entries)


def build_same_length(original: bytes, parsed: ClaimSignature, entries: list[bytes]) -> bytes:
    """The claim signature with these unprotected entries (raw key+value bytes) plus a
    ``pad`` sized so the whole structure has exactly ``original``'s length."""

    def build(pad_bytes: int) -> bytes:
        all_entries = [*entries, encode("pad") + encode(bytes(pad_bytes))]
        return (b"\xd2" + head(4, 4) + encode(parsed.protected)
                + head(5, len(all_entries)) + b"".join(all_entries)
                + b"\xf6" + encode(parsed.target_signature))

    pad = 0
    candidate = build(pad)
    for _ in range(8):
        delta = len(original) - len(candidate)
        if delta == 0:
            return candidate
        pad += delta
        if pad < 0:
            raise ValueError("the claim signature's pad cannot hold these entries")
        candidate = build(pad)
    if len(candidate) != len(original):
        raise ValueError("could not keep the claim signature's length")
    return candidate


def kept_entries(parsed: ClaimSignature, drop: tuple[Any, ...] = ()) -> list[bytes]:
    """Every unprotected entry except ``pad`` and the labels in ``drop``, byte for byte."""
    return [k + v for key, k, v in parsed.entries if key != "pad" and key not in drop]


# --------------------------------------------------------------------------------------
# The countersignature
# --------------------------------------------------------------------------------------

def kid_for(public_key_raw: bytes) -> bytes:
    return hashlib.sha256(public_key_raw).digest()


def kid_text(kid: bytes) -> str:
    return "sha256:" + kid.hex()


def external_aad(manifest_label: str) -> bytes:
    return encode({"domain": DOMAIN, "version": DOMAIN_VERSION, "manifest": manifest_label,
                   "policy": POLICY})


def sign_protected(kid: bytes) -> bytes:
    if len(kid) != KID_BYTES:
        raise ValueError("a key id is 32 bytes")
    return encode({1: ML_DSA_65, 4: kid})


def to_be_signed(*, body_protected: bytes, claim: bytes, target_signature: bytes, kid: bytes,
                 manifest_label: str) -> bytes:
    """The exact bytes ML-DSA-65 signs (RFC 9338 section 3.3, Countersign_structure)."""
    return encode([CONTEXT, body_protected, sign_protected(kid), external_aad(manifest_label),
                   claim, [target_signature]])


def countersignature_value(kid: bytes, signature: bytes) -> list[Any]:
    return [sign_protected(kid), {}, signature]


def countersign(cose: bytes, *, claim: bytes, manifest_label: str, private_key: Any,
                kid: bytes | None = None) -> bytes:
    """``cose`` with one label-11 countersignature by ``private_key`` (an
    ``MLDSA65PrivateKey``), at exactly the same length. ``kid`` overrides the key id written
    into the countersignature (only for vectors whose kid deliberately does not match)."""
    parsed = parse_claim_signature(cose)
    if any(key in (COUNTERSIGNATURE_LABEL, COUNTERSIGNATURE0_LABEL) for key, _, _ in parsed.entries):
        raise ValueError("the claim signature is already countersigned")
    if not any(key == "pad" for key, _, _ in parsed.entries):
        raise ValueError("the claim signature has no pad to draw on")
    signature, used_kid = ml_dsa_countersignature(parsed, claim=claim,
                                                  manifest_label=manifest_label,
                                                  private_key=private_key, kid=kid)
    entry = encode(COUNTERSIGNATURE_LABEL) + encode(countersignature_value(used_kid, signature))
    return build_same_length(cose, parsed, [*kept_entries(parsed), entry])


def ml_dsa_countersignature(parsed: ClaimSignature, *, claim: bytes, manifest_label: str,
                            private_key: Any, kid: bytes | None = None) -> tuple[bytes, bytes]:
    """(signature, kid) of one ML-DSA-65 countersignature over ``parsed``."""
    used_kid = kid or kid_for(private_key.public_key().public_bytes_raw())
    message = to_be_signed(body_protected=parsed.protected, claim=claim,
                           target_signature=parsed.target_signature, kid=used_kid,
                           manifest_label=manifest_label)
    return private_key.sign(message), used_kid


def verify_countersignature(cose: bytes, *, claim: bytes, manifest_label: str,
                            public_key_raw: bytes) -> bool:
    """True when ``cose`` holds exactly one well-formed label-11 countersignature by this
    key, no label 12, and the ML-DSA-65 signature verifies. The generator's own check."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    parsed = parse_claim_signature(cose)
    keys = [key for key, _, _ in parsed.entries]
    if COUNTERSIGNATURE0_LABEL in keys or keys.count(COUNTERSIGNATURE_LABEL) != 1:
        return False
    raw = next(v for key, _, v in parsed.entries if key == COUNTERSIGNATURE_LABEL)
    value = cbor2.loads(raw)
    if not (isinstance(value, list) and len(value) == 3 and isinstance(value[0], bytes)
            and value[1] == {} and isinstance(value[2], bytes)):
        return False
    protected, _, signature = value
    kid = kid_for(public_key_raw)
    if protected != sign_protected(kid) or len(signature) != ML_DSA_65_SIGNATURE_BYTES:
        return False
    message = to_be_signed(body_protected=parsed.protected, claim=claim,
                           target_signature=parsed.target_signature, kid=kid,
                           manifest_label=manifest_label)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key_raw).verify(signature, message)
    except Exception:  # noqa: BLE001 - InvalidSignature
        return False
    return True
