"""Independent validation of the claim signer's certificate against pinned trust.

The C2PA validator (c2pa-rs) also reports on the signer's credential, but the verifier never
relies on that alone. Trust is decided here, from the pinned trust material only:

1. the leaf certificate (first in the COSE ``x5chain``) must parse as X.509;
2. it must be issued directly by one of the pinned roots: issuer name equal to the root's
   subject, and the leaf's signature verifying under the root's public key;
3. its SHA-256 must be one of the pinned signing certificates. OneTime's root also issues
   certificates for other purposes; only the pinned ones may sign photos and videos;
4. it must be an end-entity ECDSA P-256 certificate with the digitalSignature key usage.

Any further certificates in ``x5chain`` are ignored: trust never comes from the file.
Validity in time is a separate question, answered by :func:`validity_at`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .trust import SignerPin, TrustStore

DOCUMENT_SIGNING_EKU = "1.3.6.1.5.5.7.3.36"     # id-kp-documentSigning (RFC 9336)
EMAIL_PROTECTION_EKU = "1.3.6.1.5.5.7.3.4"

KNOWN = "trust.anchor_known"
UNKNOWN = "trust.anchor_unknown"
CHAIN_INVALID = "trust.chain_invalid"
NOT_PINNED = "trust.signer_not_pinned"


@dataclass
class ChainResult:
    code: str
    summary: str
    leaf: x509.Certificate | None = None
    pin: SignerPin | None = None
    root_fingerprint: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def trusted(self) -> bool:
        return self.code == KNOWN


def _fingerprint(cert: x509.Certificate) -> str:
    return "sha256:" + cert.fingerprint(hashes.SHA256()).hex()


def validate_chain(chain_der: list[bytes], trust: TrustStore) -> ChainResult:
    """Decide whether the claim signer is one of the pinned OneTime signers."""
    if not chain_der:
        return ChainResult(CHAIN_INVALID, "The signature carries no certificate chain.")
    try:
        leaf = x509.load_der_x509_certificate(chain_der[0])
    except ValueError:
        return ChainResult(CHAIN_INVALID, "The signing certificate cannot be parsed.")
    leaf_fp = "sha256:" + hashlib.sha256(chain_der[0]).hexdigest()
    details: dict[str, Any] = {
        "leaf_sha256": leaf_fp,
        "leaf_subject": leaf.subject.rfc4514_string(),
        "leaf_issuer": leaf.issuer.rfc4514_string(),
        "chain_length_in_file": len(chain_der),
    }

    issuing_root = None
    for root in trust.roots:
        if leaf.issuer != root.subject:
            continue
        try:
            leaf.verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature):
            continue
        issuing_root = root
        break
    if issuing_root is None:
        return ChainResult(UNKNOWN, "The signing certificate was not issued by a OneTime root "
                           "in this verifier's trust material.", leaf=leaf, details=details)
    root_fp = _fingerprint(issuing_root)
    details["root_sha256"] = root_fp

    problem = _leaf_problem(leaf)
    if problem:
        return ChainResult(CHAIN_INVALID, problem, leaf=leaf, root_fingerprint=root_fp,
                           details=details)

    pin = trust.signers.get(leaf_fp)
    if pin is None:
        return ChainResult(NOT_PINNED, "The signing certificate was issued by OneTime's root but "
                           "is not one of the signing certificates this verifier pins for photos "
                           "and videos. If OneTime has published a new signing certificate, update "
                           "the verifier's trust material.", leaf=leaf, root_fingerprint=root_fp,
                           details=details)
    details["signer_profile"] = pin.profile_id
    return ChainResult(KNOWN, "Issued by OneTime's root and pinned as a OneTime signing "
                       "certificate.", leaf=leaf, pin=pin, root_fingerprint=root_fp,
                       details=details)


def _leaf_problem(leaf: x509.Certificate) -> str | None:
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return "The signing certificate's key is not ECDSA P-256."
    try:
        constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if constraints.ca:
            return "The signing certificate is a CA certificate."
    except x509.ExtensionNotFound:
        pass
    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature:
            return "The signing certificate does not allow digital signatures."
    except x509.ExtensionNotFound:
        return "The signing certificate has no key usage extension."
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        oids = {oid.dotted_string for oid in eku}
        if not oids & {DOCUMENT_SIGNING_EKU, EMAIL_PROTECTION_EKU}:
            return ("The signing certificate's extended key usage allows neither document "
                    "signing nor e-mail protection, the purposes C2PA accepts for claim signing.")
    except x509.ExtensionNotFound:
        return "The signing certificate has no extended key usage extension."
    return None


def validity_at(cert: x509.Certificate, when: datetime) -> str:
    """``valid``, ``expired`` or ``not_yet_valid`` at ``when`` (an aware datetime)."""
    if when < cert.not_valid_before_utc:
        return "not_yet_valid"
    if when > cert.not_valid_after_utc:
        return "expired"
    return "valid"


__all__ = ["CHAIN_INVALID", "ChainResult", "KNOWN", "NOT_PINNED", "UNKNOWN", "validate_chain",
           "validity_at"]
