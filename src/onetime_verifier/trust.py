"""Trust material: the only source of trust the verifier ever uses.

A trust directory holds ``trust.json`` (format ``onetime.verifier-trust/1``) and the files it
names: the root certificate(s), the pinned C2PA signing certificates (by SHA-256) and the
post-quantum key bundle (format ``onetime.pq-trust-bundle/1``). The verifier ships with
OneTime's production trust material built in and pinned. Nothing inside a media file or a
proof package can add a trusted root, certificate, key or ledger topic.

A different directory can be chosen (``--trust``), for example the TEST-ONLY material that
signs the repository's test vectors. The report then says which material was used, and the
command-line tool prints a warning whenever it is not the built-in production material.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import cose

TRUST_FORMAT = "onetime.verifier-trust/1"
BUNDLE_FORMAT = "onetime.pq-trust-bundle/1"
PROFILES = frozenset({"production", "test", "custom"})
PURPOSES = frozenset({"provenance", "registration"})
KEY_STATUSES = frozenset({"active", "standby", "retired", "compromised"})
GENERATIONS = frozenset({"classical", "pq"})
MAX_TRUST_FILE_BYTES = 1024 * 1024

_TOP = {"format", "profile", "environment", "description", "c2pa", "pq_bundle", "n1p"}
_C2PA = {"roots", "signers"}
_SIGNER = {"certificate_sha256", "generation", "profile_id", "subject", "certificate",
           "not_before", "not_after"}
_BUNDLE_TOP = {"format", "bundle_id", "environment", "issued_at", "keys", "classical_signers",
               "legacy_closure", "note"}
_BUNDLE_KEY = {"kid", "purpose", "algorithm", "cose_alg", "public_key", "kms_key_version",
               "status", "signing_not_before", "signing_not_after", "compromised_at", "note"}
_BUNDLE_SIGNER = {"certificate_sha256", "generation", "profile_id", "note"}


class TrustError(ValueError):
    """The trust material is not exactly well formed. The verifier refuses to run on it."""


@dataclass(frozen=True)
class SignerPin:
    certificate_sha256: str
    generation: str
    profile_id: str
    subject: str
    not_before: str | None
    not_after: str | None


@dataclass(frozen=True)
class PqKey:
    kid: str                       # "sha256:<hex>"
    purpose: str
    algorithm: str
    cose_alg: int
    public_key: bytes
    status: str
    signing_not_before: str | None
    signing_not_after: str | None
    compromised_at: str | None

    @property
    def trusted_for_verification(self) -> bool:
        return self.status in ("active", "standby", "retired")


@dataclass(frozen=True)
class PqBundle:
    bundle_id: str
    environment: str
    issued_at: str | None
    keys: tuple[PqKey, ...]
    signer_generations: dict[str, str]

    def key(self, kid: str | bytes, *, purpose: str) -> PqKey | None:
        if isinstance(kid, bytes):
            kid = cose.kid_text(kid)
        for entry in self.keys:
            if entry.kid == kid and entry.purpose == purpose:
                return entry
        return None

    def signer_generation(self, certificate_sha256: str | None) -> str | None:
        if certificate_sha256 is None:
            return None
        return self.signer_generations.get(certificate_sha256)


@dataclass(frozen=True)
class TrustStore:
    path: str
    builtin: bool
    profile: str
    environment: str
    description: str
    roots: tuple[x509.Certificate, ...]
    root_pems: tuple[bytes, ...]
    signers: dict[str, SignerPin]
    pq: PqBundle
    n1p: dict[str, Any] | None
    digest: str
    files: dict[str, str] = field(default_factory=dict)
    #: The parsed ``n1p`` section (``onetime_verifier.n1p.N1PTrust``), or None.
    n1p_trust: Any = None

    @property
    def is_builtin_production(self) -> bool:
        return self.builtin and self.profile == "production"

    def summary(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "environment": self.environment,
            "builtin": self.builtin,
            "path": self.path,
            "digest": self.digest,
            "pq_bundle_id": self.pq.bundle_id,
            "roots": ["sha256:" + r.fingerprint(hashes.SHA256()).hex() for r in self.roots],
            "signers": sorted(self.signers),
            "n1p": self.n1p is not None,
        }


def builtin_production_path() -> Path:
    """Directory of the built-in production trust material."""
    return Path(str(resources.files("onetime_verifier") / "trust" / "production"))


def _read(base: Path, name: str) -> bytes:
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name.startswith("."):
        raise TrustError(f"trust file name {name!r} must be a plain file name in the trust directory")
    target = base / name
    try:
        data = target.read_bytes()
    except OSError as exc:
        raise TrustError(f"cannot read trust file {name}: {exc}") from None
    if len(data) > MAX_TRUST_FILE_BYTES:
        raise TrustError(f"trust file {name} is too large")
    return data


def _time(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TrustError(f"{what} must be an RFC 3339 string")
    try:
        parse_time(value)
    except ValueError:
        raise TrustError(f"{what} is not an RFC 3339 UTC time: {value!r}") from None
    return value


def parse_time(value: str) -> datetime:
    """Parse an RFC 3339 UTC time ending in ``Z`` (seconds, optional fraction)."""
    if not value.endswith("Z"):
        raise ValueError("time must be UTC and end in Z")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    return parsed.astimezone(UTC)


def parse_bundle(data: dict[str, Any]) -> PqBundle:
    """Load an ``onetime.pq-trust-bundle/1`` bundle, checking every key id against its key."""
    if not isinstance(data, dict) or set(data) - _BUNDLE_TOP:
        raise TrustError("unknown or malformed post-quantum bundle fields")
    if data.get("format") != BUNDLE_FORMAT:
        raise TrustError(f"not a {BUNDLE_FORMAT} bundle")
    keys: list[PqKey] = []
    seen: set[str] = set()
    for raw in data.get("keys") or []:
        if not isinstance(raw, dict) or set(raw) - _BUNDLE_KEY:
            raise TrustError("unknown or malformed key fields in the post-quantum bundle")
        if raw.get("algorithm") != cose.ML_DSA_65_NAME or raw.get("cose_alg") != cose.ML_DSA_65:
            raise TrustError("only ML-DSA-65 (COSE -49) keys are supported")
        try:
            public_key = base64.b64decode(raw.get("public_key", ""), validate=True)
        except (ValueError, TypeError):
            raise TrustError("public key is not base64") from None
        if len(public_key) != cose.ML_DSA_65_PUBLIC_KEY_BYTES:
            raise TrustError("public key has the wrong length for ML-DSA-65")
        kid = "sha256:" + hashlib.sha256(public_key).hexdigest()
        if raw.get("kid") != kid:
            raise TrustError("a key id is not the SHA-256 of its public key")
        if kid in seen:
            raise TrustError("a key is listed twice")
        seen.add(kid)
        if raw.get("purpose") not in PURPOSES:
            raise TrustError(f"unknown key purpose {raw.get('purpose')!r}")
        if raw.get("status") not in KEY_STATUSES:
            raise TrustError(f"unknown key status {raw.get('status')!r}")
        if (raw.get("status") == "compromised") != bool(raw.get("compromised_at")):
            raise TrustError("compromised keys, and only they, carry compromised_at")
        keys.append(PqKey(kid=kid, purpose=raw["purpose"], algorithm=cose.ML_DSA_65_NAME,
                          cose_alg=cose.ML_DSA_65, public_key=public_key, status=raw["status"],
                          signing_not_before=_time(raw.get("signing_not_before"), "signing_not_before"),
                          signing_not_after=_time(raw.get("signing_not_after"), "signing_not_after"),
                          compromised_at=_time(raw.get("compromised_at"), "compromised_at")))
    generations: dict[str, str] = {}
    for raw in data.get("classical_signers") or []:
        if not isinstance(raw, dict) or set(raw) - _BUNDLE_SIGNER \
                or raw.get("generation") not in GENERATIONS:
            raise TrustError("malformed classical signer entry in the post-quantum bundle")
        fingerprint = str(raw.get("certificate_sha256", ""))
        if not _is_fingerprint(fingerprint):
            raise TrustError("classical signer fingerprint is not sha256:<64 hex>")
        if fingerprint in generations:
            raise TrustError("a classical signer is listed twice")
        generations[fingerprint] = raw["generation"]
    if data.get("legacy_closure") is not None:
        raise TrustError("legacy closures are not supported by this verifier version")
    return PqBundle(bundle_id=str(data.get("bundle_id", "")),
                    environment=str(data.get("environment", "")),
                    issued_at=data.get("issued_at"), keys=tuple(keys),
                    signer_generations=generations)


def _is_fingerprint(value: str) -> bool:
    if not (isinstance(value, str) and value.startswith("sha256:") and len(value) == 71):
        return False
    return all(c in "0123456789abcdef" for c in value[7:])


def load_trust(path: str | Path | None = None) -> TrustStore:
    """Load a trust directory; ``None`` loads the built-in production material."""
    builtin_dir = builtin_production_path()
    base = Path(path) if path is not None else builtin_dir
    try:
        builtin = base.resolve() == builtin_dir.resolve()
    except OSError:
        builtin = False
    raw_trust = _read(base, "trust.json")
    try:
        data = json.loads(raw_trust.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise TrustError("trust.json is not UTF-8 JSON") from None
    if not isinstance(data, dict) or set(data) - _TOP or data.get("format") != TRUST_FORMAT:
        raise TrustError(f"trust.json is not a {TRUST_FORMAT} document")
    profile = data.get("profile")
    if profile not in PROFILES:
        raise TrustError(f"unknown trust profile {profile!r}")
    c2pa_section = data.get("c2pa")
    if not isinstance(c2pa_section, dict) or set(c2pa_section) - _C2PA:
        raise TrustError("trust.json c2pa section is malformed")

    files: dict[str, str] = {"trust.json": hashlib.sha256(raw_trust).hexdigest()}
    roots: list[x509.Certificate] = []
    root_pems: list[bytes] = []
    for name in c2pa_section.get("roots") or []:
        pem = _read(base, name)
        files[name] = hashlib.sha256(pem).hexdigest()
        try:
            certs = x509.load_pem_x509_certificates(pem)
        except ValueError:
            raise TrustError(f"{name} is not a PEM certificate") from None
        for cert in certs:
            _check_root(cert, name)
            roots.append(cert)
        root_pems.append(pem)
    if not roots:
        raise TrustError("trust.json names no root certificate")

    signers: dict[str, SignerPin] = {}
    for raw in c2pa_section.get("signers") or []:
        if not isinstance(raw, dict) or set(raw) - _SIGNER:
            raise TrustError("malformed signer pin in trust.json")
        fingerprint = raw.get("certificate_sha256", "")
        if not _is_fingerprint(fingerprint):
            raise TrustError("signer pin is not sha256:<64 hex>")
        if raw.get("generation") not in GENERATIONS:
            raise TrustError("signer pin generation must be 'pq' or 'classical'")
        if fingerprint in signers:
            raise TrustError("a signer is pinned twice")
        if raw.get("certificate"):
            pem = _read(base, raw["certificate"])
            files[raw["certificate"]] = hashlib.sha256(pem).hexdigest()
            cert = x509.load_pem_x509_certificate(pem)
            if "sha256:" + cert.fingerprint(hashes.SHA256()).hex() != fingerprint:
                raise TrustError(f"{raw['certificate']} does not match its pinned fingerprint")
        signers[fingerprint] = SignerPin(
            certificate_sha256=fingerprint, generation=raw["generation"],
            profile_id=str(raw.get("profile_id", "")), subject=str(raw.get("subject", "")),
            not_before=_time(raw.get("not_before"), "not_before"),
            not_after=_time(raw.get("not_after"), "not_after"))

    bundle_name = data.get("pq_bundle")
    if not isinstance(bundle_name, str):
        raise TrustError("trust.json names no post-quantum bundle")
    raw_bundle = _read(base, bundle_name)
    files[bundle_name] = hashlib.sha256(raw_bundle).hexdigest()
    try:
        bundle_data = json.loads(raw_bundle.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise TrustError(f"{bundle_name} is not UTF-8 JSON") from None
    pq = parse_bundle(bundle_data)
    generations = dict(pq.signer_generations)
    for fingerprint, pin in signers.items():
        listed = generations.get(fingerprint)
        if listed is not None and listed != pin.generation:
            raise TrustError("a signer's generation differs between trust.json and the bundle")
        generations[fingerprint] = pin.generation
    pq = PqBundle(bundle_id=pq.bundle_id, environment=pq.environment, issued_at=pq.issued_at,
                  keys=pq.keys, signer_generations=generations)

    n1p = data.get("n1p")
    if n1p is not None and not isinstance(n1p, dict):
        raise TrustError("trust.json n1p section must be an object or null")
    from .n1p.trust import N1PTrustError, parse_n1p_trust

    try:
        n1p_trust = parse_n1p_trust(n1p)
    except N1PTrustError as exc:
        raise TrustError(f"trust.json n1p section: {exc}") from None

    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return TrustStore(path=str(base), builtin=builtin, profile=profile,
                      environment=str(data.get("environment", "")),
                      description=str(data.get("description", "")), roots=tuple(roots),
                      root_pems=tuple(root_pems), signers=signers, pq=pq, n1p=n1p,
                      digest="sha256:" + hashlib.sha256(canonical).hexdigest(), files=files,
                      n1p_trust=n1p_trust)


def _check_root(cert: x509.Certificate, name: str) -> None:
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise TrustError(f"root {name} has no basic constraints") from None
    if not constraints.ca:
        raise TrustError(f"root {name} is not a CA certificate")
    if cert.issuer != cert.subject:
        raise TrustError(f"root {name} is not self-issued")
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise TrustError(f"root {name} is not an ECDSA P-256 certificate")


__all__ = ["BUNDLE_FORMAT", "PqBundle", "PqKey", "SignerPin", "TRUST_FORMAT", "TrustError",
           "TrustStore", "builtin_production_path", "load_trust", "parse_bundle", "parse_time"]
