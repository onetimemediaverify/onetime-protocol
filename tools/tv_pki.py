"""The TEST-ONLY public-key infrastructure the test vectors are signed with.

Every key here is a TEST key. It is derived from a fixed, published label (so anyone can
reproduce it), stored in ``test-vectors/keys/`` under a file name containing ``TEST-ONLY``, and
every certificate subject contains ``TEST ONLY - NOT ONETIME``. None of it is, or chains to,
anything OneTime uses. A verifier must never trust it unless a user explicitly selects the test
trust directory.

Keys are loaded from ``test-vectors/keys/`` when present and only created (deterministically)
when absent, so regenerating the vectors keeps the same keys, certificates and trust files.
Certificates are signed with deterministic ECDSA (RFC 6979), so they are byte-identical too.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SEED_PREFIX = b"onetime-protocol TEST-ONLY test-vector key v1: "
MARK = "TEST ONLY - NOT ONETIME"
DOCUMENT_SIGNING_EKU = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")
_P256_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


def utc(text: str) -> dt.datetime:
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def rfc3339(moment: dt.datetime) -> str:
    return moment.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


#: name -> (issuer name or None for a self-signed root, CN suffix, not_before, not_after)
CERTIFICATES: dict[str, tuple[str | None, str, str, str]] = {
    "root-ca": (None, "Test Root CA", "2019-01-01T00:00:00Z", "2050-01-01T00:00:00Z"),
    "signer": ("root-ca", "Test Signer", "2025-01-01T00:00:00Z", "2045-01-01T00:00:00Z"),
    # Validity entirely in the past: verifying at any time after 2021-01-01 finds it expired.
    "signer-expired": ("root-ca", "Expired Test Signer", "2020-01-01T00:00:00Z",
                       "2021-01-01T00:00:00Z"),
    # Chains to the test root but is NOT listed as a signer in trust.json.
    "signer-unpinned": ("root-ca", "Unpinned Test Signer", "2025-01-01T00:00:00Z",
                        "2045-01-01T00:00:00Z"),
    # A different root, not in any trust directory, and a signer under it.
    "other-root-ca": (None, "Other Root CA", "2019-01-01T00:00:00Z", "2050-01-01T00:00:00Z"),
    "other-signer": ("other-root-ca", "Other Signer", "2025-01-01T00:00:00Z",
                     "2045-01-01T00:00:00Z"),
}

#: ML-DSA-65 keys: name -> description.
ML_DSA_KEYS: dict[str, str] = {
    "mldsa65-provenance-active": "provenance key, status active in the test bundle",
    "mldsa65-provenance-standby": "provenance key, status standby in the test bundle",
    "mldsa65-provenance-compromised": "provenance key, status compromised in the test bundle",
    "mldsa65-untrusted": "provenance-shaped key that is NOT in the test bundle",
    "mldsa65-registration": "registration-purpose key: in the bundle, never valid for media",
}


@dataclass(frozen=True)
class Credential:
    name: str
    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    chain_pem: bytes              # leaf, then its root (what goes into the x5chain)

    @property
    def certificate_pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def certificate_sha256(self) -> str:
        der = self.certificate.public_bytes(serialization.Encoding.DER)
        return "sha256:" + hashlib.sha256(der).hexdigest()


@dataclass
class TestPki:
    credentials: dict[str, Credential]
    ml_dsa: dict[str, mldsa.MLDSA65PrivateKey]

    def pq_public(self, name: str) -> bytes:
        return self.ml_dsa[name].public_key().public_bytes_raw()


def _seed(name: str) -> bytes:
    return hashlib.sha256(SEED_PREFIX + name.encode("ascii")).digest()


def _key_path(keys_dir: Path, name: str) -> Path:
    return keys_dir / f"TEST-ONLY-{name}.key.pem"


def _cert_path(keys_dir: Path, name: str) -> Path:
    return keys_dir / f"TEST-ONLY-{name}.cert.pem"


def _pem(key: object) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM,  # type: ignore[attr-defined]
                             serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _ec_key(keys_dir: Path, name: str) -> ec.EllipticCurvePrivateKey:
    path = _key_path(keys_dir, name)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(f"{path.name} is not an EC key")
        return key
    scalar = int.from_bytes(_seed(name), "big") % (_P256_ORDER - 1) + 1
    key = ec.derive_private_key(scalar, ec.SECP256R1())
    path.write_bytes(_pem(key))
    return key


def _ml_dsa_key(keys_dir: Path, name: str) -> mldsa.MLDSA65PrivateKey:
    path = _key_path(keys_dir, name)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, mldsa.MLDSA65PrivateKey):
            raise ValueError(f"{path.name} is not an ML-DSA-65 key")
        return key
    key = mldsa.MLDSA65PrivateKey.from_seed_bytes(_seed(name))
    path.write_bytes(_pem(key))
    return key


def _name(cn_suffix: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, f"{MARK} - {cn_suffix}"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, MARK),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "onetime-protocol test vectors"),
    ])


def _serial(name: str) -> int:
    return (int.from_bytes(hashlib.sha256(b"serial: " + name.encode()).digest()[:16], "big")
            >> 1) | 1


def _build_certificate(name: str, key: ec.EllipticCurvePrivateKey,
                       issuer: Credential | None) -> x509.Certificate:
    _, cn_suffix, not_before, not_after = CERTIFICATES[name]
    subject = _name(cn_suffix)
    public = key.public_key()
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(issuer.certificate.subject if issuer else subject)
               .public_key(public)
               .serial_number(_serial(name))
               .not_valid_before(utc(not_before))
               .not_valid_after(utc(not_after))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False))
    if issuer is None:
        builder = (builder
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(
                       digital_signature=False, content_commitment=False,
                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                       key_cert_sign=True, crl_sign=True, encipher_only=False,
                       decipher_only=False), critical=True))
        signing_key = key
    else:
        builder = (builder
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(
                       digital_signature=True, content_commitment=False,
                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                       key_cert_sign=False, crl_sign=False, encipher_only=False,
                       decipher_only=False), critical=True)
                   .add_extension(x509.ExtendedKeyUsage(
                       [ExtendedKeyUsageOID.EMAIL_PROTECTION, DOCUMENT_SIGNING_EKU]),
                       critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                       issuer.key.public_key()), critical=False))
        signing_key = issuer.key
    return builder.sign(signing_key, hashes.SHA256(), ecdsa_deterministic=True)


def _credential(keys_dir: Path, name: str, done: dict[str, Credential]) -> Credential:
    if name in done:
        return done[name]
    issuer_name = CERTIFICATES[name][0]
    issuer = _credential(keys_dir, issuer_name, done) if issuer_name else None
    key = _ec_key(keys_dir, name)
    path = _cert_path(keys_dir, name)
    certificate = None
    if path.exists():
        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        public = certificate.public_key()
        if not isinstance(public, ec.EllipticCurvePublicKey) \
                or public.public_numbers() != key.public_key().public_numbers():
            certificate = None                       # stale: rebuild from the key
    if certificate is None:
        certificate = _build_certificate(name, key, issuer)
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    leaf_pem = certificate.public_bytes(serialization.Encoding.PEM)
    chain = leaf_pem + (issuer.certificate_pem if issuer else b"")
    done[name] = Credential(name=name, key=key, certificate=certificate, chain_pem=chain)
    return done[name]


def load_or_create(keys_dir: Path) -> TestPki:
    keys_dir.mkdir(parents=True, exist_ok=True)
    done: dict[str, Credential] = {}
    for name in CERTIFICATES:
        _credential(keys_dir, name, done)
    ml = {name: _ml_dsa_key(keys_dir, name) for name in ML_DSA_KEYS}
    return TestPki(credentials=done, ml_dsa=ml)
