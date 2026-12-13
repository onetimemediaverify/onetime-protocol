"""The N1-P proof package ``onetime.proof-package/2``: strict parsing.

A package is exported by the owner of one capture, with consent, and is irrevocable once
exported. It is UTF-8 JSON with exactly these fields (OneTime writes it with sorted keys and no
whitespace; a reader accepts any JSON whitespace)::

    {"format": "onetime.proof-package/2",
     "environment": "<environment name>",
     "commitment": {"salt": "<43 unpadded base64url characters = 32 bytes>",
                    "leaf_index": <0 .. tree_size-1>,
                    "tree_size": <1 .. 2^40>,
                    "audit_path": ["<64 lowercase hex>", ...]},          (at most 64)
     "anchor": {"network": "mainnet" | "testnet",
                "topic_id": "0.0.<1-12 digits>",
                "sequence_number": <1 .. 2^53>,
                "consensus_timestamp": "<seconds>.<9 digits>"}}

It carries no key, no certificate, no Merkle root and no identifier: every trust decision
comes from the verifier's own trust file, and the root is recomputed from the file. Parsing
refuses rather than repairs: an unknown or missing field, a duplicate JSON key, a value out
of range, a float, a non-canonical salt spelling or more than 8 KiB is an error.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any

from .commitment import MAX_TREE_SIZE, SALT_BYTES, is_environment

PACKAGE_FORMAT = "onetime.proof-package/2"
#: The private-archive evidence package of OneTime's own verifier: not verifiable here.
HISTORICAL_EVIDENCE_FORMAT = "onetime.historical-evidence/1"
MAX_PACKAGE_BYTES = 8 * 1024
#: Bytes read to recognise another package kind before refusing it.
MAX_SNIFF_BYTES = 1024 * 1024
MAX_AUDIT_PATH = 64
MAX_SEQUENCE_NUMBER = 2**53
NETWORKS = ("mainnet", "testnet")

_FIELDS = {"format", "environment", "commitment", "anchor"}
_COMMITMENT_FIELDS = {"salt", "leaf_index", "tree_size", "audit_path"}
_ANCHOR_FIELDS = {"network", "topic_id", "sequence_number", "consensus_timestamp"}
_TOPIC = re.compile(r"0\.0\.\d{1,12}")
_CONSENSUS = re.compile(r"\d{1,12}\.\d{9}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SALT = re.compile(r"[A-Za-z0-9_-]{43}")
_OTHER_PACKAGE = re.compile(r"onetime\.proof-package/\d{1,4}")


class PackageError(ValueError):
    """Not a well-formed ``onetime.proof-package/2``."""

    code = "n1p.package.malformed"


class PackageUnsupported(PackageError):
    """A package kind or version this verifier does not verify."""

    code = "n1p.package.unsupported_format"


@dataclass(frozen=True)
class AnchorPosition:
    network: str
    topic_id: str
    sequence_number: int
    consensus_timestamp: str


@dataclass(frozen=True)
class ProofPackage:
    environment: str
    salt: bytes
    leaf_index: int
    tree_size: int
    audit_path: tuple[bytes, ...]
    anchor: AnchorPosition

    def to_dict(self) -> dict[str, Any]:
        return {"format": PACKAGE_FORMAT, "environment": self.environment,
                "commitment": {"salt": salt_text(self.salt), "leaf_index": self.leaf_index,
                               "tree_size": self.tree_size,
                               "audit_path": [h.hex() for h in self.audit_path]},
                "anchor": {"network": self.anchor.network, "topic_id": self.anchor.topic_id,
                           "sequence_number": self.anchor.sequence_number,
                           "consensus_timestamp": self.anchor.consensus_timestamp}}

    def serialize(self) -> bytes:
        """The bytes OneTime exports: sorted keys, no whitespace."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")


def salt_text(salt: bytes) -> str:
    """The one written form of a 32-byte salt: unpadded base64url (RFC 4648 section 5)."""
    return base64.urlsafe_b64encode(salt).decode("ascii").rstrip("=")


def parse_salt(value: Any) -> bytes:
    """Exactly 43 base64url characters, no padding, no whitespace, and the canonical spelling
    of 32 bytes (the two unused low bits of the last character are zero)."""
    if not isinstance(value, str) or _SALT.fullmatch(value) is None:
        raise PackageError("the salt is not 43 unpadded base64url characters")
    try:
        salt = base64.urlsafe_b64decode(value + "=")
    except (binascii.Error, ValueError):
        raise PackageError("the salt is not base64url") from None
    if len(salt) != SALT_BYTES or salt_text(salt) != value:
        raise PackageError("the salt is not the canonical base64url of 32 bytes")
    return salt


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise PackageError("the package repeats a JSON key")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise PackageError(f"the package contains the non-JSON constant {name}")


def _json(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PackageError("the package is not UTF-8") from None
    if text.startswith("\ufeff"):
        raise PackageError("the package starts with a byte-order mark")
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except PackageError:
        raise
    except (ValueError, RecursionError):
        raise PackageError("the package is not JSON") from None


def _int(value: Any, low: int, high: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise PackageError(f"{name} is out of range")
    return value


def parse_package(data: bytes) -> ProofPackage:
    """Strictly parse one package (raises :class:`PackageError` or
    :class:`PackageUnsupported`)."""
    if not isinstance(data, (bytes, bytearray)):
        raise PackageError("a package is bytes")
    data = bytes(data)
    if len(data) > MAX_SNIFF_BYTES:
        raise PackageError("the package is too large")
    raw = _json(data)
    if not isinstance(raw, dict):
        raise PackageError("the package is not a JSON object")
    form = raw.get("format")
    if form == HISTORICAL_EVIDENCE_FORMAT:
        raise PackageUnsupported(
            "an onetime.historical-evidence/1 package needs OneTime's private integrity "
            "archive keys; this verifier checks onetime.proof-package/2 only")
    if isinstance(form, str) and form != PACKAGE_FORMAT and _OTHER_PACKAGE.fullmatch(form):
        raise PackageUnsupported(f"{form} is not a package version this verifier supports")
    if form != PACKAGE_FORMAT:
        raise PackageError("not an onetime.proof-package/2")
    if len(data) > MAX_PACKAGE_BYTES:
        raise PackageError("the package is larger than 8 KiB")
    if set(raw) != _FIELDS:
        raise PackageError("the package carries other or missing fields")
    environment = raw["environment"]
    if not is_environment(environment):
        raise PackageError("not an environment name")
    c, a = raw["commitment"], raw["anchor"]
    if not isinstance(c, dict) or set(c) != _COMMITMENT_FIELDS:
        raise PackageError("the commitment carries other or missing fields")
    if not isinstance(a, dict) or set(a) != _ANCHOR_FIELDS:
        raise PackageError("the anchor carries other or missing fields")
    salt = parse_salt(c["salt"])
    size = _int(c["tree_size"], 1, MAX_TREE_SIZE, "tree_size")
    index = _int(c["leaf_index"], 0, size - 1, "leaf_index")
    path = c["audit_path"]
    if not isinstance(path, list) or len(path) > MAX_AUDIT_PATH \
            or not all(isinstance(h, str) and _HEX64.fullmatch(h) for h in path):
        raise PackageError("the audit path is not a list of at most 64 SHA-256 hashes")
    network, topic, stamp = a["network"], a["topic_id"], a["consensus_timestamp"]
    if not (isinstance(network, str) and network in NETWORKS
            and isinstance(topic, str) and _TOPIC.fullmatch(topic)
            and isinstance(stamp, str) and _CONSENSUS.fullmatch(stamp)):
        raise PackageError("the anchor position is malformed")
    sequence = _int(a["sequence_number"], 1, MAX_SEQUENCE_NUMBER, "sequence_number")
    return ProofPackage(environment, salt, index, size, tuple(bytes.fromhex(h) for h in path),
                        AnchorPosition(network, topic, sequence, stamp))


__all__ = ["AnchorPosition", "HISTORICAL_EVIDENCE_FORMAT", "MAX_AUDIT_PATH", "MAX_PACKAGE_BYTES",
           "NETWORKS", "PACKAGE_FORMAT", "PackageError", "PackageUnsupported", "ProofPackage",
           "parse_package", "parse_salt", "salt_text"]
