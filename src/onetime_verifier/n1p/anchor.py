"""OneTime's Hedera anchor messages ``onetime.hedera.anchor/1``, ``/2`` and ``/3``.

An anchor is one Hedera Consensus Service message on OneTime's witness topic: a canonical
CBOR map (RFC 8949 section 4.2.1 core deterministic encoding: definite lengths, shortest
heads, map keys sorted by their encoded bytes; no tags, no floats), at most 1024 bytes,
committing to one signed checkpoint of OneTime's integrity log. Text-keyed fields:

==========================  ======  ======  ======  ==========================================
field                        /1      /2      /3     value
==========================  ======  ======  ======  ==========================================
``format``                   req.    req.    req.   ``onetime.hedera.anchor/1`` | ``/2`` | ``/3``
``environment``              req.    req.    req.   environment name
``origin``                   req.    req.    req.   exactly ``onetime.integrity.v1``
``tree_size``                req.    req.    --     unsigned integer: the integrity log's size
``checkpoint_digest``        req.    req.    req.   ``sha256:<64 lowercase hex>``
``signed_checkpoint_digest`` req.    req.    req.   ``sha256:<64 lowercase hex>``
``prev_checkpoint_digest``   opt.    opt.    opt.   ``sha256:<64 lowercase hex>`` (absent at genesis)
``issued_at``                req.    req.    req.   RFC 3339 instant (text)
``public``                   --      req.    opt.   ``{"tree": "onetime.public-commitments/1",
                                                     "head": "<64 lowercase hex>"}`` exactly
==========================  ======  ======  ======  ==========================================

``public.head`` is the SEALED head of N1-P's commitment tree (``commitment.seal_digest``): no
anchor states the public tree's size or root. ``/3`` also omits the integrity log's size
(still bound through ``checkpoint_digest``). Only ``/2`` and ``/3`` with ``public`` can prove
an N1-P package. Anything else -- another field, a missing field, a non-canonical encoding,
a ``public`` with more or fewer keys (the pre-release ``/2`` that carried ``size`` and
``root``) -- is refused.

Hedera is a witness, not a signer: the message carries no OneTime signature. It is OneTime's
because only the holder of the topic's submit key can write to the topic (``topic_keys.py``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .. import cbor
from .commitment import PUBLIC_TREE_ID, is_environment

ANCHOR_V1 = "onetime.hedera.anchor/1"
ANCHOR_V2 = "onetime.hedera.anchor/2"
ANCHOR_V3 = "onetime.hedera.anchor/3"
ANCHOR_FORMATS = (ANCHOR_V1, ANCHOR_V2, ANCHOR_V3)
#: Formats that can carry the sealed public head, hence prove a package.
PUBLIC_FORMATS = (ANCHOR_V2, ANCHOR_V3)
ORIGIN = "onetime.integrity.v1"
MAX_ANCHOR_BYTES = 1024
FIELDS = ("format", "environment", "origin", "tree_size", "checkpoint_digest",
          "signed_checkpoint_digest", "prev_checkpoint_digest", "issued_at")

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})")
_FUTURE_FORMAT = re.compile(r"onetime\.hedera\.anchor/\d{1,4}")


class AnchorError(ValueError):
    """Not a well-formed OneTime anchor message."""


class AnchorUnsupported(AnchorError):
    """A later anchor version this verifier does not know."""


@dataclass(frozen=True)
class Anchor:
    format: str
    environment: str
    checkpoint_digest: str
    signed_checkpoint_digest: str
    prev_checkpoint_digest: str | None
    issued_at: str
    tree_size: int | None
    public_head: str | None
    fields: dict[str, Any]

    @property
    def has_public(self) -> bool:
        return self.format in PUBLIC_FORMATS and self.public_head is not None


def check_fields(anchor: dict[str, Any]) -> None:
    """The allowlist rules every anchor is written and read under (AnchorError)."""
    form = anchor.get("format")
    if form not in ANCHOR_FORMATS:
        if isinstance(form, str) and _FUTURE_FORMAT.fullmatch(form):
            raise AnchorUnsupported(f"{form} is not an anchor version this verifier knows")
        raise AnchorError("not an onetime.hedera.anchor/1, /2 or /3")
    allowed = set(FIELDS) | ({"public"} if form != ANCHOR_V1 else set())
    required = set(FIELDS) - {"prev_checkpoint_digest"}
    if form == ANCHOR_V2:
        required |= {"public"}
    if form == ANCHOR_V3:
        allowed -= {"tree_size"}
        required -= {"tree_size"}
    if set(anchor) - allowed:
        raise AnchorError("an anchor carries only its allowlisted fields")
    if required - set(anchor):
        raise AnchorError("an anchor is missing a required field")
    if "public" in anchor:
        public = anchor["public"]
        if not isinstance(public, dict) or set(public) != {"tree", "head"} \
                or public["tree"] != PUBLIC_TREE_ID \
                or not (isinstance(public["head"], str) and _HEX64.fullmatch(public["head"])):
            raise AnchorError("the anchor's public field is not a sealed public-tree head")
    if not is_environment(anchor["environment"]):
        raise AnchorError("the anchor's environment is not an environment name")
    if anchor["origin"] != ORIGIN:
        raise AnchorError("the anchor's origin is not OneTime's integrity log")
    if form != ANCHOR_V3:
        size = anchor["tree_size"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise AnchorError("the anchor's tree_size is not a size")
    for name in ("checkpoint_digest", "signed_checkpoint_digest", "prev_checkpoint_digest"):
        if name in anchor and not (isinstance(anchor[name], str)
                                   and _DIGEST.fullmatch(anchor[name])):
            raise AnchorError(f"the anchor's {name} is not a SHA-256 digest")
    if not isinstance(anchor["issued_at"], str) or not _INSTANT.fullmatch(anchor["issued_at"]):
        raise AnchorError("the anchor's issued_at is not an instant")


def decode_anchor(message: bytes) -> Anchor:
    """An anchor read back from the topic, held to the rules it was written under."""
    if not isinstance(message, (bytes, bytearray)) or not message \
            or len(message) > MAX_ANCHOR_BYTES:
        raise AnchorError("not an anchor message (empty or over 1024 bytes)")
    try:
        raw = cbor.decode(bytes(message))
    except cbor.CborError:
        raise AnchorError("the anchor is not CBOR") from None
    if not isinstance(raw, dict) or not all(isinstance(k, str) for k in raw):
        raise AnchorError("the anchor is not a text-keyed CBOR map")
    if not cbor.is_canonical(bytes(message)):
        raise AnchorError("the anchor is not canonical CBOR")
    check_fields(raw)
    public = raw.get("public")
    return Anchor(format=raw["format"], environment=raw["environment"],
                  checkpoint_digest=raw["checkpoint_digest"],
                  signed_checkpoint_digest=raw["signed_checkpoint_digest"],
                  prev_checkpoint_digest=raw.get("prev_checkpoint_digest"),
                  issued_at=raw["issued_at"], tree_size=raw.get("tree_size"),
                  public_head=public["head"] if isinstance(public, dict) else None,
                  fields=raw)


def encode_anchor(anchor: dict[str, Any]) -> bytes:
    """Canonical CBOR of an anchor (test vectors); refused rather than truncated."""
    check_fields(anchor)
    message = cbor.encode(dict(anchor))
    if len(message) > MAX_ANCHOR_BYTES:
        raise AnchorError("an anchor never needs more than one HCS message")
    return message


__all__ = ["ANCHOR_FORMATS", "ANCHOR_V1", "ANCHOR_V2", "ANCHOR_V3", "Anchor", "AnchorError",
           "AnchorUnsupported", "FIELDS", "MAX_ANCHOR_BYTES", "ORIGIN", "PUBLIC_FORMATS",
           "check_fields", "decode_anchor", "encode_anchor"]
