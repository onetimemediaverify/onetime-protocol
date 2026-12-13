"""N1-P's salted manifest commitment and the sealed tree head an anchor publishes.

Status: implemented and rehearsed on a staging test topic, NOT deployed in production.

**The commitment** (one leaf per capture)::

    C = SHA-256( frame(DOMAIN) || frame(environment) || frame(salt) || frame(SHA-256(store)) )

``frame(x)`` is ``len(x)`` as 4 bytes big-endian followed by ``x``, so no two inputs encode
alike. ``DOMAIN`` is the ASCII string ``OneTime/N1-P/manifest-commitment/v1``; ``environment``
is the environment name in ASCII (for example ``staging``); ``salt`` is 32 random bytes;
``store`` is the COMPLETE C2PA manifest store embedded in the file (the JUMBF ``c2pa``
superbox: every manifest, the claim, its COSE_Sign1 signature and certificate chain, and the
ML-DSA-65 countersignature where present). A commitment therefore binds exact signature
bytes, never only pixels. Without the salt a commitment cannot be linked to any file.

**The sealed head.** The commitments are the leaves of one append-only RFC 6962 tree per
environment (``onetime.public-commitments/1``, see ``merkle.py``). A Hedera anchor never
publishes the tree's size or root, only::

    H = SHA-256( frame(HEAD_DOMAIN) || frame(environment) || frame(checkpoint_digest)
                 || frame(size as 8 bytes big-endian) || frame(root) )

with ``HEAD_DOMAIN`` = ``OneTime/N1-P/anchored-head/v1`` and ``checkpoint_digest`` the
anchor's own ``checkpoint_digest`` text (``sha256:`` and 64 lowercase hex digits) in ASCII.
A verifier recomputes the root from the file's commitment and the package's audit path, then
H from that root and the package's size, and compares it with the anchor's ``public.head``.

Every link is SHA-256; nothing here is a signature. Who signed the manifest is decided by the
manifest's own signatures; the time comes from Hedera consensus.
"""

from __future__ import annotations

import hashlib
import re

#: The public commitment tree's identifier, as anchors name it (``public.tree``).
PUBLIC_TREE_ID = "onetime.public-commitments/1"
DOMAIN = b"OneTime/N1-P/manifest-commitment/v1"
HEAD_DOMAIN = b"OneTime/N1-P/anchored-head/v1"
SALT_BYTES = 32
#: The largest tree size a package or a seal may state (the branch's package bound).
MAX_TREE_SIZE = 2**40

_ENVIRONMENT = re.compile(r"[a-z][a-z0-9-]{0,31}")
_CHECKPOINT_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class CommitmentError(ValueError):
    """An input that no commitment or seal can be computed from."""


def frame(value: bytes) -> bytes:
    """``len(value)`` as 4 bytes big-endian, then ``value``."""
    if len(value) >= 2**32:
        raise CommitmentError("a framed value is shorter than 4 GiB")
    return len(value).to_bytes(4, "big") + value


def is_environment(value: object) -> bool:
    """An environment name: lowercase ASCII letter, then up to 31 of ``[a-z0-9-]``."""
    return isinstance(value, str) and _ENVIRONMENT.fullmatch(value) is not None


def store_digest(store: bytes) -> bytes:
    """SHA-256 of the complete manifest store."""
    return hashlib.sha256(store).digest()


def commitment(*, environment: str, salt: bytes, store: bytes) -> bytes:
    """C for one capture, from the complete manifest store and its 32-byte salt."""
    if not is_environment(environment):
        raise CommitmentError("not an environment name")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_BYTES:
        raise CommitmentError("a salt is 32 bytes")
    if not isinstance(store, (bytes, bytearray)) or not store:
        raise CommitmentError("an empty manifest store commits to nothing")
    return hashlib.sha256(frame(DOMAIN) + frame(environment.encode("ascii")) + frame(bytes(salt))
                          + frame(store_digest(bytes(store)))).digest()


def seal_digest(*, environment: str, checkpoint_digest: str, size: int, root: bytes) -> bytes:
    """H for a tree of ``size`` leaves with ``root``, anchored with ``checkpoint_digest``."""
    if not is_environment(environment):
        raise CommitmentError("not an environment name")
    if not isinstance(checkpoint_digest, str) \
            or _CHECKPOINT_DIGEST.fullmatch(checkpoint_digest) is None:
        raise CommitmentError("not a checkpoint digest (sha256:<64 lowercase hex>)")
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size < 2**63:
        raise CommitmentError("not a tree size")
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise CommitmentError("a root is 32 bytes")
    return hashlib.sha256(frame(HEAD_DOMAIN) + frame(environment.encode("ascii"))
                          + frame(checkpoint_digest.encode("ascii"))
                          + frame(size.to_bytes(8, "big")) + frame(bytes(root))).digest()


__all__ = ["CommitmentError", "DOMAIN", "HEAD_DOMAIN", "MAX_TREE_SIZE", "PUBLIC_TREE_ID",
           "SALT_BYTES", "commitment", "frame", "is_environment", "seal_digest", "store_digest"]
