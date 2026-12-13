"""RFC 6962 / RFC 9162 Merkle tree arithmetic for N1-P's public commitment tree.

::

    leaf hash   = SHA-256( 0x00 || C )            C = the 32-byte commitment (commitment.py)
    node hash   = SHA-256( 0x01 || left || right )
    MTH(D[n])   = node(MTH(D[0:k]), MTH(D[k:n])),  k = the largest power of two < n

The 0x00 / 0x01 prefixes keep a leaf from ever being read as an interior node. A verifier
needs only :func:`root_from_inclusion` (RFC 9162 section 2.1.3.2): the root that a leaf hash
and its audit path prove for a tree of a given size, or None when the path cannot belong to
such a tree. :func:`merkle_root` and :func:`inclusion_proof` build trees for test vectors.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two strictly less than ``n`` (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root_from_inclusion(leaf: bytes, index: int, tree_size: int,
                        path: Sequence[bytes]) -> bytes | None:
    """The root that ``leaf`` (a leaf HASH) at ``index`` and its audit ``path`` prove for a
    tree of ``tree_size`` leaves, or None when the path cannot belong to such a tree (wrong
    length, index out of range, a sibling that is not 32 bytes)."""
    if tree_size <= 0 or not 0 <= index < tree_size or len(leaf) != 32:
        return None
    if any(len(sibling) != 32 for sibling in path):
        return None
    if tree_size == 1:
        return leaf if not path else None
    fn, sn = index, tree_size - 1
    computed = leaf
    for sibling in path:
        if sn == 0:
            return None
        if fn % 2 == 1 or fn == sn:
            computed = node_hash(sibling, computed)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            computed = node_hash(computed, sibling)
        fn >>= 1
        sn >>= 1
    return computed if sn == 0 else None


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """MTH over already-hashed leaves (non-empty)."""
    if not leaves:
        raise ValueError("an empty tree has no root here")
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(index: int, leaves: Sequence[bytes]) -> list[bytes]:
    """RFC 6962 section 2.1.1 audit path for ``leaves[index]`` (already-hashed leaves)."""
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return [*inclusion_proof(index, leaves[:k]), merkle_root(leaves[k:])]
    return [*inclusion_proof(index - k, leaves[k:]), merkle_root(leaves[:k])]


__all__ = ["LEAF_PREFIX", "NODE_PREFIX", "inclusion_proof", "leaf_hash", "merkle_root",
           "node_hash", "root_from_inclusion"]
