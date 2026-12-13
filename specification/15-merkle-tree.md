# 15 -- The public commitment tree and its sealed head (N1-P)

**Status: implemented, not deployed** (`14-commitments.md`).

The commitments of `14-commitments.md` are the leaves of one append-only Merkle tree per
environment, identified as `onetime.public-commitments/1` (`PUBLIC_TREE_ID`,
`src/onetime_verifier/n1p/commitment.py`). The tree follows RFC 6962 and RFC 9162. An anchor
publishes only a sealed digest of the tree's head, never its size or root. The reference
implementation is `src/onetime_verifier/n1p/merkle.py` and `seal_digest` in
`src/onetime_verifier/n1p/commitment.py`.

## Hashing

    leaf hash  = SHA-256( 0x00 || C )                 C = the 32-byte commitment
    node hash  = SHA-256( 0x01 || left || right )
    MTH(D[0:1]) = the leaf hash of D[0]
    MTH(D[0:n]) = node hash( MTH(D[0:k]), MTH(D[k:n]) ),  k = the largest power of two < n

The `0x00` and `0x01` prefixes keep a leaf from being read as an interior node (RFC 6962,
section 2.1). Every hash is SHA-256 and 32 bytes.

## Inclusion proof

An inclusion proof is the RFC 6962 audit path (section 2.1.1): the sibling hashes from the leaf
up to the root, leaf end first. A verifier recomputes the root from the leaf hash, the leaf's
index, the tree size and the path, as RFC 9162 section 2.1.3.2 specifies
(`root_from_inclusion`):

1. Refuse the proof if `tree_size` is 0, if `index` is not in `0 .. tree_size - 1`, or if the
   leaf hash or any path entry is not 32 bytes.
2. If `tree_size` is 1, the path MUST be empty and the root is the leaf hash.
3. Set `fn = index`, `sn = tree_size - 1`, `r = leaf hash`.
4. For each path entry `p`, in order:
   - if `sn` is 0, refuse the proof;
   - if `fn` is odd or `fn == sn`: set `r = node hash(p, r)`; then, while `fn` is even and not
     0, shift `fn` and `sn` right by one bit;
   - otherwise set `r = node hash(r, p)`;
   - shift `fn` and `sn` right by one bit.
5. After the last entry, `sn` MUST be 0; otherwise refuse the proof. The root is `r`.

A path of the wrong length for the stated index and size is refused in step 4 or 5. The
reference verifier reports a refused path as `n1p.inclusion` FAIL with code
`n1p.inclusion.path_shape`; this is the only N1-P failure it can find offline
(`src/onetime_verifier/n1p/verify.py`, `17-proof-package.md`).

The verifier checks inclusion only. It does not check consistency proofs between tree sizes.

## Limits

| Value | Range | Where |
|---|---|---|
| tree size in a proof package | 1 to 2^40 | `MAX_TREE_SIZE`, `commitment.py`; `package.py` |
| leaf index | 0 to tree size - 1 | `package.py` |
| audit path length in a proof package | at most 64 entries (a tree of 2^40 leaves needs at most 40) | `MAX_AUDIT_PATH`, `package.py` |
| tree size in a sealed head | 1 to 2^63 - 1 | `seal_digest`, `commitment.py` |

## The sealed head

An anchor never states the commitment tree's size or root. It carries only the sealed head `H`
(`seal_digest`):

    H = SHA-256( frame(HEAD_DOMAIN) || frame(environment) || frame(checkpoint_digest)
                 || frame(size) || frame(root) )

| Input | Value |
|---|---|
| `HEAD_DOMAIN` | the ASCII bytes of `OneTime/N1-P/anchored-head/v1` (29 bytes, so its frame begins `00 00 00 1d`) |
| `environment` | the environment name, in ASCII (`14-commitments.md`) |
| `checkpoint_digest` | the anchor's own `checkpoint_digest` field, as ASCII text: `sha256:` followed by 64 lowercase hex digits (71 bytes) |
| `size` | the tree size as an 8-byte unsigned big-endian integer (so its frame begins `00 00 00 08`) |
| `root` | the 32-byte tree root |

`frame` is defined in `14-commitments.md`. `H` is written in the anchor as 64 lowercase hex
digits (`public.head`, `16-hedera-anchoring.md`).

Including `checkpoint_digest` binds the head to the one anchor that carries it: the same tree
head sealed with another anchor's digest gives a different `H`. The verifier does not check the
checkpoint that `checkpoint_digest` names; it uses the text only as an input to `H`.

## Checking a package against an anchor

Given the file's commitment `C` and a proof package (`17-proof-package.md`), a verifier MUST:

1. compute `root` from `leaf hash(C)`, the package's `leaf_index`, `tree_size` and
   `audit_path` (above);
2. compute `H` from the package's `environment`, the anchor's `checkpoint_digest`, the
   package's `tree_size` and that `root`;
3. compare `H`, as 64 lowercase hex digits, with the anchor's `public.head`.

If they differ, `n1p.inclusion` is FAIL with code `n1p.inclusion.sealed_head_mismatch`, and the
report records both heads. A wrong salt, another file, a changed leaf index, tree size or audit
path, or another anchor all fail this way: the recomputed head differs. If they are equal,
`n1p.inclusion` is PASS, and only then `n1p.commitment` becomes PASS
(`src/onetime_verifier/n1p/verify.py`).

Because the head is read from the anchor, step 3 needs online mode and N1-P trust material.
Offline, the reference verifier performs only step 1, which checks the path's shape, and
reports `n1p.inclusion` as `NOT_CHECKED` with code `n1p.inclusion.offline`.
