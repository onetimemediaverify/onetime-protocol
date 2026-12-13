# 14 -- Commitments (N1-P)

**Status: implemented, not deployed.** OneTime does not issue long-term proofs in production,
and the built-in production trust has `"n1p": null` (`17-proof-package.md`).

N1-P, OneTime's long-term proof, shows that a file's manifest store existed no later than a
time fixed by Hedera consensus. It has four parts:

1. a salted **commitment** to the file's manifest store (this document);
2. the commitment as a leaf of OneTime's public **commitment tree** (`15-merkle-tree.md`);
3. the tree's **sealed head**, written to a Hedera topic in an **anchor** message
   (`15-merkle-tree.md`, `16-hedera-anchoring.md`);
4. a **proof package** that carries the salt and the positions needed to recompute all of it
   from the file (`17-proof-package.md`).

The reference implementation is `src/onetime_verifier/n1p/commitment.py`.

## Framing

Every value hashed in N1-P is framed:

    frame(x) = len(x) as 4 bytes, unsigned big-endian  ||  x

A framed value MUST be shorter than 2^32 bytes. Because each value carries its length, no two
different sequences of values frame to the same bytes (`frame`).

## The commitment

    C = SHA-256( frame(DOMAIN) || frame(environment) || frame(salt) || frame(SHA-256(store)) )

| Input | Value |
|---|---|
| `DOMAIN` | the ASCII bytes of `OneTime/N1-P/manifest-commitment/v1` (35 bytes, so its frame begins `00 00 00 23`) |
| `environment` | the environment name, in ASCII |
| `salt` | 32 bytes |
| `store` | the complete manifest store embedded in the file (below) |

`C` is 32 bytes. The salt and the inner `SHA-256(store)` are 32 bytes each, so each of their
frames begins `00 00 00 20`.

Known answers are in `test-vectors/n1p/tree.json` (synthetic, environment `test`) and
`test-vectors/n1p/kat/public-proof-vectors.json`.

## The environment

An environment name MUST match `[a-z][a-z0-9-]{0,31}`: a lowercase ASCII letter, then up to 31
lowercase letters, digits or hyphens (`is_environment`). It separates domains: a commitment made
for one environment is never equal to one made for another, and each environment has its own
commitment tree.

A verifier MUST check that the package, the anchor and its own trust material name the same
environment: a package for another environment fails `n1p.package.environment_mismatch`, and an
anchor for another environment fails `n1p.anchor.environment_mismatch`
(`src/onetime_verifier/n1p/verify.py`, `17-proof-package.md`).

## The salt

The salt is 32 random bytes chosen when the commitment is made (`SALT_BYTES`). The commitment
tree is public; without the salt, a commitment cannot be linked to any file. Whoever holds a
proof package holds the salt and can make that link.

The salt has exactly one written form: unpadded base64url (RFC 4648, section 5) of the 32
bytes, which is 43 characters from `A-Z a-z 0-9 - _` (`salt_text`,
`src/onetime_verifier/n1p/package.py`). A reader MUST refuse:

- any other length, padding (`=`), whitespace or character;
- a non-canonical spelling: the last character encodes 4 data bits and 2 unused bits, and the
  unused bits MUST be zero, so that each salt has exactly one spelling (`parse_salt`).

A refused salt makes the package malformed (`n1p.package.malformed`).

## What is committed

`store` is the complete C2PA manifest store embedded in the file: the JUMBF `c2pa` superbox,
from the start of its box header to the end its own length field states, as the verifier
extracts it (`store_from_file`, `src/onetime_verifier/jumbf.py`; `02-serialization.md`,
`03-c2pa-manifest.md`). For a JPEG it is reassembled from the APP11 segments; for an MP4 it is
the JUMBF inside the C2PA `uuid` box.

The store holds every manifest, the claim, the COSE_Sign1 claim signature with its certificate
chain, and the ML-DSA-65 countersignature where present. A commitment therefore binds the exact
signature bytes. An empty store commits to nothing and is refused (`commitment`).

## What a commitment does not cover

**N1-P commits to the manifest store, not to the media bytes.** The media is covered only by
the C2PA hard binding inside the claim (`03-c2pa-manifest.md`). A proof package therefore never
replaces the hard-binding check:

- A file whose media was changed but whose manifest store was kept has the same commitment, and
  its proof package can pass every `n1p.*` check. The file still fails `media.integrity` and is
  reported `ALTERED_OR_DAMAGED`.
- A proof package alone never shows that a file is unaltered. `VERIFIED` always requires every
  file check of `11-verification-procedure.md`; N1-P only adds independent evidence of when the
  manifest store existed (`07-historical-validity.md`).

**Computing a commitment proves nothing by itself.** Anyone can compute a commitment from any
file and any salt. The reference verifier reports `n1p.commitment` as `NOT_CHECKED` with code
`n1p.commitment.unconfirmed` until `n1p.inclusion` has shown that OneTime's anchored tree
contains it, and as `PASS` only then (`src/onetime_verifier/n1p/verify.py`).
