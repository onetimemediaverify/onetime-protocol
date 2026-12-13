# 02 -- Serialization

A signature is only as precise as the bytes it covers. This document fixes how the verifier
reads bytes out of a file and how it builds the bytes it verifies signatures over.

Two rules apply throughout:

- **Nothing is re-encoded.** The claim, the claim signature's protected header and the ES256
  signature are used exactly as they are embedded in the file, never as a library
  re-serialised them (`src/onetime_verifier/jumbf.py`, `src/onetime_verifier/cose.py`).
- **Refuse rather than repair.** Every parser here is a security boundary: input comes from a
  file anyone may have written. A structure that is malformed, ambiguous or out of bounds is
  refused, and the file does not verify.

## CBOR

CBOR is defined by RFC 8949. The reference verifier has one encoder and one strict decoder
(`src/onetime_verifier/cbor.py`).

### Deterministic encoding (what the verifier builds)

The verifier builds three CBOR structures itself, and they MUST be encoded with RFC 8949
section 4.2.1 core deterministic encoding:

- the ES256 `Sig_structure` (`04-signatures.md`);
- the RFC 9338 `Countersign_structure` and its parts `sign_protected` and `external_aad`
  (`04-signatures.md`);
- nothing else. (The claim, the protected header and the signatures are embedded bytes.)

The encoder supports exactly these types, with these encodings:

| Value | Encoding |
|---|---|
| unsigned integer | major type 0, shortest head |
| negative integer `n` | major type 1 with argument `-1 - n`, shortest head |
| byte string | major type 2, definite length |
| text string | major type 3, UTF-8, definite length |
| array | major type 4, definite length |
| map | major type 5, definite length, entries sorted by the bytewise lexicographic order of their encoded keys; duplicate keys are an error |
| `false`, `true`, `null` | `0xf4`, `0xf5`, `0xf6` |

"Shortest head" means an argument below 24 is encoded in the initial byte, and otherwise in
the smallest of 1, 2, 4 or 8 following bytes that can hold it. No floating-point values, no
tags and no indefinite-length items are ever encoded.

Example: `sign_protected` for a 32-byte key identifier `kid` is the map `{1: -49, 4: kid}`,
encoded as

    a2 01 38 30 04 58 20 <32 bytes of kid>

(`a2` map of 2; `01` key 1; `38 30` the integer -49; `04` key 4; `58 20` a 32-byte string.)

### Strict decoding (what the verifier reads)

The verifier decodes CBOR from a file only in the claim signature: the `COSE_Sign1_Tagged`
structure, its protected header, and the countersignature inside it. (The claim and the
assertions are decoded and validated by the C2PA validator, `03-c2pa-manifest.md`.) The decoder
MUST refuse:

- indefinite-length items and reserved length values;
- non-shortest heads, for lengths, integers and tag numbers alike: a non-shortest head is a
  second encoding of the same value, and two encodings of one value is how signatures get
  confused;
- duplicate map keys;
- map keys that are arrays, maps, tags, floats or booleans;
- text strings that are not valid UTF-8;
- simple values other than `false`, `true` and `null` (floats are decoded but never encoded);
- tags, except where the caller allows them (the claim signature's tag 18 and its contents);
- trailing bytes after the single top-level item;
- nesting deeper than 24 levels, or more than 65,536 items in one decode.

The countersignature's protected header MUST additionally be in deterministic encoding:
decoding and re-encoding it MUST reproduce exactly the same bytes (`cbor.is_canonical`,
`src/onetime_verifier/cose.py`).

## JUMBF

The C2PA manifest store is a JUMBF structure (ISO/IEC 19566-5). The reference verifier reads
it with its own parser (`src/onetime_verifier/jumbf.py`), because the post-quantum
countersignature covers the claim and the claim signature byte for byte.

### Boxes

Every box starts with a 4-byte big-endian length `LBox` and a 4-byte type `TBox`:

- `LBox = 1`: an 8-byte big-endian `XLBox` follows and holds the length;
- `LBox = 0`: the box extends to the end of its enclosing box;
- otherwise `LBox` is the length, header included.

A box length smaller than its header, or extending beyond its enclosing box, is refused.
Boxes inside a superbox MUST tile it exactly: trailing bytes are refused.

A superbox has type `jumb`. Its first child MUST be a description box (type `jumd`) of at least
25 bytes: the 8-byte header, a 16-byte content-type UUID and a 1-byte toggles field. When bit
`0x02` of the toggles is set, a null-terminated UTF-8 label follows; an unterminated or
non-UTF-8 label is refused.

### The manifest store

    manifest store         superbox, label "c2pa"
      manifest             superbox, label "urn:c2pa:..."   (the last one is the active manifest)
        c2pa.assertions    superbox
        c2pa.claim.v2      superbox holding exactly one "cbor" box: the claim bytes
        c2pa.signature     superbox holding exactly one "cbor" box: the COSE_Sign1_Tagged bytes

A verifier MUST refuse a store unless:

- it is exactly one superbox, labelled `c2pa`;
- every child of the store is a superbox (a manifest);
- every manifest holds exactly one claim superbox, labelled `c2pa.claim.v2` or `c2pa.claim`, and
  exactly one superbox labelled `c2pa.signature`;
- each of those holds exactly one content box of type `cbor`;
- the store holds at least one manifest.

The active manifest is the last manifest in the store. When the C2PA validator reports an active
manifest, the reference verifier also requires the two to be the same; if they differ, the file
is refused (`active_manifest`, `src/onetime_verifier/jumbf.py`).

Where the store sits in a JPEG or an MP4 is specified in `03-c2pa-manifest.md`.

## Limits

Every size and count is bounded. Exceeding a bound refuses the input; it is never truncated
and then accepted.

| Bound | Value | Module |
|---|---|---|
| Input file (media or share ZIP) | 4 GiB + 1 MiB | `src/onetime_verifier/limits.py` |
| Media file inside a share ZIP | 4 GiB | `src/onetime_verifier/limits.py` |
| Manifest store | 4 MiB | `src/onetime_verifier/jumbf.py` |
| JUMBF boxes per store | 4,096 | `src/onetime_verifier/jumbf.py` |
| JUMBF nesting depth | 8 | `src/onetime_verifier/jumbf.py` |
| JPEG segments before the image data | 65,536 | `src/onetime_verifier/jumbf.py` |
| MP4 top-level boxes | 100,000 | `src/onetime_verifier/jumbf.py` |
| C2PA `uuid` box in an MP4 | 4 MiB + 64 bytes | `src/onetime_verifier/jumbf.py` |
| CBOR nesting depth | 24 | `src/onetime_verifier/cbor.py` |
| CBOR items per decode, and array or map length | 65,536 | `src/onetime_verifier/cbor.py` |
| Share ZIP entries | 2 | `src/onetime_verifier/limits.py` |
| Share ZIP central directory | 64 KiB | `src/onetime_verifier/limits.py` |
| `README.md` in a share ZIP | 64 KiB | `src/onetime_verifier/limits.py` |
| Deflate ratio of a ZIP entry (uncompressed : compressed) | 10 | `src/onetime_verifier/limits.py` |
| Long-term proof package file, read before parsing | 64 KiB | `src/onetime_verifier/limits.py` |
| `onetime.proof-package/2` (`17-proof-package.md`) | 8 KiB | `src/onetime_verifier/n1p/package.py` |
| Hedera anchor message (`16-hedera-anchoring.md`) | 1024 bytes | `src/onetime_verifier/n1p/anchor.py` |
| One mirror-node answer | 64 KiB | `src/onetime_verifier/n1p/hedera.py` |
| Each file of a trust directory | 1 MiB | `src/onetime_verifier/trust.py` |

Large videos are read by seeking: the manifest store is located without loading the media into
memory, and the file's SHA-256 is computed in 1 MiB chunks (`src/onetime_verifier/jumbf.py`,
`src/onetime_verifier/media.py`).
