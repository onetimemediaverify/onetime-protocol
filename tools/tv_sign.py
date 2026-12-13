"""Make a signed JPEG or MP4 test vector: placeholder, binding, signature, countersignature.

TEST-VECTOR TOOLING ONLY. The steps, for one file:

1. Build the manifest definition with a zero digest and let c2pa-rs make the placeholder
   (JPEG: APP11 segment(s), inserted after SOI and any APP0/APP1; MP4: a C2PA ``uuid`` box,
   placed right after ``ftyp``). For JPEG the data-hash exclusion records the slot's own
   length, so the size is iterated to its fixed point.
2. Compute the hard binding over the media with the placeholder in place (JPEG: SHA-256 of
   everything outside the slot; MP4: c2pa-rs's BMFF v3 hash and Merkle leaves).
3. Rebuild the definition with that binding and sign it with ES256 (``sign_embeddable``); the
   result has exactly the placeholder's size and overwrites it.
4. ``finish(cose, claim, label)`` rewrites the claim signature at the same length -- normally
   the ML-DSA-65 countersignature (``tv_cose.countersign``), or a deliberate defect.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable
from typing import Any

import tv_c2pa
import tv_jumbf
import tv_manifest
import tv_media

DefinitionFor = Callable[[dict[str, Any]], dict[str, Any]]
Finish = Callable[[bytes, bytes, str], bytes]


def _finish(composed: bytes, media_type: str, finish: Finish | None) -> bytes:
    """Apply ``finish`` to the claim signature inside the composed slot bytes, at the same
    length (the claim signature is contiguous in the slot, or nothing is patched)."""
    if finish is None:
        return composed
    store = tv_jumbf.store_from_composed(composed, media_type)
    active = tv_jumbf.active_manifest(store)
    new_cose = finish(active.signature, active.claim, active.label)
    return tv_jumbf.replace_once(composed, active.signature, new_cose)


def sign_jpeg(base: bytes, definition_for: DefinitionFor, *, key: Any, chain_pem: bytes,
              finish: Finish | None) -> bytes:
    media_type = "image/jpeg"
    callback = tv_c2pa.es256_callback(key)
    offset = tv_jumbf.jpeg_insert_point(base)
    zero = bytes(32)
    slot = 0
    for _ in range(8):
        b = tv_c2pa.builder(definition_for(tv_manifest.jpeg_binding(
            placeholder_offset=offset, slot_size=slot, digest=zero)), callback, chain_pem)
        if tv_c2pa.hash_type(b, media_type) != "DataHash":
            raise RuntimeError("c2pa-rs did not choose a data hash for JPEG")
        placeholder = tv_c2pa.placeholder(b, media_type)
        if len(placeholder) == slot:
            break
        slot = len(placeholder)
    else:
        raise RuntimeError("placeholder size did not converge")
    with_slot = base[:offset] + placeholder + base[offset:]
    digest = hashlib.sha256(with_slot[:offset] + with_slot[offset + slot:]).digest()
    b = tv_c2pa.builder(definition_for(tv_manifest.jpeg_binding(
        placeholder_offset=offset, slot_size=slot, digest=digest)), callback, chain_pem)
    if len(tv_c2pa.placeholder(b, media_type)) != slot:
        raise RuntimeError("the signed manifest no longer fits its placeholder")
    composed = tv_c2pa.sign_embeddable(b, media_type)
    if len(composed) != slot:
        raise RuntimeError(f"signed manifest is {len(composed)} bytes; the slot is {slot}")
    composed = _finish(composed, media_type, finish)
    return with_slot[:offset] + composed + with_slot[offset + slot:]


def sign_mp4(definition_for: DefinitionFor, *, key: Any, chain_pem: bytes,
             finish: Finish | None) -> bytes:
    media_type = "video/mp4"
    callback = tv_c2pa.es256_callback(key)
    count = math.ceil(tv_media.mp4_mdat_payload_bytes() / tv_c2pa.MERKLE_CHUNK_BYTES)
    zero_binding = tv_manifest.mp4_binding(digest=bytes(32), leaves=[bytes(32)] * count)
    b = tv_c2pa.builder(definition_for(zero_binding), callback, chain_pem)
    if tv_c2pa.hash_type(b, media_type) != "BmffHash":
        raise RuntimeError("c2pa-rs did not choose a BMFF hash for MP4")
    placeholder = tv_c2pa.placeholder(b, media_type)
    media = tv_media.synthetic_mp4(after_ftyp=placeholder)
    offset = tv_jumbf.boxes(media)[0].end                      # right after ftyp
    if media[offset:offset + len(placeholder)] != placeholder:
        raise RuntimeError("placeholder not where expected")
    digest, leaves = tv_c2pa.bmff_merkle_binding(media, zero_binding, chain_pem)
    b = tv_c2pa.builder(definition_for(tv_manifest.mp4_binding(digest=digest, leaves=leaves)),
                        callback, chain_pem)
    if len(tv_c2pa.placeholder(b, media_type)) != len(placeholder):
        raise RuntimeError("the signed manifest no longer fits its placeholder")
    composed = tv_c2pa.sign_embeddable(b, media_type)
    if len(composed) != len(placeholder):
        raise RuntimeError("signed manifest size differs from the placeholder")
    composed = _finish(composed, media_type, finish)
    return media[:offset] + composed + media[offset + len(placeholder):]
