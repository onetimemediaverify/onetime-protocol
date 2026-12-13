# 10 -- The share archive

Chat apps and social networks often re-encode a photo or video they are sent as media, which
removes its Content Credentials. The OneTime app therefore offers to share a capture as a ZIP
archive: a ZIP is passed on as a file, and the original inside it is stored byte for byte. This
document specifies that archive and every rule the reference verifier applies before it opens
one (`src/onetime_verifier/archive.py`, `src/onetime_verifier/limits.py`).

## What the OneTime app writes

| Property | Value |
|---|---|
| Entries | exactly two, in this order: the media file, then `README.md` |
| Media entry name | `onetime_<milliseconds>.jpg` or `onetime_<milliseconds>.mp4` |
| Compression | STORE (method 0) for both entries: the media bytes are the original bytes |
| Not present | directories, comments, extra fields, encryption, ZIP64, any other file |

`README.md` is an informational text for the recipient. It is not signed and carries no
evidence.

## How a verifier reads it

A share ZIP is identified by its first four bytes, `50 4b 03 04` (`src/onetime_verifier/media.py`).
The archive is attacker-controlled, so the verifier accepts only the shape above (with a small,
stated tolerance) and refuses everything else. A refused archive is reported as `input.format`
FAIL with code `archive.refused`, and the verdict is `UNREADABLE` (`src/onetime_verifier/verify.py`).

### Accepted

- One media entry whose name ends in `.jpg`, `.jpeg` or `.mp4` (compared case-insensitively),
  and at most one entry named `README.md` (compared case-insensitively), in either order. A ZIP
  with only the media entry is accepted.
- Each entry stored (method 0) or deflated (method 8).

### Refused

The verifier MUST refuse the archive when any of these holds (`extract_media`, `_check_entry`):

| Condition | Rule |
|---|---|
| The archive file is larger than 4 GiB + 1 MiB | size (reported with code `input.too_large`) |
| It is not a readable ZIP | structure |
| It has no entries, or more than 2 | `MAX_ARCHIVE_ENTRIES` = 2 |
| The central directory is larger than 64 KiB (46 bytes per entry plus its name, extra field and comment) | `MAX_ARCHIVE_CENTRAL_DIRECTORY` |
| An entry name does not match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, or contains `..` | no paths, drive letters, backslashes, leading dots or traversal |
| An entry has the encryption flag (general-purpose bit 0) | no encryption |
| An entry uses a compression method other than STORE or DEFLATE | method |
| An entry's sizes or offset are `0xFFFFFFFF` or more, or it has a ZIP64 extra field (header id `0x0001`) | no ZIP64 |
| An entry is a directory | no directories |
| A stored entry's compressed and uncompressed sizes differ | consistency |
| A deflated entry declares no compressed data but a non-zero size | consistency |
| A deflated entry's uncompressed size is more than 10 times its compressed size | `MAX_ARCHIVE_DEFLATE_RATIO`: possible ZIP bomb |
| An entry is neither `README.md` nor a name ending in `.jpg`, `.jpeg` or `.mp4` | unexpected entry |
| There is not exactly one media entry, or there is more than one `README.md` | shape |
| `README.md` is larger than 64 KiB | `MAX_ARCHIVE_README_BYTES` |
| The media entry declares more than 4 GiB | `MAX_MEDIA_BYTES` |
| Reading the media entry yields more bytes than declared, a different total, or a different CRC-32 | integrity of the copy |
| Reading `README.md` fails (it is read to the end so its CRC-32 is checked, never parsed) | integrity |
| Any entry cannot be read (for example a local header that disagrees with the central directory, as Python's `zipfile` detects when it opens the entry) | structure |

### Extraction

The media entry is streamed into a new private temporary directory, under a fixed name chosen by
the verifier (`media.jpg`, `media.jpeg` or `media.mp4`), created exclusively and with owner-only
permissions where the platform supports them, never under a name the archive chose. It is deleted when verification ends
(`src/onetime_verifier/archive.py`, `src/onetime_verifier/verify.py`).

## After extraction

The extracted media is verified exactly as if it had been supplied on its own, starting with
identification from its bytes (`03-c2pa-manifest.md`). An entry named `.jpg` that is not a JPEG
or MP4 -- for example a ZIP inside the ZIP -- is reported as `UNSUPPORTED_FORMAT`. The report
records the container (`media.container` = `zip`), the entry name (`media.entry`) and whether a
README was present (`media.readme_present`).

Nothing in `README.md` affects the result: it is never parsed or trusted.
