"""Resource limits. Every input is attacker-controlled; every size is bounded."""

from __future__ import annotations

MAX_MEDIA_BYTES = 4 * 1024 * 1024 * 1024        # 4 GiB: far above any OneTime capture
MAX_PROOF_PACKAGE_BYTES = 64 * 1024             # an N1-P package is under 8 KiB
MAX_ARCHIVE_BYTES = MAX_MEDIA_BYTES + 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2                         # the media file and an optional README.md
MAX_ARCHIVE_README_BYTES = 64 * 1024
MAX_ARCHIVE_CENTRAL_DIRECTORY = 64 * 1024
MAX_ARCHIVE_DEFLATE_RATIO = 10                  # uncompressed : compressed, deflated entries
READ_CHUNK = 1024 * 1024
