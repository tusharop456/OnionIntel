"""
Content policy enforcement for the CTI pipeline.

Provides:
- MIME type safety checking
- Terminal escape sequence sanitization
- Magic-byte file signature detection
- Context-snippet size limiting
"""

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# MIME type policy
# ---------------------------------------------------------------------------

# Page-level MIME types accepted for .onion HTML collection
_SAFE_PAGE_CONTENT_TYPES = frozenset({
    "text/html",
    "text/plain",
    "application/xhtml+xml",
})

# Media MIME types accepted for evidence collection (image/video only)
_SAFE_IMAGE_TYPES = frozenset({
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
})

_SAFE_VIDEO_TYPES = frozenset({
    "video/mp4",
    "video/webm",
})

_SAFE_MEDIA_TYPES = _SAFE_IMAGE_TYPES | _SAFE_VIDEO_TYPES

# Magic byte signatures: (offset, bytes) -> mime_type
_MAGIC_SIGNATURES: list[tuple[int, bytes, str]] = [
    (0, b"\xff\xd8\xff",           "image/jpeg"),
    (0, b"\x89PNG\r\n\x1a\n",     "image/png"),
    (0, b"GIF87a",                 "image/gif"),
    (0, b"GIF89a",                 "image/gif"),
    (0, b"RIFF",                   "image/webp"),   # RIFF....WEBP – checked further below
    (8, b"WEBP",                   "image/webp"),
    (0, b"\x00\x00\x00\x18ftyp",  "video/mp4"),
    (0, b"\x00\x00\x00\x20ftyp",  "video/mp4"),
    (0, b"ftyp",                   "video/mp4"),    # offset 4 actually, but covers some
    (4, b"ftypisom",               "video/mp4"),
    (4, b"ftypmp42",               "video/mp4"),
    (4, b"ftypM4V ",               "video/mp4"),
    (0, b"\x1aE\xdf\xa3",         "video/webm"),   # EBML header (MKV/WebM)
]

# ---------------------------------------------------------------------------
# Terminal sanitization
# ---------------------------------------------------------------------------

# Remove ANSI/VT100 escape sequences (e.g. colour codes, cursor movement)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b"           # ESC character
    r"("
    r"\[[0-9;]*[A-Za-z]"   # CSI sequences  ESC [ … letter
    r"|"
    r"\][^\x07]*\x07"       # OSC sequences  ESC ] … BEL
    r"|"
    r"[PX^_][^\x1b]*\x1b\\"  # DCS/PM/APC/SOS
    r"|"
    r"."                    # single-char escapes
    r")",
    re.DOTALL,
)

# Remove additional control characters (other than tab and newline)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Maximum safe context-snippet size stored in the database
_MAX_CONTEXT_SNIPPET = 500


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def is_safe_content_type(content_type_header: str, mode: str = "page") -> bool:
    """
    Return True if the Content-Type header is acceptable for the given mode.

    Parameters
    ----------
    content_type_header : str
        Value of the HTTP Content-Type response header.
    mode : str
        "page"  – HTML/text page collection (default)
        "image" – image media download
        "video" – video media download
        "media" – any allowed media type

    Notes
    -----
    This function is advisory only.  Actual MIME type must be confirmed by
    magic-byte inspection (detect_mime_from_bytes) before trusting.
    """
    if not content_type_header:
        return False

    # Extract MIME type before any "; charset=..." suffix
    ct = content_type_header.lower().split(";")[0].strip()

    if mode == "page":
        return any(ct.startswith(safe) for safe in _SAFE_PAGE_CONTENT_TYPES)
    elif mode == "image":
        return ct in _SAFE_IMAGE_TYPES
    elif mode == "video":
        return ct in _SAFE_VIDEO_TYPES
    elif mode == "media":
        return ct in _SAFE_MEDIA_TYPES
    else:
        return False


def detect_mime_from_bytes(data: bytes) -> Optional[str]:
    """
    Inspect the first bytes of *data* using magic byte signatures.

    Returns the detected MIME type string, or None if unrecognised.

    This is a conservative implementation using only the most reliable
    signatures.  It intentionally rejects anything not in the allowlist.
    """
    if not data or len(data) < 8:
        return None

    for offset, signature, mime_type in _MAGIC_SIGNATURES:
        end = offset + len(signature)
        if data[offset:end] == signature:
            # Extra check for WEBP: bytes 0-3 = RIFF, bytes 8-11 = WEBP
            if mime_type == "image/webp" and offset == 0:
                if len(data) >= 12 and data[8:12] != b"WEBP":
                    continue
            return mime_type

    # Check ftyp at offset 4 (common MP4 variant)
    if len(data) >= 8 and data[4:8] == b"ftyp":
        return "video/mp4"

    return None


def mime_mismatch(reported_mime: str, detected_mime: Optional[str]) -> bool:
    """
    Return True if the reported MIME type significantly disagrees with the
    detected magic-byte MIME type.

    A "significant mismatch" is when the detected type is in a completely
    different category than the reported type (e.g. reported image/png but
    magic bytes say video/mp4, or detected application/x-executable).

    Returns False (no mismatch) if detected_mime is None (unknown content).
    """
    if detected_mime is None:
        return False

    # Normalise to category
    def _category(mime: str) -> str:
        m = (mime or "").lower().split(";")[0].strip()
        if m.startswith("image/"):
            return "image"
        if m.startswith("video/"):
            return "video"
        if m.startswith("text/"):
            return "text"
        return "other"

    rep_cat = _category(reported_mime)
    det_cat = _category(detected_mime)
    if rep_cat != det_cat and det_cat != "other":
        logger.warning(
            "MIME_MISMATCH: reported '%s' but detected '%s'",
            reported_mime,
            detected_mime,
        )
        return True
    return False


def sanitize_terminal_str(text: str, max_length: Optional[int] = None) -> str:
    """
    Strip ANSI escape sequences and dangerous control characters from *text*
    before it is displayed in a terminal or stored in a log.

    Parameters
    ----------
    text : str
        Input text that may contain terminal escape sequences.
    max_length : int, optional
        If given, truncate the result to this many characters.

    Returns
    -------
    str
        Safe text with all escape sequences removed.
    """
    if not text:
        return ""

    result = _ANSI_ESCAPE_RE.sub("", text)
    result = _CONTROL_CHAR_RE.sub("", result)

    if max_length is not None and len(result) > max_length:
        result = result[:max_length]

    return result


def safe_context_snippet(text: str, keyword: str = "", max_len: int = _MAX_CONTEXT_SNIPPET) -> str:
    """
    Extract a safe, size-limited context snippet around *keyword* in *text*.

    - Strips terminal escape sequences.
    - Limits to max_len characters.
    - If keyword is given, tries to center the snippet around the keyword.
    """
    clean = sanitize_terminal_str(text)
    if not clean:
        return ""

    if keyword:
        idx = clean.lower().find(keyword.lower())
        if idx >= 0:
            half = max_len // 2
            start = max(0, idx - half)
            end = min(len(clean), idx + half)
            return clean[start:end]

    return clean[:max_len]
