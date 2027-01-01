"""Strict URL path canonicalisation for default-deny scope checks."""
import re
from urllib.parse import unquote_to_bytes

_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_AMBIGUOUS = re.compile(r"%(2f|5c|25)", re.I)


def canonical_path(path: str) -> str | None:
    """Return a safe decoded path, or None for ambiguous encodings/traversal."""
    path = path or "/"
    if not path.startswith("/") or "\\" in path or "#" in path or "?" in path:
        return None
    if _BAD_ESCAPE.search(path) or _AMBIGUOUS.search(path):
        return None
    try:
        decoded = unquote_to_bytes(path).decode("utf-8")
    except UnicodeError:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in decoded):
        return None
    segments = decoded.split("/")[1:]
    for index, segment in enumerate(segments):
        if segment.split(";", 1)[0] in {".", ".."}:
            return None
        if not segment and index != len(segments) - 1:
            return None
    return decoded


def path_matches(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(
        prefix == "/" or path == prefix.rstrip("/")
        or path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )
