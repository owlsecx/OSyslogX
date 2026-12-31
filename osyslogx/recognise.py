from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Tuple

from .presence import path_is_file

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*\[Journal\]
 | ^\s*\$[A-Za-z]\w+\s+\S | ^\s*(?:module|input|action|global|template|ruleset|include|main_queue|parser|timezone)\s*\( | ^\s*[*a-z][\w,*]*(?:\.[!=]*[*a-z]\w*)(?:;[^\s]+)*\s+[-/@|:*&?~^\w]\S*
 | ^\s*@(?:version|include|define|module)\b | ^\s*(?:source|destination|log|filter|options|parser|rewrite|template)\b[^\n{]*\{
 | ^\s*(?:rotate\s+\d+|daily|weekly|monthly|yearly|hourly|(?:no)?compress|(?:no)?missingok|(?:not)?ifempty|(?:no)?dateext|su\s+\S+\s+\S+|(?:max|min)?size\s+\S+|maxage\s+\d+|create(?:\s+\d+.*)?|copytruncate|delaycompress|sharedscripts|postrotate|include\s+/\S+|tabooext\b.*)\s*$
 | ^\s*["']?/[^\n{]*\{""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path: Path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    try:
        files = [path] if path_is_file(path) else sorted(p for p in path.rglob("*") if path_is_file(p))[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "cannot be read"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no log daemon setting in it"


def known_only(paths: Any, skipped: List[Tuple[Path, str]], leave: Tuple[str, ...] = ()) -> Any:
    """The same list (or dict of lists) without unknown files; those go to `skipped`."""
    if isinstance(paths, dict):
        return {k: v if k in leave else known_only(v, skipped) for k, v in paths.items()}
    out = []
    for p in paths:
        reason = why_unknown(p)
        if reason:
            skipped.append((p, reason))
        else:
            out.append(p)
    return out
