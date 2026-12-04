"""Known-binary hashes: a small deny/allow file keyed by SHA-256.

  {"deny":  {"<sha256>": "nsenter"},
   "allow": {"<sha256>": "curl"}}

A hash in "deny" is flagged when it is executed, whatever name it runs under (a copied
nsenter called `ls` is still nsenter); a hash in "allow" only labels the process in the context
shown to the LLM. The file is empty by default because hashes differ per distribution and
version; fill it with `sha256sum` of nsenter, curl and busybox in the target image.
Pick another file with AGENTPROCTOR_KNOWN_BINARIES or `load(path)`. Standard library only.
"""
from __future__ import annotations

import json
import os
from typing import Optional

DEFAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_binaries.json")
ENV_VAR = "AGENTPROCTOR_KNOWN_BINARIES"

_table: Optional[dict] = None


def load(path: Optional[str] = None) -> dict:
    """Read and install the table; a missing or malformed file gives an empty one."""
    global _table
    path = path or os.environ.get(ENV_VAR) or DEFAULT_PATH
    table = {"deny": {}, "allow": {}}
    try:
        with open(path) as f:
            data = json.load(f)
        for key in table:
            table[key] = {str(h).lower(): str(n) for h, n in (data.get(key) or {}).items()}
    except (OSError, ValueError, AttributeError):
        pass
    _table = table
    return table


def lookup(sha256: Optional[str]) -> tuple[str, str]:
    """(verdict, name) for a hash: ("deny"|"allow", tool name), or ("", "") when unknown."""
    if not sha256:
        return "", ""
    table = _table if _table is not None else load()
    h = sha256.lower()
    for verdict in ("deny", "allow"):
        if h in table[verdict]:
            return verdict, table[verdict][h]
    return "", ""
