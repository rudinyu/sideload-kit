"""Family drivers: one module per (loader DLL, container) pair.

Each driver exposes  is_candidate(raw: bytes) -> bool  (cheap byte-level test) and
analyze(container_path, out_dir, ...) -> dict  (the whole decrypt chain, JSON-friendly, every
artefact tagged with a file offset / RVA). ``match`` picks the driver for a triaged file.
"""
from __future__ import annotations
import os
from types import ModuleType
from . import teniodl_db, rainmeter_bin

DRIVERS: list[ModuleType] = [teniodl_db, rainmeter_bin]
NAME_HINTS = {teniodl_db: ('zymophore.db',), rainmeter_bin: ('.bin',)}

def match(triage_rec: dict, path: str) -> ModuleType | None:
    """Return the driver whose is_candidate() accepts the file, or None.
    Only non-PE files are considered. A filename hint (zymophore.db, *.bin) orders the drivers
    first but never decides by itself: the byte test must pass."""
    if triage_rec.get('type') != 'data': return None
    raw = open(path, 'rb').read()
    name = os.path.basename(path).lower()
    hinted = [d for d in DRIVERS if any(name.endswith(h) for h in NAME_HINTS.get(d, ()))]
    for drv in hinted + [d for d in DRIVERS if d not in hinted]:
        if drv.is_candidate(raw): return drv
    return None
