#!/usr/bin/env python3
"""Build / extend slk/data/api_names.txt from a directory of Windows binaries (e.g. a System32 copy).

    python3 -I tools/build_api_names.py <dir> [-o slk/data/api_names.txt] [--dry-run]

Walks <dir> recursively, parses every *.dll/*.exe/*.drv/*.sys with pefile (export directory
only, nothing is executed), collects every named export plus the module file names themselves
(lower-case, e.g. kernel32.dll — many loaders hash those too) and merges them into the
dictionary: comment lines stay where they are, names are de-duplicated (case-sensitive) and
sorted (case-insensitive key, then exact). Prints files scanned / parse failures / names before
and after. --dry-run only prints the counts.
"""
from __future__ import annotations
import argparse, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import pefile

EXTS = ('.dll', '.exe', '.drv', '.sys')
DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'slk', 'data', 'api_names.txt')


def exports_of(path: str) -> set[str]:
    """Named exports of one PE (export directory only). Raises pefile.PEFormatError on a broken file."""
    pe = pefile.PE(path, fast_load=True)
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        ex = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        if not ex: return set()
        return {s.name.decode('ascii', errors='replace') for s in ex.symbols if s.name}
    finally:
        pe.close()


def collect(root: str) -> tuple[set[str], int, int]:
    """Walk root for PE files -> (names, files_scanned, parse_failures). Module file names are
    included lower-case."""
    names: set[str] = set(); scanned = failed = 0
    for d, _, files in os.walk(root):
        for f in sorted(files):
            if not f.lower().endswith(EXTS): continue
            scanned += 1
            try: names |= exports_of(os.path.join(d, f))
            except (pefile.PEFormatError, OSError, ValueError, AttributeError): failed += 1; continue
            names.add(f.lower())
    return names, scanned, failed


def merge_names(existing_lines: list[str], new_names: set[str]) -> list[str]:
    """Merge new_names into the dictionary text. Comment lines (#...) keep their relative order
    at the top; all names (old + new) follow, de-duplicated case-sensitively and sorted with a
    case-insensitive key (ties broken by the exact string). Returns the new lines (no newlines)."""
    comments = [l.rstrip('\n') for l in existing_lines if l.startswith('#')]
    names = {l.strip() for l in existing_lines if l.strip() and not l.startswith('#')}
    names |= {n.strip() for n in new_names if n.strip() and not n.startswith('#')}
    return comments + sorted(names, key=lambda n: (n.lower(), n))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dir', help='directory holding Windows binaries (recursed)')
    ap.add_argument('-o', '--out', default=DEFAULT_OUT, help='dictionary file to merge into (default slk/data/api_names.txt)')
    ap.add_argument('--dry-run', action='store_true', help='print counts only, write nothing')
    a = ap.parse_args(argv)
    new, scanned, failed = collect(a.dir)
    existing = open(a.out, encoding="utf-8").read().splitlines() if os.path.exists(a.out) else []
    before = len({l.strip() for l in existing if l.strip() and not l.startswith('#')})
    merged = merge_names(existing, new)
    after = len(merged) - sum(1 for l in merged if l.startswith('#'))
    print(f'files scanned: {scanned}  parse failures: {failed}  exports found: {len(new)}')
    print(f'names before: {before}  after: {after}  added: {after - before}')
    if a.dry_run: print('dry run: nothing written'); return 0
    with open(a.out, 'w', encoding='utf-8') as f: f.write('\n'.join(merged) + '\n')
    print('wrote', a.out)
    return 0


if __name__ == '__main__': sys.exit(main())
