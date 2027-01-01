"""Module 8: look for the files of a finished case, with no scanner installed.

Reads only what slk/detect.py writes: sha256.txt and the small YARA subset of scan.yar (hex strings with ?? and [a-b], text
as ASCII and UTF-16, 'N of them', 'all of them', '$x at 0', an MZ test). Files are read, never run, moved or deleted.
Archives and documents are opened only when the caller passes `inside`; disk images never are.
"""
from __future__ import annotations
import hashlib, mmap, os, re
from dataclasses import dataclass
from typing import Iterator

MZ = 'uint16(0) == 0x5A4D'
MAX_INSIDE = 100_000_000          # larger files are not opened


@dataclass(frozen=True)
class Str:
    """One YARA string. kind 'hex' (body: '41 ?? [0-4] 90') or 'text' (body: printable ASCII); note goes in a comment."""
    id: str
    kind: str
    body: str
    note: str = ''


@dataclass(frozen=True)
class Rule:
    """cond: '[mz and ](N of them | all of them | $id at 0)'."""
    name: str
    desc: str
    sha256: str
    strings: tuple[Str, ...]
    cond: str


def dump(r: Rule) -> str:
    """The rule as YARA source."""
    body = []
    for s in r.strings:
        v = f'{{ {s.body} }}' if s.kind == 'hex' else '"' + s.body.replace('\\', '\\\\').replace('"', '\\"') + '" ascii wide'
        body.append(f'        ${s.id} = {v}' + (f'   // {s.note}' if s.note else ''))
    return '\n'.join([f'rule {r.name}', '{', '    meta:', f'        description = "{r.desc}"', f'        sha256 = "{r.sha256}"', '        source = "sideload-kit"',
                      '    strings:', *body, '    condition:', '        ' + r.cond.replace('mz and', MZ + ' and'), '}', ''])


_RULE = re.compile(r'^rule (\w+)\n\{\n    meta:\n        description = "([^"\n]*)"\n        sha256 = "([0-9a-f]*)"\n.*?    strings:\n(.*?)    condition:\n        ([^\n]+)\n\}$', re.S | re.M)
_STR = re.compile(r'        \$(\w+) = (?:\{ ([0-9A-F?\[\]\- ]+) \}|"((?:[^"\\]|\\.)*)" ascii wide)(?:   // ([^\n]*))?')
_COND = re.compile(r'(mz and )?(?:(\d+|all) of them|\$(\w+) at 0)')

def load(text: str) -> list[Rule]:
    """Rules from a scan.yar written by dump(). Raises ValueError for anything else: a rule must not be skipped in silence."""
    out = []
    for name, desc, sha, strs, cond in _RULE.findall(text):
        ss = []
        for l in strs.splitlines():
            m = _STR.fullmatch(l)
            if not m: raise ValueError(f'rule {name}: cannot read {l.strip()[:60]!r}; use YARA for hand-written rules')
            ss.append(Str(m[1], 'hex', m[2], m[4] or '') if m[2] else Str(m[1], 'text', re.sub(r'\\(.)', r'\1', m[3]), m[4] or ''))
        cond = cond.replace(MZ, 'mz')
        if not ss or not _COND.fullmatch(cond): raise ValueError(f'rule {name}: cannot read its condition; use YARA for hand-written rules')
        out.append(Rule(name, desc, sha, tuple(ss), cond))
    if len(out) != len(re.findall(r'^\s*(?:(?:private|global)\s+)*rule\s', text, re.M)): raise ValueError('scan.yar has rules slk did not write; use YARA for those')
    return out


_cache: dict[Str, tuple[bytes, re.Pattern | None, bytes]] = {}
def _compiled(s: Str) -> tuple[bytes, re.Pattern | None, bytes]:
    """(longest fixed bytes, pattern or None when those bytes are the whole string, UTF-16 form for text)."""
    if s not in _cache:
        if s.kind == 'text': _cache[s] = (s.body.encode(), None, s.body.encode('utf-16le'))
        else:
            pat, runs = b'', [b'']
            for t in s.body.split():
                if t == '??': pat += b'.'; runs.append(b'')
                elif t[0] == '[': lo, hi = t[1:-1].split('-'); pat += b'.{%d,%d}?' % (int(lo), int(hi)); runs.append(b'')
                else: c = bytes.fromhex(t); pat += re.escape(c); runs[-1] += c
            _cache[s] = (max(runs, key=len), re.compile(pat, re.S) if len(runs) > 1 else None, b'')
    return _cache[s]

def _has(s: Str, data, at0: bool = False) -> bool:
    lit, pat, wide = _compiled(s)
    if at0: return bool(pat.match(data)) if pat else data[:len(lit)] == lit
    if data.find(lit) >= 0: return pat is None or bool(pat.search(data))
    return bool(wide) and data.find(wide) >= 0

def matches(r: Rule, data) -> bool:
    """Does the rule match these bytes (bytes or mmap)?"""
    mz, need, at0 = _COND.fullmatch(r.cond).groups()
    if mz and data[:2] != b'MZ': return False
    if at0: return _has(next(s for s in r.strings if s.id == at0), data, True)
    left, need = len(r.strings), len(r.strings) if need == 'all' else int(need)
    for s in r.strings:
        need -= _has(s, data); left -= 1
        if need <= 0: return True
        if left < need: return False
    return False


def walk(paths: list[str], failed: list[str]) -> Iterator[str]:
    """Regular files under paths; links are not followed. Folders that cannot be listed are added to failed."""
    for p in paths:
        if os.path.isdir(p):
            for d, _, fs in os.walk(p, onerror=lambda ex: failed.append(f'{ex.filename}: {ex.strerror}')):
                for f in sorted(fs):
                    q = os.path.join(d, f)
                    if os.path.isfile(q) and not os.path.islink(q): yield q
        elif os.path.isfile(p): yield p
        else: failed.append(f'{p}: no such file or folder')

def scan(paths: list[str], rules: list[Rule], hashes: set[str], failed: list[str], count: list[int], inside=None) -> Iterator[tuple[str, list[str]]]:
    """(path, what matched) for every file that matches. Unreadable files go to failed, count[0] is the number read. inside(bytes, name) gives the
    contents of archives and documents (docrules.inside), which are then tested too."""
    for p in walk(paths, failed):
        try:
            with open(p, 'rb') as f:
                if not os.fstat(f.fileno()).st_size: count[0] += 1; continue
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                    hits = ['sha256'] if hashlib.sha256(m).hexdigest() in hashes else []
                    hits += [r.name for r in rules if matches(r, m)]
                    for d in inside(m[:], os.path.basename(p)) if inside and len(m) <= MAX_INSIDE else ():
                        if hashlib.sha256(d).hexdigest() in hashes: hits.append('sha256 (inside)')
                        hits += [f'{r.name} (inside)' for r in rules if r.name not in hits and matches(r, d)]
                    hits = list(dict.fromkeys(hits))
        except (OSError, ValueError) as ex: failed.append(f'{p}: {getattr(ex, "strerror", None) or ex}'); continue
        count[0] += 1
        if hits: yield p, hits
