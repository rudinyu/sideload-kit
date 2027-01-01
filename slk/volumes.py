"""Module 7: archives split over several files. groups() finds the sets among the files of one folder, analyze() reads a set as one archive.

Known sets: name.7z.001, .002 … (also for any other file cut into pieces), name.z01 … + name.zip, name.part1.rar …, name.rar + name.r00 …, and cabinets that
name each other. Offsets of what is found are offsets in the part that it starts in, and that part is named."""
from __future__ import annotations
import re, struct
from . import archive, cab, filetype, rar

MAX_PARTS = 1000
_NAMES = [(re.compile(p, re.I), k) for p, k in ((r'(.+)\.(\d{3})', 'raw'), (r'(.+)\.part(\d+)\.rar', 'rar'), (r'(.+)\.r(\d\d)', 'old rar'), (r'(.+)\.z(\d\d)', 'zip'))]

def groups(files: list[tuple[str, str, bytes]]) -> list[dict]:
    """files: [(name, format, first 64 bytes or more)] of one folder. Returns [{kind, lead, parts: [index, in order], name: what the whole is called, missing: [names or numbers]}].
    lead is the index of the file under which the set is reported."""
    found: dict = {}; low = {n.lower(): i for i, (n, _, _) in enumerate(files)}
    for i, (n, fmt, head) in enumerate(files):
        if fmt == filetype.CAB:
            try: h = cab.header(head)
            except ValueError: continue
            if h['flags'] & 3: found.setdefault(('cab', h['set'], n.lower().rpartition('/')[0]), {})[h['index'] + 1] = i
            continue
        for rx, k in _NAMES:
            if m := rx.fullmatch(n): found.setdefault((k, m[1].lower(), m[1]), {})[int(m[2])] = i; break
    out = []
    for (k, base, name), got in found.items():
        nums = sorted(got)
        if k == 'old rar':
            first = low.get(f'{base}.rar')
            if first is None: continue
            order, k, start = {-1: first} | got, 'rar', -1
        elif k == 'zip':
            first = low.get(f'{base}.zip')
            if first is None: continue
            order, start = got | {nums[-1] + 1: first}, 1
        else: order, start = got, 1
        ks = sorted(order)
        if k == 'raw' and (ks[0] != 1 or len(ks) < 2) or len(ks) > MAX_PARTS or k == 'rar' and files[order[ks[0]]][1] != filetype.RAR: continue
        if k != 'cab' and len(ks) < 2: continue
        parts = [order[x] for x in ks]; missing = [str(x) for x in range(start, ks[-1]) if x not in order]
        if k == 'cab':
            name = files[parts[0]][0]
            if len(parts) < 2: continue
        out.append(dict(kind=k, lead=first if k == 'zip' else parts[0], parts=parts, name=name + {'zip': '.zip'}.get(k, ''), missing=missing))
    return out

def _join_zip(parts: list[bytes]) -> bytes:
    """One ZIP file from the parts: the directory counts from the start of each part, so its offsets are corrected."""
    raw = bytearray(b''.join(parts)); end = raw.rfind(b'PK\5\6'); starts = [sum(map(len, parts[:i])) for i in range(len(parts))]
    try:
        _, disk, _, n, size, at = struct.unpack_from('<4H2I', raw, end + 4); o = starts[disk] + at
        for _ in range(n):
            if raw[o:o + 4] != b'PK\1\2': raise ValueError
            a, b, c, d = struct.unpack_from('<4H', raw, o + 28); where, = struct.unpack_from('<I', raw, o + 42); struct.pack_into('<H', raw, o + 34, 0); struct.pack_into('<I', raw, o + 42, starts[d] + where); o += 46 + a + b + c
        struct.pack_into('<4H2I', raw, end + 4, 0, 0, n, n, size, starts[disk] + at)
    except (struct.error, IndexError, ValueError): raise ValueError('the directory of the split archive is damaged or a part is missing') from None
    return bytes(raw)

def analyze(kind: str, name: str, parts: list[tuple[str, bytes]], missing: list[str]) -> dict:
    """parts: [(name, bytes)] in order. Same result as the other readers; children of a set that is only cut into pieces are the one whole file."""
    res = dict(iocs=[], findings=[], children=[], text=None); raws = [b for _, b in parts]
    note = lambda what: res['findings'].append(dict(what=what, strength='', where='file offset 0x0', seen=''))
    if missing: note(f'NOT OPENED: parts missing from the set: {", ".join(missing[:20])}')
    if sum(map(len, raws)) > archive.MAX_ALL: note('NOT OPENED: the parts are larger than the limit together'); return res
    if kind in ('raw', 'zip'):
        if missing: return res
        if kind == 'raw' and raws[1][:6] == rar.V4[:6] == raws[0][:6]: kind = 'rar'
        else:
            try: data = _join_zip(raws) if kind == 'zip' else b''.join(raws)
            except ValueError as ex: note(f'NOT OPENED: {ex}'); return res
            res['children'] = [dict(name=name, data=data, offset=0, note=f'joined from {len(parts)} parts')]; return res
    got = archive._packed(raws, rar.read if kind == 'rar' else lambda r, n, p: (*cab.read(r, n), False))
    for c in got['children']: c['volume'] = parts[c.pop('part', 0)][0]
    got['findings'] = res['findings'] + got['findings']; return got
