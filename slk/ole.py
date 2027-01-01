"""Module 7 helper: OLE compound files (MS-CFB) and the VBA source inside them (MS-OVBA). Reading only, bounded, no dependency."""
from __future__ import annotations
import re, struct

MAGIC = bytes.fromhex('d0cf11e0a1b11ae1')
_END, MAX_STREAM, MAX_ENTRIES = 0xFFFFFFFA, 100_000_000, 20_000

def streams(raw: bytes) -> list[dict]:
    """[{path, data, offset}] of every stream; offset is the file offset of its first byte. Raises ValueError for a broken header;
    a stream with a broken chain is cut at the break and marked cut=True."""
    if raw[:8] != MAGIC or len(raw) < 1536: raise ValueError('not an OLE file')
    shift, mshift = struct.unpack_from('<HH', raw, 30)
    if shift not in (9, 12) or mshift != 6: raise ValueError('unusual sector size')
    ss = 1 << shift; pos = lambda s: (s + 1) * ss
    dir_start, _, cutoff, mini_start, _, difat, ndifat = struct.unpack_from('<7I', raw, 48)
    fat_sectors = [s for s in struct.unpack_from('<109I', raw, 76) if s < _END]
    for _ in range(min(ndifat, 1000)):
        if difat >= _END or pos(difat) + ss > len(raw): break
        *more, difat = struct.unpack_from(f'<{ss // 4}I', raw, pos(difat)); fat_sectors += [s for s in more if s < _END]
    fat: list[int] = []
    for s in fat_sectors:
        if pos(s) + ss <= len(raw): fat += struct.unpack_from(f'<{ss // 4}I', raw, pos(s))
        else: fat += [0xFFFFFFFF] * (ss // 4)
    def chain(s, table, limit):
        out, seen = [], set()
        while s < _END and s < len(table) and s not in seen and len(out) < limit: seen.add(s); out.append(s); s = table[s]
        return out
    body = lambda secs: b''.join(raw[pos(s):pos(s) + ss] for s in secs)
    d = body(chain(dir_start, fat, MAX_ENTRIES // 4))
    ents = []
    for o in range(0, len(d) - 127, 128):
        n, = struct.unpack_from('<H', d, o + 64)
        left, right, child = struct.unpack_from('<3I', d, o + 68); start, size = struct.unpack_from('<IQ', d, o + 116)
        ents.append(dict(name=d[o:o + max(0, min(n, 64) - 2)].decode('utf-16le', 'replace'), kind=d[o + 66], left=left, right=right, child=child, start=start, size=size & (0xFFFFFFFF if shift == 9 else 2 ** 63 - 1)))
    if not ents or ents[0]['kind'] != 5: raise ValueError('no root entry')
    root_secs = chain(ents[0]['start'], fat, len(raw) // ss + 1); mini = body(root_secs)
    mf = body(chain(mini_start, fat, len(raw) // ss + 1)); minifat = list(struct.unpack(f'<{len(mf) // 4}I', mf[:len(mf) // 4 * 4]))
    out, todo, seen = [], [(ents[0]['child'], '')], set()
    while todo:
        i, prefix = todo.pop()
        if i >= len(ents) or i in seen: continue
        seen.add(i); e = ents[i]; path = f'{prefix}/{e["name"]}' if prefix else e['name']
        todo += [(e['left'], prefix), (e['right'], prefix)]
        if e['kind'] == 1: todo.append((e['child'], path))
        if e['kind'] != 2: continue
        size = min(e['size'], MAX_STREAM)
        if size < cutoff:
            secs = chain(e['start'], minifat, size // 64 + 1); data = b''.join(mini[s * 64:s * 64 + 64] for s in secs)
            k = secs[0] * 64 if secs else 0; off = pos(root_secs[k // ss]) + k % ss if k // ss < len(root_secs) else 0
        else:
            secs = chain(e['start'], fat, size // ss + 1); data = body(secs); off = pos(secs[0]) if secs else 0
        s = dict(path=path, data=data[:size], offset=off)
        if len(data) < size or e['size'] > MAX_STREAM: s['cut'] = True
        out.append(s)
    return sorted(out, key=lambda s: s['path'])

def decompress(data: bytes, start: int = 0) -> bytes:
    """MS-OVBA 2.4.1 container at start. Stops quietly at damaged data, so the part before it is kept."""
    if start >= len(data) or data[start] != 1: return b''
    out, o = bytearray(), start + 1
    while o + 2 <= len(data) and len(out) < MAX_STREAM:
        head, = struct.unpack_from('<H', data, o); end, o = min(o + (head & 0xFFF) + 3, len(data)), o + 2
        if (head >> 12) & 7 != 3: break
        if not head & 0x8000: out += data[o:o + 4096]; o += 4096; continue
        base = len(out)
        while o < end:
            bits = data[o]; o += 1
            for b in range(8):
                if o >= end: break
                if not bits >> b & 1: out.append(data[o]); o += 1; continue
                if o + 2 > end: o = end; break
                tok, = struct.unpack_from('<H', data, o); o += 2
                n = max((len(out) - base - 1).bit_length(), 4)
                back, length = (tok >> (16 - n)) + 1, (tok & (0xFFFF >> n)) + 3
                if back > len(out): return bytes(out)
                for _ in range(length): out.append(out[-back])
    return bytes(out)

def macros(ss: list[dict]) -> list[dict]:
    """VBA modules: [{name, source (bytes, in the project's code page), path, offset}]. Modules the directory does not list, or lists wrongly, are
    found by their first words."""
    by_path, out, done = {s['path'].lower(): s for s in ss}, [], set()
    for s in ss:
        if not re.search(r'(?:^|/)VBA/dir$', s['path'], re.I): continue
        d, o, mod, cp = decompress(s['data']), 0, {}, 'cp1252'
        while o + 6 <= len(d):
            rid, n = struct.unpack_from('<HI', d, o); n = 6 if rid == 9 else n; v = d[o + 6:o + 6 + n]; o += 6 + n
            if rid == 3 and n == 2: cp = f'cp{struct.unpack("<H", v)[0]}'
            elif rid == 0x19: mod = dict(name=_dec(v, cp))
            elif rid == 0x1A: mod['stream'] = _dec(v, cp)
            elif rid == 0x32: mod['stream'] = v.decode('utf-16le', 'replace')
            elif rid == 0x31 and n == 4: mod['at'], = struct.unpack('<I', v)
            elif rid == 0x2B and 'stream' in mod:
                st = by_path.get((s['path'][:-3] + mod['stream']).lower()); src = decompress(st['data'], mod.get('at', 0)) if st else b''
                if src: done.add(st['path']); out.append(dict(name=mod.get('name', mod['stream']), source=src, path=st['path'], offset=st['offset']))
                mod = {}
    for s in ss:
        if s['path'] in done: continue
        for m in re.finditer(rb'\x01..(?:\x00Attribut|.\x00?Attribut)', s['data'], re.S):
            src = decompress(s['data'], m.start())
            if src.startswith(b'Attribut'): out.append(dict(name=s['path'].rsplit('/', 1)[-1], source=src, path=s['path'], offset=s['offset'])); break
    return out

def _dec(b: bytes, cp: str) -> str:
    try: return b.decode(cp, 'replace')
    except LookupError: return b.decode('latin-1')
