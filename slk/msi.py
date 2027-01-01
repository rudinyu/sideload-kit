"""Module 7: Windows installers (.msi, .msp): cabinets and programs inside, and the custom actions that run something during installation."""
from __future__ import annotations
import codecs, struct
from . import archive, filetype as ft, ole, script_x

_B64 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._'
_RUNS = {1: 'a DLL stored in the installer', 2: 'a program stored in the installer', 5: 'JavaScript stored in the installer', 6: 'VBScript stored in the installer', 17: 'an installed DLL', 18: 'an installed program', 21: 'an installed JavaScript file', 22: 'an installed VBScript file',
         34: 'a command line', 37: 'JavaScript written in the table', 38: 'VBScript written in the table', 50: 'a command line', 53: 'JavaScript from a property', 54: 'VBScript from a property'}

def name(s: str) -> str:
    """Stream name as the installer knows it; table streams get a leading '!'."""
    out = ''
    for c in map(ord, s):
        if 0x3800 <= c < 0x4800: c -= 0x3800; out += _B64[c & 63] + _B64[c >> 6]
        elif 0x4800 <= c < 0x4840: out += _B64[c - 0x4800]
        elif c == 0x4840: out += '!'
        else: out += chr(c)
    return out

def tables(ss: dict[str, bytes], want: tuple[str, ...]) -> dict[str, list[dict]]:
    """{table: rows} for the wanted tables. Cells are text, int or None. Raises ValueError for a damaged database."""
    pool, data = ss.get('!_StringPool', b''), ss.get('!_StringData', b'')
    if len(pool) < 4: raise ValueError('no string table')
    cp, = struct.unpack_from('<I', pool); wide = bool(cp & 0x80000000); cp &= 0x7FFFFFFF; enc = {0: 'utf-8', 65001: 'utf-8'}.get(cp, f'cp{cp}')
    try: codecs.lookup(enc)
    except LookupError: enc = 'latin-1'
    strs, o, i = [''], 0, 4
    while i + 4 <= len(pool):
        n, refs = struct.unpack_from('<HH', pool, i); i += 4
        if not n and refs and i + 4 <= len(pool): n, = struct.unpack_from('<I', pool, i); i += 4                 # long text: the length follows
        strs.append(data[o:o + n].decode(enc, 'replace')); o += n
    sw = 3 if wide else 2
    def rows(t, cols):
        d = ss.get('!' + t, b''); widths = [sw if k == 's' else k for _, k in cols]; n = len(d) // sum(widths); out = [{} for _ in range(n)]; at = 0
        for (c, k), w in zip(cols, widths):
            for r in range(n):
                v = int.from_bytes(d[at + r * w:at + r * w + w], 'little')
                out[r][c] = (strs[v] if v < len(strs) else '') if k == 's' else v - (1 << 8 * w - 1) if v else None
            at += n * w
        return out
    cols: dict[str, list] = {}
    for c in sorted(rows('_Columns', [('t', 's'), ('n', 2), ('name', 's'), ('type', 2)]), key=lambda c: (c['t'], c['n'] or 0)):
        ty = (c['type'] or 0) & 0xFFFF; cols.setdefault(c['t'], []).append((c['name'], 's' if ty & 0x800 and ty & 0xFF or ty & 0xF00 in (0xD00, 0xF00) else 2 if ty & 0x900 == 0x900 and not ty & 0xFF or ty & 0xFF == 2 else 4))
    return {t: rows(t, cols[t]) for t in want if t in cols}

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze: iocs, findings, children, text."""
    res = dict(iocs=[], findings=[], children=[], text=None)
    say = lambda what, lvl, at, seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=script_x._short(seen)))
    try: got = ole.streams(raw)
    except ValueError as ex: say(f'NOT OPENED: {ex}', '', 0); return res
    for s in got: s['name'] = name(s['path'])
    by = {s['name']: s['data'] for s in got}; at = {s['name']: s['offset'] for s in got}; total = 0
    for s in got:
        d = s['data']
        if s.get('cut'): say(f'NOT OPENED: part of stream {s["name"]!r} is missing', '', s['offset'])
        if s['name'][:1] in ('!', '\x05') or not d or ft.identify(d, s['name']) in (ft.DATA, 'PNG image', 'JPEG image', 'GIF image', ft.TEXT) and not s['name'].startswith('Binary.'): continue
        if total + len(d) > archive.MAX_ALL or len(res['children']) >= archive.MAX_COUNT: say('NOT OPENED: the rest of the installer is larger than the limit', '', s['offset']); break
        total += len(d); res['children'].append(dict(name=s['name'].replace('\x05', ''), data=d, offset=s['offset'], note='stored in the installer'))
    try: t = tables(by, ('CustomAction', 'Property'))
    except (ValueError, struct.error, IndexError) as ex: say(f'NOT OPENED: the installer tables cannot be read ({ex})', '', 0); return res
    texts, where = [], at.get('!CustomAction', 0)
    for a in t.get('CustomAction', []):
        kind, tgt, src = (a.get('Type') or 0) & 0x3F, a.get('Target') or '', a.get('Source') or ''
        if kind not in _RUNS: continue
        say('runs something during installation', 'weak', where, f'{a.get("Action")}: {_RUNS[kind]}: {src} {tgt}')
        if kind in (2, 18, 34, 37, 38, 50):
            x = script_x.analyze(tgt.encode('utf-8', 'replace'), {37: ft.JS, 38: ft.VBS}.get(kind, ft.LNK), where=f'custom action {a.get("Action")} (table at file offset {where:#x}), offset')
            res['findings'] += x['findings']; res['iocs'] += [dict(i, offset=where) for i in x['iocs']]; res['children'] += [dict(c, offset=where) for c in x['children']]
        texts.append(f'{a.get("Action")}: {_RUNS[kind]}: {src} {tgt}')
    best: dict = {}
    for f in res['findings']: best.setdefault((f['what'], f['seen'] if 'NOT OPENED' in f['what'] else ''), f)
    res['findings'] = list(best.values())
    if texts: res['text'] = '\n'.join(texts)
    return res
