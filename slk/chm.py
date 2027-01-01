"""Module 7: compiled help files (CHM): the pages, and the programs that a page starts through the help viewer's shortcut object."""
from __future__ import annotations
import html, re, struct
from . import archive, cab, filetype as ft, script_x

_RESET = '::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable'
_CONTENT, _CONTROL, FRAME = '::DataSpace/Storage/MSCompressed/Content', '::DataSpace/Storage/MSCompressed/ControlData', 0x8000
_PLAIN = re.compile(rb'<script|<object|<iframe|http-equiv\s*=\s*["\']?refresh|javascript:|vbscript:|<applet|<embed', re.I)
_ITEM = re.compile(r'''<param\s+name\s*=\s*["']?Item1["']?\s+value\s*=\s*(?:"([^"]*)"|'([^']*)')''', re.I)

def files(raw: bytes) -> list[tuple[str, int, int, int]]:
    """[(name, section: 0 stored | 1 compressed, offset in the section, length)]. Raises ValueError."""
    try:
        if raw[:4] != b'ITSF': raise ValueError('not a compiled help file')
        at, = struct.unpack_from('<Q', raw, 0x48)
        if raw[at:at + 4] != b'ITSP': raise ValueError('damaged help file')
        hlen, size, first, count = (struct.unpack_from('<I', raw, at + k)[0] for k in (8, 16, 32, 44)); out = []; k, seen = first, set()
        while k != 0xFFFFFFFF and k not in seen and k < count:
            seen.add(k); o = at + hlen + k * size; c = raw[o:o + size]
            if c[:4] != b'PMGL': raise ValueError('damaged help file')
            free, _, _, k = struct.unpack_from('<4I', c, 4); p, end = 20, size - free
            def num():
                nonlocal p
                v = 0
                while True:
                    b = c[p]; p += 1; v = v << 7 | b & 127
                    if b < 128: return v
            while p < end:
                n = num(); name = c[p:p + n].decode('utf-8', 'replace'); p += n; out.append((name, num(), num(), num()))
                if len(out) > 200_000: raise ValueError('too many files')
        return out
    except (struct.error, IndexError): raise ValueError('damaged help file') from None

class Content:
    """Random access to the compressed section: only the parts that are asked for are unpacked."""
    def __init__(self, raw: bytes, fs: list):
        base = comp_base(raw); d = {n: raw[base + o:base + o + k] for n, s, o, k in fs if s == 0 and n.startswith('::')}
        self.cache, self.src = {}, d.get(_CONTENT, b''); c, r = d.get(_CONTROL, b''), d.get(_RESET, b'')
        try:
            _, sig, ver, every, window = struct.unpack_from('<I4s3I', c); _, n, width, head, self.size, self.packed, block = struct.unpack_from('<4I3Q', r); self.start = struct.unpack_from(f'<{n}Q', r, head)
        except struct.error: raise ValueError('compressed part is damaged') from None
        if ver == 2: every, window = every * FRAME, window * FRAME
        if sig != b'LZXC' or width != 8 or block != FRAME or not every or every % FRAME or window & window - 1 or not 15 <= (w := window.bit_length() - 1) <= 21: raise ValueError('compressed part is damaged')
        self.every, self.window = every, w

    def part(self, k: int) -> bytes:
        if k not in self.cache:
            f, n = k * self.every // FRAME, self.every // FRAME
            if f >= len(self.start): raise ValueError('cut short')
            src = self.src[self.start[f]:self.start[f + n] if f + n < len(self.start) else self.packed]
            if len(self.cache) > 64: self.cache.clear()
            self.cache[k] = cab.lzx(src, self.window, min(self.every, self.size - k * self.every))
        return self.cache[k]

    def read(self, o: int, n: int) -> bytes:
        if o + n > self.size: raise ValueError('cut short')
        return b''.join(self.part(k) for k in range(o // self.every, (o + n + self.every - 1) // self.every))[o % self.every:][:n] if n else b''

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze. Ordinary pages and pictures are counted, not returned; offsets are those of the part of the file that holds the page."""
    res = dict(iocs=[], findings=[], children=[], text=None); say = lambda what, lvl, at, seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=script_x._short(seen)))
    fs = files(raw); todo = [f for f in fs if f[3] and f[0][:2] != '::' and f[0][:2] not in ('/#', '/$')]; comp = None; why = ''; plain = total = 0; lines = []
    if any(f[1] == 1 for f in todo):
        try: comp = Content(raw, fs)
        except ValueError as ex: why = str(ex)
    for name, sec, o, n in todo:
        if sec > 1 or sec == 1 and comp is None: say(f'NOT OPENED: {name!r}: {why or "unknown compression"}', '', 0); continue
        if total + n > archive.MAX_ALL or len(res['children']) >= archive.MAX_COUNT: say('NOT OPENED: the rest of the files in the help file', '', 0); break
        try: d = comp.read(o, n) if sec else raw[comp_base(raw) + o:][:n]
        except ValueError as ex: say(f'NOT OPENED: {name!r}: {ex}', '', 0); continue
        at = comp_base(raw) + o if not sec else comp_base(raw) + next(f[2] for f in fs if f[0] == _CONTENT) + comp.start[o // comp.every * comp.every // FRAME]
        total += n; fmt = ft.identify(d, name); page = fmt in (ft.HTML, ft.TEXT)
        if page and not _PLAIN.search(d) or fmt in ('PNG image', 'JPEG image', 'GIF image') or name.lower().endswith(('.css', '.hhc', '.hhk', '.bmp', '.ico')): plain += 1; continue
        if page:
            t = ft.decode(d); cmds = [html.unescape(m[1] or m[2]) for m in _ITEM.finditer(t[0])] if t and re.search('shortcut', t[0], re.I) else []
            for c in cmds:
                cmd = ' '.join(x for x in c.split(',', 2)[1:] if x).strip(); lines.append(f'{name}: {cmd}'); say('help page starts a program', 'strong', at, cmd)
                a = script_x.analyze(cmd.encode('utf-8', 'replace'), ft.BAT); res['findings'] += [dict(f, where=f'file offset {at:#x}') for f in a['findings']]; res['iocs'] += [dict(i, offset=at, how='download' if i['how'] == 'plain' else i['how']) for i in a['iocs']]; res['children'] += [dict(x, offset=at) for x in a['children']]
                if a['text']: lines.append(a['text'])
        res['children'].append(dict(name=name.lstrip('/'), data=d, offset=at, note='file in the compiled help'))
    if plain: say(f'{plain} ordinary pages and pictures, not listed', 'info', 0)
    if lines: res['text'] = '\n'.join(lines)
    return res

def comp_base(raw: bytes) -> int:
    """File offset of the content section."""
    return struct.unpack_from('<Q', raw, 0x58)[0] if struct.unpack_from('<I', raw, 4)[0] > 2 else sum(struct.unpack_from('<QQ', raw, 0x48))
