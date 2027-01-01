"""Module 7 helper: NSIS installers (2.x and 3.x). Reads the compiled install script: the files that it writes, and the steps that matter (programs started, registry,
shortcuts) as readable text. Nothing is run. The bzip2 variant of NSIS is reported as not opened."""
from __future__ import annotations
import lzma, re, struct, zlib
from . import deflate64

MAX_DATA = 400_000_000
_VARS = [*[f'${i}' for i in range(10)], *[f'$R{i}' for i in range(10)], '$CMDLINE', '$INSTDIR', '$OUTDIR', '$EXEDIR', '$LANGUAGE', '$TEMP', '$PLUGINSDIR', '$EXEPATH', '$EXEFILE', '$HWNDPARENT', '$_CLICK', '$_OUTDIR']
_SHELL = {0x02: '$SMPROGRAMS', 0x05: '$DOCUMENTS', 0x07: '$SMSTARTUP', 0x0B: '$STARTMENU', 0x10: '$DESKTOP', 0x1A: '$APPDATA', 0x1C: '$LOCALAPPDATA', 0x23: '$COMMONAPPDATA', 0x24: '$WINDIR', 0x25: '$SYSDIR', 0x26: '$PROGRAMFILES', 0x28: '$PROFILE', 0x2B: '$COMMONFILES'}

def find(raw: bytes, end: int) -> int | None:
    """File offset of the installer data, or None. end: where the sections of the program end; the data follows at once."""
    i = raw.find(b'\xef\xbe\xad\xdeNullsoftInst', max(end, 512), end + 8192)
    return i - 4 if i >= 516 and i + 24 <= len(raw) else None

def _lzma(d: bytes, size: int) -> bytes:
    """LZMA with its five setting bytes in front, perhaps after a byte that says whether branches were converted."""
    flt = 0
    if d[0] < 2 and d[1] == 0x5D: flt, d = d[0], d[1:]
    if d[0] >= 225: raise ValueError('damaged data')
    x, out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_LZMA1, lc=d[0] % 9, lp=d[0] // 9 % 5, pb=d[0] // 45, dict_size=max(4096, min(struct.unpack_from('<I', d, 1)[0], 1 << 28)))]), bytearray()
    try:
        while not x.eof and len(out) < size and (b := x.decompress(d[5:] if not out else b'', min(1 << 20, size - len(out)))): out += b
    except lzma.LZMAError:                                   # a checksum follows the data, and looks like more of it; each file is checked for its length later
        if not out: raise ValueError('compressed data is damaged') from None
    out = bytes(out)
    if flt: out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_X86), dict(id=lzma.FILTER_LZMA2)]).decompress(_stored(out))
    return out

def _stored(d: bytes) -> bytes:
    """d as uncompressed LZMA2, so that Python's branch filter can be used on it."""
    return b''.join((b'\x01' if not i else b'\x02') + struct.pack('>H', len(d[i:i + 65536]) - 1) + d[i:i + 65536] for i in range(0, len(d), 65536)) + b'\0'

def _plain(d: bytes, size: int) -> bytes:
    if d[:1] in (b'\x5d',) or d[:1] in (b'\0', b'\x01') and d[1:2] == b'\x5d': return _lzma(d, size)
    if d[:1] == b'1' and d[1:2] < b'\x0e': raise ValueError('compressed with the bzip2 variant of NSIS, which is not supported')
    try: return zlib.decompressobj(-15).decompress(d, size)
    except zlib.error: return deflate64.inflate(d, limit=size, nsis=True)

class _Texts:
    def __init__(self, t: bytes, lang: list[int]):
        self.t, self.lang = t, lang; self.wide = t[:2] == b'\0\0'
        self.new = self.wide or t.count(3) > t.count(0xFD)                                          # NSIS 3 uses 1-4 for its codes, NSIS 2 uses 252-255
    def get(self, i: int, depth: int = 0) -> str:
        if i < 0: k = -(i + 1); return self.get(self.lang[k], depth + 1) if k < len(self.lang) and depth < 4 and self.lang[k] >= 0 else ''
        out, t, w = [], self.t, 2 if self.wide else 1; o = i * w; raw = bytearray()
        num = lambda o: int.from_bytes(t[o:o + w], 'little')
        codes = {1: 'lang', 2: 'shell', 3: 'var', 4: 'skip'} if self.new else {255: 'lang', 254: 'shell', 253: 'var', 252: 'skip'}
        def flush():
            if raw: out.append(raw.decode('utf-16le' if w == 2 else 'cp1252', 'replace')); raw.clear()
        while o + w <= len(t) and (c := num(o)) and len(out) < 5000:
            o += w; k = codes.get(c)
            if k is None: raw += t[o - w:o]; continue
            if k == 'skip': raw += t[o:o + w]; o += w; continue
            if w == 2: a = num(o); o += 2; lo, hi = a & 255, a >> 8
            else: lo, hi = t[o], t[o + 1]; o += 2
            n = lo & 127 | (hi & 127) << 7; flush()
            out.append((_VARS[n] if n < len(_VARS) else f'$var{n}') if k == 'var' else _SHELL.get(lo, _SHELL.get(hi, f'$shell{lo}')) if k == 'shell' and not lo & 0x80 else '$PROGRAMFILES' if k == 'shell' else self.get(-(n + 1), depth + 1))
        flush(); return ''.join(out)

def analyze(raw: bytes, i: int, res: dict, say) -> None:
    """Add the files of the installer at file offset i to res['children'] and its steps as install_script.txt."""
    hlen, total = struct.unpack_from('<II', raw, i + 20); o = i + 28; d = raw[o:i + total] if 28 < total <= len(raw) - i else raw[o:]
    first = d[1:] if d[0] < 2 else d; solid = first[0] == 0x5D and first[1:3] == b'\0\0' and first[5] == 0 or not (d[3] & 0x80 and struct.unpack_from('<I', d)[0] & 0x7FFFFFFF < len(d))
    if solid:
        if d[:4] == struct.pack('<I', hlen): data = d                                                # not compressed at all
        else: data = _plain(d, MAX_DATA)
        n, = struct.unpack_from('<I', data); h = data[4:4 + n]; rest = 4 + n
    else: n = struct.unpack_from('<I', d)[0] & 0x7FFFFFFF; h = _plain(d[4:4 + n], hlen + 16); rest = 4 + n; data = d
    if len(h) < 68 or n != hlen and solid: raise ValueError('header of the installer is damaged')
    blocks = [struct.unpack_from('<II', h, 4 + 8 * k) for k in range(8)]; (eo, en), (so, _), (lo, ln) = blocks[2:5]
    if en > 200_000 or eo + 28 * en > len(h) or so >= len(h) or not eo < so: raise ValueError('this version of NSIS is not known')
    lang = []
    if ln and lo + 10 < len(h) and blocks[4][0] < (blocks[5][0] or len(h)):
        stop = next((b[0] for b in blocks[5:] if b[0] > lo), len(h)); step = (stop - lo) // max(ln, 1); lang = [v for v, in struct.iter_unpack('<i', h[lo + 10:lo + 10 + (step - 10) // 4 * 4])]
    t = _Texts(h[so:blocks[4][0] if blocks[4][0] > so else len(h)], lang); out, where, seen, left = [], '$INSTDIR', {}, 0
    steps = [struct.unpack_from('<7i', h, eo + 28 * k) for k in range(en)]
    shift = max((0, 1, 2), key=lambda s: sum(op == 44 + s and t.get(x).lower().endswith('.dll') for op, x, *_ in steps))        # some Unicode builds have one or two more steps before this number
    for op, *a in steps:
        if op >= 44 + shift: op -= shift
        elif op >= 44: continue
        if op == 11: p = t.get(a[0]); where = p.replace('$OUTDIR', where) if a[1] else where; out.append(f'SetOutPath "{p}"' if a[1] else f'CreateDirectory "{p}"')
        elif op == 20:
            name = t.get(a[1]); at = rest + a[2]; out.append(f'File "{where}\\{name}"' if not name.startswith('$') else f'File "{name}"')
            if at in seen: continue
            seen[at] = name; size = struct.unpack_from('<I', data, at)[0] if 0 <= at <= len(data) - 4 else -1
            try:
                if size == -1: raise ValueError('lies outside the installer')
                if solid: b = data[at + 4:at + 4 + size]; full = size
                else: full = size & 0x7FFFFFFF; b = data[at + 4:at + 4 + full]
                if len(b) != full: raise ValueError('cut short')
                if not solid and size >> 31: b = _plain(b, MAX_DATA)
            except (ValueError, struct.error, IndexError) as ex: say(f'NOT OPENED: {name!r}: {ex or "damaged"}', '', o); continue
            if len(res['children']) >= 150: left += 1; continue
            res['children'].append(dict(name=re.sub(r'^\$\w+[\\/]?', '', name).replace('\\', '/') or 'file', data=b, offset=o + at if not solid else o, note=f'file of the installer, written to {where}'))
        elif op == 40: out.append('ExecShell ' + ' '.join(f'"{t.get(x)}"' for x in a[:3]))
        elif op == 41: out.append(f'Exec{"Wait" if a[1] or a[2] else ""} {t.get(a[0])}')
        elif op == 44: out.append(f'call {t.get(a[0])}::{t.get(a[1])}')
        elif op == 45: out.append(f'CreateShortCut "{t.get(a[0])}" "{t.get(a[1])}" {t.get(a[2])}')
        elif op == 51: root = {0x80000000: 'HKCR', 0x80000001: 'HKCU', 0x80000002: 'HKLM', 0: 'SHCTX'}.get(a[0] & 0xFFFFFFFF, 'registry'); out.append(f'WriteReg {root} "{t.get(a[1])}" "{t.get(a[2])}" "{t.get(a[3])}"')
        elif op == 48: out.append('WriteINI ' + ' '.join(f'"{t.get(x)}"' for x in a[:4]))
        elif op == 31 and not a[1] and not a[2]: out.append(f'Push "{t.get(a[0])}"')
        elif op == 25: out.append(f'StrCpy {_VARS[a[0]] if 0 <= a[0] < len(_VARS) else f"$var{a[0]}"} "{t.get(a[1])}"')
        elif op == 27: out.append(f'ReadEnvStr "{t.get(a[1])}"')
        elif op == 16: out.append(f'Rename "{t.get(a[0])}" "{t.get(a[1])}"')
        elif op == 21: out.append(f'Delete "{t.get(a[0])}"')
    if left: say(f'NOT OPENED: {left} more files of the installer', '', o)
    say(f'NSIS installer with {len(seen)} files; its script was read, not run', '', i); res['children'].append(dict(name='install_script.txt', data='\n'.join(out).encode('utf-8', 'replace'), offset=i, note='steps of the installer, read from its compiled script', listing=True))
