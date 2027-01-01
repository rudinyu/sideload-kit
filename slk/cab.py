"""Module 7: cabinet files (.cab, and the ones inside installers): stored, MSZIP, LZX and Quantum."""
from __future__ import annotations
import struct, zlib
from . import quantum

MAX_LZX = 60_000_000                 # the LZX decoder is pure Python, about 1 MB/s

def header(raw: bytes) -> dict:
    """Start of a cabinet: {flags (1: an earlier cabinet belongs to it, 2: a later one), set, index, folders, files, first, o: offset of the folder table, rf, rd: reserved bytes}."""
    if raw[:4] != b'MSCF' or len(raw) < 36: raise ValueError('not a cabinet')
    first, = struct.unpack_from('<I', raw, 16); nfold, nfile, flags, sid, idx = struct.unpack_from('<5H', raw, 26); return dict(flags=flags, set=sid, index=idx, folders=nfold, files=nfile, first=first)

def _parse(raw: bytes) -> tuple[dict, list, list]:
    """(header, folders, files)."""
    h = header(raw)
    try:
        o, rf = 36, 0; h['rd'] = 0
        if h['flags'] & 4: rh, rf, h['rd'] = struct.unpack_from('<HBB', raw, o); o += 4 + rh
        for bit in (1, 2):
            if h['flags'] & bit:
                for _ in range(2): o = raw.index(b'\0', o) + 1
        folds = [struct.unpack_from('<IHH', raw, o + i * (8 + rf)) for i in range(h['folders'])]
        files, o = [], h['first']
        for _ in range(h['files']):
            size, at, fold, _, _, attr = struct.unpack_from('<IIHHHH', raw, o); e = raw.index(b'\0', o + 16)
            files.append((raw[o + 16:e].decode('utf-8' if attr & 0x80 else 'latin-1', 'replace'), size, at, fold, o)); o = e + 1
    except (struct.error, ValueError): raise ValueError('damaged cabinet') from None
    return h, folds, files

def read(raw: bytes | list[bytes], limit: int) -> tuple[list[dict], list[str]]:
    """([{name, data, offset of the directory entry, part: number of the cabinet}], problems). raw: one cabinet, or a set in order. Raises ValueError for a broken header."""
    raws = [raw] if isinstance(raw, bytes) else raw; folds, files, open_ = [], [], False        # folds: [[pieces], kind, starts too early, ends too early]
    for part, b in enumerate(raws):
        h, fs, es = _parse(b); goes, came = any(e[3] in (0xFFFE, 0xFFFF) for e in es), any(e[3] in (0xFFFD, 0xFFFF) for e in es); base = len(folds)
        for i, (start, blocks, kind) in enumerate(fs):
            piece = (b, start, blocks, h['rd'])
            if i == 0 and came and open_ and folds[-1][1] == kind: folds[-1][0].append(piece); folds[-1][3] = False; base -= 1
            else: folds.append([[piece], kind, i == 0 and came, False])
        if goes and folds: folds[-1][3] = True
        open_ = goes
        for name, size, at, k, o in es:
            f = (name, size, at, base + (0 if k in (0xFFFD, 0xFFFF) else len(fs) - 1 if k == 0xFFFE else k), o, part)
            if k not in (0xFFFD, 0xFFFF) or not any(f[:4] == g[:4] for g in files): files.append(f)
    out, bad, total = [], [], 0
    for k, (pieces, kind, early, late) in enumerate(folds):
        mine = [f for f in files if f[3] == k]; need = max((f[1] + f[2] for f in mine), default=0)
        if not mine: continue
        if early: bad.append(f'{len(mine)} files, first {mine[0][0]!r}: start in an earlier cabinet of the set, which is not here'); continue
        if need > min(limit - total, MAX_LZX if kind & 15 == 3 else limit): bad.append(f'{len(mine)} files: larger than the limit'); continue
        try: data = _folder(pieces, kind, need)
        except (ValueError, struct.error, IndexError, zlib.error) as ex: bad.append(f'{len(mine)} files: {ex or "damaged"}'); continue
        total += len(data)
        for name, size, at, _, off, part in mine:
            if at + size <= len(data): out.append(dict(name=name.replace('\\', '/'), data=data[at:at + size], offset=off, part=part))
            else: bad.append(f'{name!r}: ' + ('continues in another cabinet that is not here' if late else 'cut short'))
    return out, bad

def _sum(d: bytes, s: int = 0) -> int:
    n = len(d) // 4 * 4
    for v in struct.unpack(f'<{n // 4}I', d[:n]): s ^= v
    return s ^ int.from_bytes(d[n:], 'big')

def _folder(pieces: list, kind: int, need: int) -> bytes:
    """Content of a folder. pieces: [(cabinet, offset of the first block, number of blocks, reserved bytes)]; a block may begin at the end of one piece and end in the next."""
    parts, sizes, have, held = [], [], 0, b''
    for raw, o, blocks, rd in pieces:
        for _ in range(blocks):
            if have >= need: break
            c, n, u = struct.unpack_from('<IHH', raw, o); d = raw[o + 8 + rd:o + 8 + rd + n]
            if len(d) < n: raise ValueError('cut short')
            if c and _sum(raw[o + 4:o + 8 + rd], _sum(d)) != c: raise ValueError('checksum is wrong')
            o += 8 + rd + n; held += d
            if u: parts.append(held); sizes.append(u); have += u; held = b''
    k = kind & 15
    if k == 0: return b''.join(parts)
    if k == 1:
        out, res = b'', []
        for d, u in zip(parts, sizes):
            if d[:2] != b'CK': raise ValueError('damaged MSZIP block')
            z = zlib.decompressobj(-15, zdict=out); out = z.decompress(d[2:], 32768); res.append(out)
            if len(out) != u: raise ValueError('damaged MSZIP block')
        return b''.join(res)
    if k == 3: return lzx(b''.join(parts), kind >> 8 & 31, sum(sizes))
    if k == 2: return quantum.unpack(parts, sizes, kind >> 8 & 31)
    raise ValueError('unknown compression')

def table(lens: list[int]) -> tuple[list[int], int]:
    """Lookup table for a canonical prefix code, longest code first bit first: table[next `width` bits] = symbol << 5 | length."""
    w = max(lens, default=0)
    if not w: return [0], 0
    t = []
    for n in range(1, w + 1):
        for s, l in enumerate(lens):
            if l == n: t += [s << 5 | n] * (1 << w - n)
    if len(t) > 1 << w: raise ValueError('damaged code table')
    return t + [0] * ((1 << w) - len(t)), w

_EXTRA = [0, 0, 0, 0] + [i // 2 - 1 for i in range(4, 36)] + [17] * 15
_BASE = [sum(1 << e for e in _EXTRA[:i]) for i in range(51)]
_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

def lzx(src: bytes, window: int, size: int) -> bytes:
    """LZX as cabinets use it (MS-PATCH 2): size bytes of output."""
    if window not in _SLOTS: raise ValueError('bad LZX window')
    if len(src) & 1: src += b'\0'
    sw = bytearray(len(src)); sw[::2], sw[1::2] = src[1::2], src[::2]; sw = bytes(sw) + bytes(16)        # 16-bit words, high bit first
    end, p, ib = len(src) * 8, 0, int.from_bytes
    def bits(n):
        nonlocal p
        v = ib(sw[p >> 3:(p >> 3) + 5], 'big') >> 40 - (p & 7) - n & (1 << n) - 1; p += n; return v
    def sym(t):
        nonlocal p
        v = t[0][bits(t[1])]; p -= t[1] - (v & 31)
        if not v: raise ValueError('damaged LZX data')
        return v >> 5
    def lengths(ls, a, b):
        pre = table([bits(4) for _ in range(20)])
        while a < b:
            s = sym(pre)
            if s < 17: ls[a] = (ls[a] - s) % 17; a += 1; continue
            if s == 19: n = bits(1) + 4; v = (ls[a] - sym(pre)) % 17
            else: n = bits(4) + 4 if s == 17 else bits(5) + 20; v = 0
            ls[a:a + n] = [v] * n; a += n
        if a > b: raise ValueError('damaged LZX data')
    e8 = bits(1); e8size = bits(16) << 16 | bits(16) if e8 else 0
    nmain = 256 + _SLOTS[window] * 8; ml, ll = [0] * nmain, [0] * 249
    r0 = r1 = r2 = 1; out = bytearray(); left = kind = 0; mt = lt = at = None; odd = False
    while len(out) < size:
        stop = min(size, (len(out) // 32768 + 1) * 32768)
        while len(out) < stop:
            if p > end: raise ValueError('cut short')
            if not left:
                kind = bits(3); left = bits(16) << 8 | bits(8)
                if kind in (1, 2):
                    if kind == 2: at = table([bits(3) for _ in range(8)])
                    lengths(ml, 0, 256); lengths(ml, 256, nmain); lengths(ll, 0, 249); mt, lt = table(ml), table(ll)
                elif kind == 3:
                    p = (p // 16 + 1) * 16; q = p >> 3; r0, r1, r2 = struct.unpack_from('<3I', src, q); p += 96; odd = left & 1
                else: raise ValueError('damaged LZX data')
                if not left: continue
            goal = min(stop, len(out) + left); a0 = len(out)
            if kind == 3:
                q = p >> 3; out += src[q:q + goal - a0]; p += (goal - a0) * 8; left -= goal - a0
                if not left and odd: p += 8
                if len(out) != goal: raise ValueError('cut short')
                continue
            mtab, mw = mt
            while len(out) < goal:
                v = mtab[ib(sw[p >> 3:(p >> 3) + 4], 'big') >> 32 - (p & 7) - mw & (1 << mw) - 1]
                if not v or p > end: raise ValueError('damaged LZX data')
                p += v & 31; s = v >> 5
                if s < 256: out.append(s); continue
                s -= 256; n = s & 7
                if n == 7: n += sym(lt)
                n += 2; s >>= 3
                if s == 0: d = r0
                elif s == 1: d, r1 = r1, r0; r0 = d
                elif s == 2: d, r2 = r2, r0; r0 = d
                else:
                    x = _EXTRA[s]; d = _BASE[s] - 2
                    if kind == 2 and x >= 3: d += (bits(x - 3) << 3) + sym(at)
                    elif x: d += bits(x)
                    r2, r1, r0 = r1, r0, d
                if d > len(out) or not d: raise ValueError('damaged LZX data')
                if d >= n: k = len(out) - d; out += out[k:k + n]
                else: out += (out[-d:] * (n // d + 1))[:n]
            left -= len(out) - a0
            if left < 0: raise ValueError('damaged LZX data')
        if kind != 3 or not left: p = (p + 15) // 16 * 16             # stored bytes run on across the boundary, even from an odd place
    return bytes(_e8(out[:size], e8size)) if e8 and e8size else bytes(out[:size])

def _e8(d: bytearray, fsize: int) -> bytearray:
    """Undo the call-address translation, frame by frame."""
    for base in range(0, min(len(d), 32768 * 32768), 32768):
        end = min(base + 32768, len(d)) - 10; i = d.find(b'\xe8', base, max(end, base))
        while i >= 0:
            a, = struct.unpack_from('<i', d, i + 1)
            if -i <= a < fsize: struct.pack_into('<i', d, i + 1, a - i if a >= 0 else a + fsize)
            i = d.find(b'\xe8', i + 5, max(end, base))
    return d
