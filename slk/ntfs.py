"""Module 7 helper: files of an NTFS file system, from its master file table. disk: see vdisk.Disk, starting at the partition."""
from __future__ import annotations
import struct
from typing import Iterator

MAX_RECORDS = 400_000

def lznt1(src: bytes, size: int) -> bytes:
    """Undo the compression of one unit (4096-byte chunks)."""
    out, o = bytearray(), 0
    while o + 2 <= len(src) and len(out) < size:
        h, = struct.unpack_from('<H', src, o); o += 2
        if not h: break
        end, base = min(o + (h & 0xFFF) + 1, len(src)), len(out)
        if not h & 0x8000: out += src[o:end]; o = end; continue
        while o < end:
            fl = src[o]; o += 1
            for i in range(8):
                if o >= end: break
                if not fl >> i & 1: out.append(src[o]); o += 1; continue
                if o + 2 > end: raise ValueError('damaged compressed data')
                v, = struct.unpack_from('<H', src, o); o += 2; w = 12; p = len(out) - base - 1
                while p >= 16: w -= 1; p >>= 1
                d, n = (v >> w) + 1, (v & (1 << w) - 1) + 3
                if d > len(out) - base: raise ValueError('damaged compressed data')
                for _ in range(n): out.append(out[-d])
        out += bytes(min(base + 4096, size) - len(out)) if len(out) < min(base + 4096, size) else b''
    return bytes(out[:size]) + bytes(size - len(out))

def _runs(b: bytes) -> list[tuple[int | None, int]]:
    """[(first cluster or None for a gap, clusters)]"""
    out, o, c = [], 0, 0
    while o < len(b) and b[o]:
        n, k = b[o] & 15, b[o] >> 4; o += 1; length = int.from_bytes(b[o:o + n], 'little'); o += n
        if k: c += int.from_bytes(b[o:o + k], 'little', signed=True); o += k
        if not length or length > 1 << 40 or c < 0: raise ValueError('damaged list of clusters')
        out.append((c if k else None, length))
    return out

def files(disk) -> Iterator[dict]:
    """Same result as fat.files. Alternate data streams are separate entries, 'name:stream'; a small file is kept in its record, whose place is
    given then. Raises ValueError."""
    b = disk.read(0, 512); ss, = struct.unpack_from('<H', b, 11); per = b[13] if b[13] <= 128 else 1 << 256 - b[13]; cs = ss * per; mft, = struct.unpack_from('<Q', b, 48); k = b[64]; rs = k * cs if k < 128 else 1 << 256 - k
    if ss not in (512, 1024, 2048, 4096) or not per or per & per - 1 or not 512 <= rs <= 65536 or cs > 2 << 20: raise ValueError('damaged file system')
    def fix(r):
        r = bytearray(r)
        if r[:4] != b'FILE': return None
        o, n = struct.unpack_from('<HH', r, 4)
        for i in range(1, n):
            e = i * 512
            if e > len(r) or o + 2 * i + 2 > len(r) or r[e - 2:e] != r[o:o + 2]: return None
            r[e - 2:e] = r[o + 2 * i:o + 2 * i + 2]
        return bytes(r)
    def attrs(r):
        o, = struct.unpack_from('<H', r, 20)
        while o + 16 <= len(r):
            t, n = struct.unpack_from('<II', r, o)
            if t == 0xFFFFFFFF or n < 16 or o + n > len(r): break
            a = r[o:o + n]; q, = struct.unpack_from('<H', a, 10); yield t, a[q:q + 2 * a[9]].decode('utf-16le', 'replace') if a[9] else '', a; o += n
    def content(parts, limit=None):
        """Content of one attribute, whose pieces are parts in order; each is a whole attribute."""
        a = parts[0]
        if not a[8]: n, o = struct.unpack_from('<IH', a, 16); return a[o:o + n]
        flags, unit, size, init = struct.unpack_from('<H', a, 12)[0], struct.unpack_from('<H', a, 34)[0], *struct.unpack_from('<QQ', a, 48)
        if flags & 0x4000: raise ValueError('encrypted by Windows (EFS)')
        runs = [x for p in sorted(parts, key=lambda p: struct.unpack_from('<Q', p, 16)[0]) for x in _runs(p[struct.unpack_from('<H', p, 32)[0]:])]; want = min(size, limit) if limit else size; out = []; have = 0
        if flags & 0xFF and unit:
            step = 1 << unit; buf = []; held = 0
            for c, n in runs:                                    # a unit of 16 clusters: whole = plain, with a gap at its end = compressed
                while n and have < want:
                    t = min(n, step - held); buf.append((c, t)); held += t; n -= t; c = None if c is None else c + t
                    if held < step: continue
                    real = [(x, y) for x, y in buf if x is not None]; d = b''.join(disk.read(x * cs, y * cs) for x, y in real); m = min(step * cs, want - have)
                    out.append(bytes(m) if not real else d[:m] if sum(y for _, y in real) == step else lznt1(d, m)); have += m; buf, held = [], 0
            if have < want and buf: d = b''.join(disk.read(x * cs, y * cs) for x, y in buf if x is not None); out.append(d[:want - have]); have += len(out[-1])
        else:
            for c, n in runs:
                m = min(n * cs, want - have)
                if m <= 0: break
                out.append(bytes(m) if c is None else disk.read(c * cs, m)); have += m
        d = b''.join(out)
        if len(d) < want: raise ValueError('its list of clusters is cut short')
        return d if init >= len(d) else d[:init] + bytes(len(d) - init)
    first = fix(disk.read(mft * cs, rs))
    if not first: raise ValueError('master file table is damaged')
    lists = [a for t, n, a in attrs(first) if t == 0x20]; table = [a for t, n, a in attrs(first) if t == 0x80 and not n]
    if not table: raise ValueError('master file table is damaged')
    runs = _runs(table[0][struct.unpack_from('<H', table[0], 32)[0]:]) if table[0][8] else []
    def spot(i):
        o = i * rs
        for c, n in runs:
            if o < n * cs: return None if c is None or o + rs > n * cs else c * cs + o
            o -= n * cs
    def record(i): o = spot(i); return None if o is None else fix(disk.read(o, rs))
    if lists:                                                    # a fragmented table lists its other pieces
        l, o = content(lists[:1]), 0
        while o + 26 <= len(l):
            t, n = struct.unpack_from('<IH', l, o); ref = struct.unpack_from('<Q', l, o + 16)[0] & 0xFFFFFFFFFFFF
            if n < 26: break
            if t == 0x80 and ref and (r := record(ref)): runs = runs + [x for a in attrs(r) if a[0] == 0x80 for x in _runs(a[2][struct.unpack_from('<H', a[2], 32)[0]:])]
            o += n
    count = min(sum(n for _, n in runs) * cs // rs, MAX_RECORDS + 1); recs, extra = {}, {}
    if count > MAX_RECORDS: raise ValueError('too many files')
    for i in range(count):
        try: r = record(i)
        except ValueError: break
        if not r or not struct.unpack_from('<H', r, 22)[0] & 1: continue
        base = struct.unpack_from('<Q', r, 32)[0] & 0xFFFFFFFFFFFF; (extra.setdefault(base, []) if base else recs.setdefault(i, [])).append(r)
    info = {}
    for i, rr in recs.items():
        al = [x for r in rr + extra.get(i, []) for x in attrs(r)]; names = [a[struct.unpack_from('<H', a, 20)[0]:] for t, _, a in al if t == 0x30 and not a[8]]; names = [n for n in names if len(n) >= 66]
        if names: n = min(names, key=lambda n: n[65] == 2); info[i] = (struct.unpack_from('<Q', n, 0)[0] & 0xFFFFFFFFFFFF, n[66:66 + 2 * n[64]].decode('utf-16le', 'replace').replace('/', '_'), bool(struct.unpack_from('<I', n, 56)[0] & 6), al, bool(struct.unpack_from('<H', rr[0], 22)[0] & 2))
    def path(i):
        out, n = [], 0
        while i != 5 and n < 60:
            if i not in info: out.append('(lost)'); break
            out.append(info[i][1]); i = info[i][0]; n += 1
        return '/'.join(reversed(out))
    for i, (_, _, hidden, al, is_dir) in info.items():
        if i < 24: continue                                      # the file system's own files
        streams = {}
        for t, n, a in al:
            if t == 0x80: streams.setdefault(n, []).append(a)
        p = path(i); packed = any(t == 0xC0 and a[24:28] == b'\x17\0\0\x80' for t, _, a in al)
        for n, parts in streams.items():
            if n == 'WofCompressedData': continue
            parts.sort(key=lambda a: struct.unpack_from('<Q', a, 16)[0] if a[8] else 0); a = parts[0]; size = struct.unpack_from('<Q', a, 48)[0] if a[8] else struct.unpack_from('<I', a, 16)[0]; at = -1
            try: at = next((disk.where(c * cs)[0] for c, _ in _runs(a[struct.unpack_from('<H', a, 32)[0]:]) if c is not None), -1) if a[8] else disk.where(spot(i))[0]
            except ValueError: pass
            f = dict(path=p + (':' + n if n else ''), size=size, hidden=hidden, at=at, read=lambda parts=parts: content(parts))
            if packed and not n: f['error'] = 'stored with the compression of Windows 10 (CompactOS)'
            elif size > 1 << 33: f['error'] = 'larger than the limit'
            yield f
