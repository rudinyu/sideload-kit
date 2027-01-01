"""Module 7: RAR archives, versions 4 (2.9) and 5, written from the published format. Every file is checked against its CRC, so a wrong result is never
passed on. Older compression, PPMd text compression, special filters and archives split over several files are reported as not opened."""
from __future__ import annotations
import hashlib, hmac, struct, zlib
from . import aes
from .cab import table
from .sevenzip import MAX_AES, Locked

MAX_RAR = 60_000_000                 # bytes of output; the decoder is pure Python, about 1 MB/s
V4, V5 = b'Rar!\x1a\x07\0', b'Rar!\x1a\x07\x01\0'


class _Bits:
    """Bits of b, highest first."""
    def __init__(self, b: bytes): self.b, self.p, self.end = b + bytes(16), 0, len(b) * 8
    def peek(self, n: int) -> int: return int.from_bytes(self.b[self.p >> 3:(self.p >> 3) + 5], 'big') >> 40 - (self.p & 7) - n & (1 << n) - 1
    def get(self, n: int) -> int:
        v = self.peek(n); self.p += n
        if self.p > self.end + 64: raise ValueError('cut short')
        return v
    def sym(self, t) -> int:
        v = t[0][self.peek(t[1])]
        if not v: raise ValueError('damaged data')
        self.p += v & 31; return v >> 5

def _lens(r: _Bits, total: int, old: list[int] | None) -> list[int]:
    """Code lengths, themselves stored with a small code. old: previous lengths (version 4 stores differences)."""
    small = []
    while len(small) < 20:
        n = r.get(4); z = r.get(4) if n == 15 else 0
        small += [0] * (z + 2) if z else [n]
    t, out = table(small[:20]), []
    while len(out) < total:
        s = r.sym(t)
        if s < 16: out.append((s + old[len(out)]) & 15 if old else s); continue
        n = r.get(3) + 3 if s in (16, 18) else r.get(7) + 11
        if s < 18 and not out: raise ValueError('damaged data')
        out += [out[-1] if s < 18 else 0] * n
    return out[:total]

def _copy(w: bytearray, d: int, n: int) -> None:
    if d > len(w) or d < 1: raise ValueError('damaged data')
    if d >= n: k = len(w) - d; w += w[k:k + n]
    else: w += (w[-d:] * (n // d + 1))[:n]


class Decoder:
    """Keeps the window between the files of a solid archive."""
    def __init__(self): self.w = bytearray(); self.old = [0, 0, 0, 0]; self.last = self.ldist = 0; self.t = None; self.lens = [0] * 404; self.filters = []; self.flast = 0; self.flen = []
    def _push(self, d: int) -> None: self.old = [d, *self.old[:3]]
    def _front(self, k: int) -> int: d = self.old.pop(k); self.old.insert(0, d); return d

    def v5(self, src: bytes, size: int) -> bytes:
        w, start, todo = self.w, len(self.w), []; goal = start + size; o = 0; last = False
        while len(w) < goal:
            if last or o + 3 > len(src): raise ValueError('cut short')
            fl = src[o]; nb = (fl >> 3 & 3) + 1; n = int.from_bytes(src[o + 2:o + 2 + nb], 'little'); chk = 0x5A ^ fl
            for c in src[o + 2:o + 2 + nb]: chk ^= c
            if nb == 4 or chk != src[o + 1]: raise ValueError('damaged data')
            o += 2 + nb; r = _Bits(src[o:o + n]); o += n; stop = (n - 1) * 8 + (fl & 7) + 1; last = bool(fl & 64)
            if fl & 128: ls = _lens(r, 430, None); self.t = [table(ls[a:b]) for a, b in ((0, 306), (306, 370), (370, 386), (386, 430))]
            if not self.t: raise ValueError('damaged data')
            lit, dis, low, rep = self.t; lt, lw = lit; b, ib = r.b, int.from_bytes
            while r.p < stop and len(w) < goal:
                p = r.p; v = lt[ib(b[p >> 3:(p >> 3) + 4], 'big') >> 32 - (p & 7) - lw & (1 << lw) - 1]
                if not v: raise ValueError('damaged data')
                r.p = p + (v & 31); s = v >> 5
                if s < 256: w.append(s)
                elif s >= 262:
                    n = self._len5(r, s - 262); k = r.sym(dis)
                    if k < 4: d = 1 + k
                    else:
                        x = k // 2 - 1; d = 1 + ((2 | k & 1) << x)
                        if x >= 4: d += (r.get(x - 4) << 4 if x > 4 else 0) + r.sym(low)
                        else: d += r.get(x)
                    n += (d > 0x100) + (d > 0x2000) + (d > 0x40000)
                    self._push(d); self.last = n; _copy(w, d, n)
                elif s == 256:
                    num = lambda: int.from_bytes(bytes(r.get(8) for _ in range(r.get(2) + 1)), 'little')
                    at = len(w) - start + num(); n = num(); kind = r.get(3); todo.append((at, n, kind, r.get(5) + 1 if kind == 0 else 0))
                elif s == 257:
                    if self.last: _copy(w, self.old[0], self.last)
                else: d = self._front(s - 258); self.last = self._len5(r, r.sym(rep)); _copy(w, d, self.last)
        out = w[start:goal]
        for at, n, kind, ch in todo:
            if at + n > len(out): raise ValueError('damaged data')
            if kind == 0: out[at:at + n] = _delta(out[at:at + n], ch)
            elif kind in (1, 2): out[at:at + n] = _calls(out[at:at + n], at, kind == 2)
            elif kind == 3:
                for i in range(at, at + n - 3, 4):
                    if out[i + 3] == 0xEB: out[i:i + 3] = (int.from_bytes(out[i:i + 3], 'little') - i // 4 & 0xFFFFFF).to_bytes(3, 'little')
            else: raise ValueError('unknown filter')
        return bytes(out)

    @staticmethod
    def _len5(r: _Bits, s: int) -> int: return 2 + s if s < 8 else 2 + ((4 | s & 3) << s // 4 - 1) + r.get(s // 4 - 1)

    def _tables4(self, r: _Bits) -> None:
        r.p = (r.p + 7) // 8 * 8
        if r.peek(1): raise ValueError('PPMd compression is not supported')
        keep = r.get(2) & 1; ls = self.lens = _lens(r, 404, self.lens if keep else [0] * 404); self.lrep = self.lprev = 0
        self.t = [table(ls[a:b]) for a, b in ((0, 299), (299, 359), (359, 376), (376, 404))]

    def v4(self, src: bytes, size: int, solid: bool) -> bytes:
        w, start, todo, r = self.w, len(self.w), [], _Bits(src); goal = start + size
        if not solid: self.lens = [0] * 404; self.filters, self.flen, self.flast = [], [], 0
        if not solid or not self.t: self._tables4(r)
        while len(w) < goal:
            if r.p > r.end: raise ValueError('cut short')
            lit, dis, low, rep = self.t; s = r.sym(lit)
            if s < 256: w.append(s); continue
            if s >= 271:
                n = _LB[s - 271] + 3 + r.get(_LX[s - 271]); k = r.sym(dis); d, x = _DB[k] + 1, _DX[k]
                if k > 9:
                    if x > 4: d += r.get(x - 4) << 4
                    if self.lrep: self.lrep -= 1; d += self.lprev
                    else:
                        v = r.sym(low)
                        if v == 16: self.lrep = 15; d += self.lprev
                        else: d += v; self.lprev = v
                elif x: d += r.get(x)
                n += (d >= 0x2000) + (d >= 0x40000); self._push(d); self.last, self.ldist = n, d; _copy(w, d, n)
            elif s == 256:
                if r.get(1): self._tables4(r)
                else: self.again = r.get(1); break
            elif s == 257: todo.append(self._filter4(r, len(w) - start))
            elif s == 258:
                if self.last: _copy(w, self.ldist, self.last)
            elif s < 263: d = self._front(s - 259); k = r.sym(rep); self.last, self.ldist = _LB[k] + 2 + r.get(_LX[k]), d; _copy(w, d, self.last)
            else: k = s - 263; d = (0, 4, 8, 16, 32, 64, 128, 192)[k] + 1 + r.get((2, 2, 3, 4, 5, 6, 6, 6)[k]); self._push(d); self.last, self.ldist = 2, d; _copy(w, d, 2)
        else:                                               # the end mark may follow, and says whether the next file brings new tables
            if r.p < r.end and self.t[0][0][r.peek(self.t[0][1])] >> 5 == 256:
                r.sym(self.t[0])
                if not r.get(1) and r.get(1): self.t = None
        if len(w) != goal: raise ValueError('cut short')
        if getattr(self, 'again', 0): self.t = None; self.again = 0
        out = w[start:goal]
        for at, n, kind, regs in todo:
            if at + n > len(out): raise ValueError('damaged data')
            b = out[at:at + n]; a = regs.get(0, 0)
            out[at:at + n] = _delta(b, a) if kind == 'delta' else _rgb(b, a, regs.get(1, 0)) if kind == 'rgb' else _audio(b, a) if kind == 'audio' else _calls(b, at, kind == 'e9', 0xFFFFFFFF)
        return bytes(out)

    def _filter4(self, r: _Bits, here: int) -> tuple:
        """Version 4 filters are small programs; only the standard ones are known, by their checksum. None is ever executed."""
        f = r.get(8); n = (f & 7) + 1
        if n == 7: n = r.get(8) + 7
        elif n == 8: n = r.get(16)
        c = _Bits(bytes(r.get(8) for _ in range(n)))
        def num():
            k = c.get(2)
            if k == 0: return c.get(4)
            if k == 1: v = c.get(8); return v if v >= 16 else 0xFFFFFF00 | (v << 4 | c.get(4)) & 0xFF
            return c.get(16) if k == 2 else c.get(16) << 16 | c.get(16)
        if f & 0x80:
            k = num()
            if k == 0: self.filters, self.flen = [], []
            else: k -= 1
        else: k = self.flast
        if k > len(self.filters): raise ValueError('damaged data')
        self.flast = k; new = k == len(self.filters); at = here + num() + (258 if f & 0x40 else 0)
        if new: self.filters.append(None); self.flen.append(0)
        if f & 0x20: self.flen[k] = num()
        regs = {}
        if f & 0x10: mask = c.get(7); regs = {i: num() for i in range(7) if mask >> i & 1}
        if new: n = num(); code = bytes(c.get(8) for _ in range(min(n, 65536))); self.filters[k] = {(53, 0xAD576887): 'e8', (57, 0x3CD7E57E): 'e9', (29, 0x0E06077D): 'delta', (149, 0x1C2C5DC8): 'rgb', (216, 0xBC85E701): 'audio'}.get((n, zlib.crc32(code)))
        if not self.filters[k]: raise ValueError('uses a special filter that is not supported')
        return at, self.flen[k], self.filters[k], regs

_LB = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224]
_LX = [0] * 8 + [i for i in range(1, 6) for _ in range(4)]
_DX = [x for x, n in enumerate((4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12)) for _ in range(n)]
_DB = [sum(1 << x for x in _DX[:i]) for i in range(len(_DX))]

def _delta(d: bytes, ch: int) -> bytes:
    if not ch: raise ValueError('damaged data')
    out, k = bytearray(len(d)), 0
    for c in range(ch):
        v = 0
        for i in range(c, len(d), ch): v = v - d[k] & 255; out[i] = v; k += 1
    return bytes(out)

def _rgb(d: bytes, width: int, pos: int) -> bytes:
    out, k, width = bytearray(len(d)), 0, width - 3
    if width < 0: raise ValueError('damaged data')
    for c in range(3):
        prev = 0
        for i in range(c, len(d), 3):
            p = prev
            if i >= width + 3:
                up, ul = out[i - width], out[i - width - 3]; a, b, e = abs(up - ul), abs(prev - ul), abs(prev + up - 2 * ul); p = prev if a <= b and a <= e else up if b <= e else ul
            prev = out[i] = p - d[k] & 255; k += 1
    for i in range(pos, len(d) - 2, 3): out[i] = out[i] + out[i + 1] & 255; out[i + 2] = out[i + 2] + out[i + 1] & 255
    return bytes(out)

def _audio(d: bytes, ch: int) -> bytes:
    if not ch: raise ValueError('damaged data')
    out, k = bytearray(len(d)), 0; signed = lambda v: (v & 255 ^ 128) - 128
    for c in range(ch):
        prev = delta = d1 = d2 = 0; ks, dif = [0, 0, 0], [0] * 7
        for n, i in enumerate(range(c, len(d), ch)):
            d3, d2, d1 = d2, delta - d1, delta; cur = d[k]; k += 1
            v = (8 * prev + ks[0] * d1 + ks[1] * d2 + ks[2] * d3 >> 3 & 255) - cur & 255; out[i] = v; delta = signed(v - prev); prev = v; x = signed(cur) * 8
            for j, y in enumerate((0, d1, -d1, d2, -d2, d3, -d3)): dif[j] += abs(x - y)
            if not n & 31:
                j = dif.index(min(dif)); dif = [0] * 7
                if j: q = (j - 1) // 2; ks[q] += (-1 if ks[q] >= -16 else 0) if j & 1 else (1 if ks[q] < 16 else 0)
    return bytes(out)

def _calls(d: bytearray, at: int, e9: bool, wrap: int = 0xFFFFFF) -> bytearray:
    i, end = 0, len(d) - 4
    while i < end:
        b = d[i]; i += 1
        if b != 0xE8 and not (e9 and b == 0xE9): continue
        a, o = int.from_bytes(d[i:i + 4], 'little'), i + at & wrap
        if a & 0x80000000:
            if not a + o & 0x80000000: d[i:i + 4] = (a + 0x1000000 & 0xFFFFFFFF).to_bytes(4, 'little')
        elif a < 0x1000000: d[i:i + 4] = (a - o & 0xFFFFFFFF).to_bytes(4, 'little')
        i += 4
    return d

# --- archive structure ----------------------------------------------------------------------
def _vint(b: bytes, o: int) -> tuple[int, int]:
    v = 0
    for i in range(10):
        v |= (b[o + i] & 127) << 7 * i
        if b[o + i] < 128: return v, o + i + 1
    raise ValueError('damaged header')

_keys5: dict = {}
def _key5(pwd: str, salt: bytes, power: int) -> tuple[bytes, bytes, bytes]:
    """(key, checksum key, password check)."""
    if power > 18: raise ValueError('unusual encryption')
    k = (pwd, salt, power)
    if k not in _keys5: _keys5[k] = tuple(hashlib.pbkdf2_hmac('sha256', pwd.encode(), salt, (1 << power) + x) for x in (0, 16, 32))
    return _keys5[k]

def _files5(raw: bytes, pwd: str | None):
    """Yield one dict per file of a version 5 archive."""
    o, hk = 8, None
    while o + 7 < len(raw):
        if hk:
            iv, o = raw[o:o + 16], o + 16; h = aes.cbc_decrypt(hk, iv, raw[o:o + 16]); n, a = _vint(h, 4); full = -(-(a + n) // 16) * 16; h = aes.cbc_decrypt(hk, iv, raw[o:o + full]); nxt = o + full
        else: h = raw[o:o + 4 + 3 + 2_097_152]; n, a = _vint(h, 4); nxt = o + a + n
        h = h[:a + n]
        if n > 2_097_152 or len(h) < a + n or zlib.crc32(h[4:]) != struct.unpack_from('<I', h)[0]:
            if hk: raise Locked('wrong password')
            raise ValueError('header is damaged or cut off')
        t, i = _vint(h, a); fl, i = _vint(h, i); xs = ds = 0
        if fl & 1: xs, i = _vint(h, i)
        if fl & 2: ds, i = _vint(h, i)
        if t == 5: return
        if t == 4:
            _, i = _vint(h, i); ef, i = _vint(h, i)
            if pwd is None: raise Locked('needs a password')
            hk, _, chk = _key5(pwd, h[i + 1:i + 17], h[i])
            if ef & 1 and bytes(chk[j] ^ chk[j + 8] ^ chk[j + 16] ^ chk[j + 24] for j in range(8)) != h[i + 17:i + 25]: raise Locked('wrong password')
        if t == 2:
            ff, i = _vint(h, i); size, i = _vint(h, i); _, i = _vint(h, i)
            if ff & 2: i += 4
            crc = None
            if ff & 4: crc, = struct.unpack_from('<I', h, i); i += 4
            ci, i = _vint(h, i); _, i = _vint(h, i); nl, i = _vint(h, i); enc = None; x, xe = len(h) - xs, len(h)
            while xs and x < xe:
                sz, x = _vint(h, x); ty, y = _vint(h, x)
                if ty == 1: _, y = _vint(h, y); ef, y = _vint(h, y); enc = dict(power=h[y], salt=h[y + 1:y + 17], iv=h[y + 17:y + 33], check=h[y + 33:y + 41] if ef & 1 else None, tweak=bool(ef & 2))
                x += sz
            if not ff & 1: yield dict(name=h[i:i + nl].decode('utf-8', 'replace'), size=size, crc=crc, method=ci >> 7 & 7, ver=5 if ci & 63 == 0 else 7, solid=bool(ci & 64), data=raw[nxt:nxt + ds], packed=ds, offset=o, enc=enc, split=bool(fl & 0x18))
        o = nxt + ds

def _files4(raw: bytes, pwd: str | None):
    o, locked = 7, False
    while o + 7 <= len(raw):
        if locked:
            if pwd is None: raise Locked('needs a password')
            k, iv = _key4(pwd, raw[o:o + 8]); h = aes.cbc_decrypt(k, iv, raw[o + 8:o + 24]); n, = struct.unpack_from('<H', h, 5); full = -(-n // 16) * 16; h = aes.cbc_decrypt(k, iv, raw[o + 8:o + 8 + full])[:n]; nxt = o + 8 + full
        else: n, = struct.unpack_from('<H', raw, o + 5); h = raw[o:o + n]; nxt = o + n
        t, fl = h[2], struct.unpack_from('<H', h, 3)[0]
        if n < 7 or len(h) < n or t in (0x73, 0x74, 0x7A) and zlib.crc32(h[2:] if t != 0x73 else h[2:13]) & 0xFFFF != struct.unpack_from('<H', h)[0] and not fl & 2 * (t == 0x73):
            if locked: raise Locked('wrong password')
            raise ValueError('header is damaged or cut off')
        if t == 0x7B: return
        if t == 0x73: locked = bool(fl & 0x80)
        ds = struct.unpack_from('<I', h, 7)[0] if fl & 0x8000 or t in (0x74, 0x7A) else 0
        if t in (0x74, 0x7A):
            _, size, _, crc, _, ver, meth, nl, _ = struct.unpack_from('<IIBIIBBHI', h, 7); i = 32
            if fl & 0x100: hi, hu = struct.unpack_from('<II', h, i); ds |= hi << 32; size |= hu << 32; i += 8
            nm = h[i:i + nl]; i += nl
            if t == 0x74 and fl & 0xE0 != 0xE0:
                yield dict(name=_name4(nm, bool(fl & 0x200)), size=size, crc=crc, method=meth - 0x30, ver=ver, solid=bool(fl & 0x10), data=raw[nxt:nxt + ds], packed=ds, offset=o, enc=dict(salt=h[i:i + 8] if fl & 0x400 else b'') if fl & 4 else None, split=bool(fl & 3))
        o = nxt + ds

def _name4(b: bytes, uni: bool) -> str:
    """Names: plain, UTF-8, or plain + a packed UTF-16 form."""
    if not uni or b'\0' not in b:
        for e in ('utf-8', 'cp950', 'latin-1'):
            try: return b.decode(e).replace('\\', '/')
            except UnicodeDecodeError: pass
    a, e = b.split(b'\0', 1); out, i, hi = [], 1, e[0] if e else 0; fl = bits = 0
    try:
        while i < len(e):
            if not bits: fl = e[i]; i += 1; bits = 8
            k = fl >> 6; fl = fl << 2 & 255; bits -= 2
            if k == 0: out.append(e[i]); i += 1
            elif k == 1: out.append(e[i] | hi << 8); i += 1
            elif k == 2: out.append(e[i] | e[i + 1] << 8); i += 2
            else:
                n = e[i]; i += 1
                if n & 128: c = e[i]; i += 1; out += [(a[len(out) + j] + c & 255) | hi << 8 for j in range((n & 127) + 2)]
                else: out += [a[len(out) + j] for j in range(n + 2)]
    except IndexError: pass
    return struct.pack(f'<{len(out)}H', *out).decode('utf-16le', 'replace').replace('\\', '/')

_keys4: dict = {}
def _key4(pwd: str, salt: bytes) -> tuple[bytes, bytes]:
    if (pwd, salt) not in _keys4:
        b, h, iv = pwd.encode('utf-16le') + salt, hashlib.sha1(), b''
        for i in range(16):
            h.update(b + (i << 14).to_bytes(3, 'little')); iv += h.copy().digest()[19:]
            h.update(b''.join(b + n.to_bytes(3, 'little') for n in range((i << 14) + 1, i + 1 << 14)))
        _keys4[pwd, salt] = struct.pack('<4I', *struct.unpack('>4I', h.digest()[:16])), iv
    return _keys4[pwd, salt]

def _one(f: dict, dec: Decoder, five: bool, pwd: str | None) -> bytes:
    d, crc, e, tweak = f['data'], f['crc'], f['enc'], None
    if f['split']: raise ValueError('continues in another archive file')
    if len(d) < f['packed']: raise ValueError('cut short')
    if e:
        if pwd is None: raise Locked('needs a password')
        if len(d) > MAX_AES: raise ValueError('encrypted and too large to decrypt here')
        if five:
            k, hk, chk = _key5(pwd, e['salt'], e['power'])
            if e['check'] and bytes(chk[j] ^ chk[j + 8] ^ chk[j + 16] ^ chk[j + 24] for j in range(8)) != e['check']: raise Locked('wrong password')
            d = aes.cbc_decrypt(k, e['iv'], d); tweak = hk if e['tweak'] else None
        else: d = aes.cbc_decrypt(*_key4(pwd, e['salt']), d)
    if f['method'] == 0: out = d[:f['size']]
    elif five:
        if f['ver'] != 5: raise ValueError('compression of RAR 7 is not supported')
        out = dec.v5(d, f['size'])
    elif f['ver'] in (29, 36): out = dec.v4(d, f['size'], f['solid'])
    else: raise ValueError(f'compression of RAR version {f["ver"] / 10} is not supported')
    c = zlib.crc32(out)
    if tweak: x = hmac.new(tweak, c.to_bytes(4, 'little'), 'sha256').digest(); c = 0; [c := c ^ v for v in struct.unpack('<8I', x)]
    if crc is not None and c != crc: raise Locked('wrong password') if e else ValueError('checksum is wrong')
    return out

def read(raw: bytes, limit: int, pwd: str | None = None) -> tuple[list[dict], list[str], bool]:
    """([{name, data, offset}], problems, needs a password), like sevenzip.read."""
    five = raw[:8] == V5
    if not five and raw[:7] != V4: raise ValueError('not a RAR archive of version 4 or 5')
    out, bad, locked, total, dec, broken = [], [], False, 0, Decoder(), False
    try:
        for f in (_files5 if five else _files4)(raw, pwd):
            if not f['solid']: dec = Decoder(); broken = False
            try:
                if broken: raise ValueError('needs an earlier file that could not be read')
                if f['size'] > min(limit - total, MAX_RAR if f['method'] else limit): raise ValueError('larger than the limit')
                d = _one(f, dec, five, pwd); total += len(d); out.append(dict(name=f['name'], data=d, offset=f['offset']))
            except Locked: locked = True; broken = bool(f['method'])
            except (ValueError, IndexError, struct.error, TypeError) as ex: bad.append(f'{f["name"]!r}: {ex or "damaged"}'); broken = bool(f['method'])
            if locked and pwd is not None and not out: raise Locked('wrong password')
    except (IndexError, struct.error) as ex: bad.append(f'damaged archive ({ex})')
    except Locked: raise
    except ValueError as ex:
        if not out: raise
        bad.append(str(ex))
    return out, bad, locked
