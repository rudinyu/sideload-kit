"""Module 7 helper: PPMd text compression, variant H, as used by 7-Zip and RAR. Follows the public-domain description by Dmitry Shkarin and Igor Pavlov.

The model lives in a fixed piece of memory that both sides manage in the same way; when it is full the model starts again. That memory is a bytearray here,
and 'addresses' are positions in it. Layout: a context has the number of symbols (2 bytes), the sum of their counts (2), its symbols (4) and the next shorter
context (4); a symbol has the byte (1), its count (1) and the context that follows (4). A context with one symbol keeps it in place of the sum and list."""
from __future__ import annotations
import struct

MAX_PPMD = 30_000_000             # bytes of output: pure Python, about 0.4 MB/s
_UNITS = [1, 2, 3, 4, 6, 8, 10, 12, 15, 18, 21, 24, *range(28, 129, 4)]
_INDEX = [next(i for i, u in enumerate(_UNITS) if u > k) for k in range(128)]
_BS = [0, 2] + [4] * 9 + [6] * 245
_ESC = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
_BIN = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
def _ns():
    out, m, k = [0, 1, 2], 3, 1
    while len(out) < 256:
        out.append(m); k -= 1
        if not k: m += 1; k = m - 2
    return out
_NS = _ns()
_link = struct.Struct('<I')


class Range7:
    """Range decoder of 7-Zip."""
    def __init__(self, b: bytes, p: int = 0):
        if len(b) < p + 5 or b[p]: raise ValueError('damaged data')
        self.b, self.p, self.r, self.c = b, p + 5, 0xFFFFFFFF, int.from_bytes(b[p + 1:p + 5], 'big')
    def _more(self):
        while self.r < 1 << 24:
            if self.p >= len(self.b) + 8: raise ValueError('cut short')
            self.c = (self.c << 8 | (self.b[self.p] if self.p < len(self.b) else 0)) & 0xFFFFFFFF; self.p += 1; self.r = self.r << 8 & 0xFFFFFFFF
    def count(self, total): self.r //= total; return self.c // self.r
    def take(self, start, size): self.c -= start * self.r; self.r *= size; self._more()
    def bit(self, p0):
        n = (self.r >> 14) * p0
        if self.c < n: self.r = n; self._more(); return 0
        self.c -= n; self.r -= n; self._more(); return 1

class RangeRar:
    """Range decoder of RAR, which never carries."""
    def __init__(self, b: bytes, p: int = 0): self.b, self.p, self.low, self.r, self.c = b, p + 4, 0, 0xFFFFFFFF, int.from_bytes(b[p:p + 4].ljust(4, b'\0'), 'big')
    def count(self, total): self.r //= total; return self.c // self.r if self.r else total
    def take(self, start, size):
        start *= self.r; self.low = self.low + start & 0xFFFFFFFF; self.c = self.c - start & 0xFFFFFFFF; self.r = self.r * size & 0xFFFFFFFF
        while True:
            if (self.low ^ self.low + self.r) >= 1 << 24:
                if self.r >= 0x8000: break
                self.r = -self.low & 0x7FFF
            if self.p >= len(self.b) + 8: raise ValueError('cut short')
            self.c = (self.c << 8 | (self.b[self.p] if self.p < len(self.b) else 0)) & 0xFFFFFFFF; self.p += 1; self.r = self.r << 8 & 0xFFFFFFFF; self.low = self.low << 8 & 0xFFFFFFFF
    def bit(self, p0):
        if self.count(1 << 14) < p0: self.take(0, p0); return 0
        self.take(p0, (1 << 14) - p0); return 1


class Model:
    def __init__(self, order: int, size: int):
        if not 2 <= order <= 64 or not 2048 <= size <= 1 << 30: raise ValueError('damaged data')
        self.order, self.size, self.base = order, size, 4 - (size & 3); self.m = bytearray(self.base + size + 12 & ~3); v = memoryview(self.m); self.h, self.w = v.cast('H'), v.cast('I'); self.reset()

    def reset(self):
        m, h, w = self.m, self.h, self.w
        self.free = [0] * 38; self.text = self.base; self.hi = self.text + self.size; self.lo = self.units = self.hi - self.size // 96 * 84; self.glue = 0
        self.fall = self.order; self.run = self.run0 = -min(self.order, 12) - 1; self.good = 0; self.esc = 0; self.hibits = 0
        self.hi -= 12; c = self.min = self.max = self.hi; w[c + 8 >> 2] = 0; h[c >> 1] = 256; h[c + 2 >> 1] = 257; s = self.found = self.lo; self.lo += 128 * 12; w[c + 4 >> 2] = s
        m[s:s + 1536] = b''.join(bytes((i, 1, 0, 0, 0, 0)) for i in range(256))
        self.bin = [[(1 << 14) - _BIN[k & 7] // (i + 2) for k in range(64)] for i in range(128)]; self.see = [[[(5 * i + 10) << 3, 3, 4] for _ in range(16)] for i in range(25)]; self.dummy = [0, 7, 64]

    # --- memory ---
    def _put(self, a, i): self.w[a >> 2] = self.free[i]; self.free[i] = a
    def _get(self, i): a = self.free[i]; self.free[i] = self.w[a >> 2]; return a
    def _split(self, a, old, new):
        n = _UNITS[old] - _UNITS[new]; a += _UNITS[new] * 12; i = _INDEX[n - 1]
        if _UNITS[i] != n: i -= 1; k = _UNITS[i]; self._put(a + k * 12, n - k - 1)
        self._put(a, i)
    def _join(self):
        """Put free neighbours together again."""
        h, w = self.h, self.w; head = n = self.base + self.size; self.glue = 255
        for i in range(38):
            nx = self.free[i]; self.free[i] = 0
            while nx: a = nx; nx = w[a >> 2]; w[a + 4 >> 2] = n; w[n + 8 >> 2] = a; n = a; h[a >> 1] = 0; h[a + 2 >> 1] = _UNITS[i]
        h[head >> 1] = 1; w[head + 4 >> 2] = n; w[n + 8 >> 2] = head
        if self.lo != self.hi: h[self.lo >> 1] = 1
        while n != head:
            k = h[n + 2 >> 1]
            while True:
                b = n + k * 12
                if h[b >> 1]: break
                k += h[b + 2 >> 1]
                if k >= 0x10000: break
                p, q = w[b + 8 >> 2], w[b + 4 >> 2]; w[p + 4 >> 2] = q; w[q + 8 >> 2] = p; h[n + 2 >> 1] = k
            n = w[n + 4 >> 2]
        n = w[head + 4 >> 2]
        while n != head:
            a, nx, k = n, w[n + 4 >> 2], h[n + 2 >> 1]
            while k > 128: self._put(a, 37); k -= 128; a += 1536
            i = _INDEX[k - 1]
            if _UNITS[i] != k: i -= 1; u = _UNITS[i]; self._put(a + u * 12, k - u - 1)
            self._put(a, i); n = nx
    def _rare(self, i):
        if not self.glue:
            self._join()
            if self.free[i]: return self._get(i)
        for k in range(i + 1, 38):
            if self.free[k]: a = self._get(k); self._split(a, k, i); return a
        n = _UNITS[i] * 12; self.glue -= 1
        if self.units - self.text > n: self.units -= n; return self.units
        return 0
    def _alloc(self, i):
        if self.free[i]: return self._get(i)
        n = _UNITS[i] * 12
        if n <= self.hi - self.lo: self.lo += n; return self.lo - n
        return self._rare(i)

    # --- model ---
    def _next(self, s): h = self.h; s = s + 2 >> 1; return h[s] | h[s + 1] << 16
    def _follow(self, s, v): h = self.h; s = s + 2 >> 1; h[s] = v & 0xFFFF; h[s + 1] = v >> 16
    def _find(self, c, sym):
        m, s = self.m, self.w[c + 4 >> 2]
        while m[s] != sym: s += 6
        return s

    def _successors(self, skip):
        m, h, w = self.m, self.h, self.w; c = self.min; f = self.found; sym = m[f]; up = self._next(f); ps = [] if skip else [f]
        while w[c + 8 >> 2]:
            c = w[c + 8 >> 2]; s = self._find(c, sym) if h[c >> 1] != 1 else c + 2; nx = self._next(s)
            if nx != up:
                c = nx
                if not ps: return c
                break
            ps.append(s)
        b = m[up]
        if h[c >> 1] == 1: fr = m[c + 3]
        else: cf = m[self._find(c, b) + 1] - 1; s0 = h[c + 2 >> 1] - h[c >> 1] - cf; fr = 1 + ((5 * cf > s0) if 2 * cf <= s0 else (2 * cf + 3 * s0 - 1) // (2 * s0)) & 255
        one = bytes((1, 0, b, fr)) + _link.pack(up + 1)
        while ps:
            if self.hi != self.lo: self.hi -= 12; n = self.hi
            elif self.free[0]: n = self._get(0)
            else:
                n = self._rare(0)
                if not n: return 0
            m[n:n + 8] = one; w[n + 8 >> 2] = c; self._follow(ps.pop(), n); c = n
        return c

    def _update(self):
        m, h, w = self.m, self.h, self.w; f = self.found; sym, fr = m[f], m[f + 1]; nxt = self._next(f); mc = self.min
        if fr < 31 and w[mc + 8 >> 2]:
            c = w[mc + 8 >> 2]
            if h[c >> 1] == 1:
                if m[c + 3] < 32: m[c + 3] += 1
            else:
                s = w[c + 4 >> 2]
                if m[s] != sym:
                    s += 6
                    while m[s] != sym: s += 6
                    if m[s + 1] >= m[s - 5]: m[s - 6:s], m[s:s + 6] = m[s:s + 6], m[s - 6:s]; s -= 6
                if m[s + 1] < 115: m[s + 1] += 2; h[c + 2 >> 1] += 2
        if not self.fall:
            c = self.min = self.max = self._successors(True)
            if not c: self.reset(); return
            self._follow(self.found, c); return
        m[self.text] = sym; self.text += 1; suc = self.text
        if suc >= self.units: self.reset(); return
        if nxt:
            if nxt <= suc:
                nxt = self._successors(False)
                if not nxt: self.reset(); return
            self.fall -= 1
            if not self.fall: suc = nxt; self.text -= self.max != mc
        else: self._follow(f, suc); nxt = mc
        ns = h[mc >> 1]; s0 = h[mc + 2 >> 1] - ns - (fr - 1); c = self.max
        while c != mc:
            n1 = h[c >> 1]
            if n1 != 1:
                if not n1 & 1:
                    old = n1 >> 1; i = _INDEX[old - 1]
                    if i != _INDEX[old]:
                        a = self._alloc(i + 1)
                        if not a: self.reset(); return
                        o = w[c + 4 >> 2]; m[a:a + old * 12] = m[o:o + old * 12]; self._put(o, i); w[c + 4 >> 2] = a
                sf = h[c + 2 >> 1]; sf += (2 * n1 < ns) + 2 * (4 * n1 <= ns and sf <= 8 * n1)
            else:
                a = self._alloc(0)
                if not a: self.reset(); return
                m[a:a + 6] = m[c + 2:c + 8]; w[c + 4 >> 2] = a; q = m[a + 1]; q = m[a + 1] = q * 2 if q < 30 else 120; sf = q + self.esc + (ns > 3)
            cf = 2 * fr * (sf + 6); t = s0 + sf
            if cf < 6 * t: cf = 1 + (cf > t) + (cf >= 4 * t); sf += 3
            else: cf = 4 + (cf >= 9 * t) + (cf >= 12 * t) + (cf >= 15 * t); sf += cf
            h[c + 2 >> 1] = sf & 0xFFFF; s = w[c + 4 >> 2] + n1 * 6; m[s] = sym; m[s + 1] = cf; self._follow(s, suc); h[c >> 1] = n1 + 1; c = w[c + 8 >> 2]
        self.max = self.min = nxt

    def _rescale(self):
        m, h, w = self.m, self.h, self.w; c = self.min; st = w[c + 4 >> 2]; n = h[c >> 1]; f = self.found; S = [bytes(m[st + 6 * i:st + 6 * i + 6]) for i in range(n)]; S.insert(0, S.pop((f - st) // 6))
        add = self.fall != 0; fr = S[0][1]; esc = h[c + 2 >> 1] - fr; q = fr + 4 + add >> 1; out = [(q, S[0])]; tot = q
        for s in S[1:]:
            esc -= s[1]; q = s[1] + add >> 1; tot += q; i = len(out)
            if q > out[-1][0]:
                while i and q > out[i - 1][0]: i -= 1
            out.insert(i, (q, s))
        k = 0
        while out[-1][0] == 0: out.pop(); k += 1
        esc += k; left = len(out)
        for i, (q, s) in enumerate(out): m[st + 6 * i:st + 6 * i + 6] = bytes((s[0], q)) + s[2:]
        if k:
            h[c >> 1] = left
            if left == 1:
                q, s = out[0]
                while True:
                    q -= q >> 1; esc >>= 1
                    if esc <= 1: break
                self._put(st, _INDEX[(n + 1 >> 1) - 1]); m[c + 2:c + 8] = bytes((s[0], q)) + s[2:]; self.found = c + 2; return
            n0, n1 = n + 1 >> 1, left + 1 >> 1; i0, i1 = _INDEX[n0 - 1], _INDEX[n1 - 1]
            if i0 != i1:
                if self.free[i1]: a = self._get(i1); m[a:a + n1 * 12] = m[st:st + n1 * 12]; self._put(st, i0); w[c + 4 >> 2] = st = a
                else: self._split(st, i0, i1)
        h[c + 2 >> 1] = tot + esc - (esc >> 1); self.found = st

    def _step(self):
        c = self._next(self.found)
        if not self.fall and c > self.text: self.min = self.max = c
        else: self._update()

    def decode(self, rc) -> int:
        """The next byte; -1 when the stream says that it ends. rc: one of the range decoders."""
        m, h, w = self.m, self.h, self.w; c = self.min; n = h[c >> 1]
        if n != 1:
            s = w[c + 4 >> 2]; tot = h[c + 2 >> 1]; x = rc.count(tot); hi = m[s + 1]
            if x < hi:
                rc.take(0, hi); self.found = s; sym = m[s]; self.good = g = int(2 * hi > tot); self.run += g; h[c + 2 >> 1] = tot + 4; m[s + 1] = hi + 4
                if hi + 4 > 124: self._rescale()
                self._step(); return sym
            self.good = 0; end = s + 6 * n; s += 6
            while s < end:
                fr = m[s + 1]; hi += fr
                if hi > x:
                    rc.take(hi - fr, fr); sym = m[s]; fr = m[s + 1] = fr + 4; h[c + 2 >> 1] = tot + 4
                    if fr > m[s - 5]: m[s - 6:s], m[s:s + 6] = m[s:s + 6], m[s - 6:s]; s -= 6
                    self.found = s
                    if fr > 124: self._rescale()
                    self._step(); return sym
                s += 6
            if x >= tot: raise ValueError('damaged data')
            self.hibits = 8 * (m[self.found] >= 64); rc.take(hi, tot - hi); mask = set(m[end - 6 * n:end:6])
        else:
            one = m[c + 2]; self.hibits = b = 8 * (m[self.found] >= 64); row = self.bin[m[c + 3] - 1]; k = self.good + _BS[h[w[c + 8 >> 2] >> 1] - 1] + b + 2 * 8 * (one >= 64) + (32 if self.run < 0 else 0); p = row[k]; mean = p + 32 >> 7
            if not rc.bit(p):
                row[k] = p + 128 - mean; self.found = c + 2
                if m[c + 3] < 128: m[c + 3] += 1
                self.good = 1; self.run += 1; self._step(); return one
            p -= mean; row[k] = p; self.esc = _ESC[p >> 10]; mask = {one}; self.good = 0
        while True:
            had = h[c >> 1]
            while True:
                self.fall += 1; c = w[c + 8 >> 2]
                if not c: return -1
                if h[c >> 1] != had: break
            self.min = c; n = h[c >> 1]; s = w[c + 4 >> 2]; ps = [a for a in range(s, s + 6 * n, 6) if m[a] not in mask]; hi = sum(m[a + 1] for a in ps); rest = n - had
            if n != 256:
                see = self.see[_NS[rest - 1]][(rest < h[w[c + 8 >> 2] >> 1] - n) + 2 * (h[c + 2 >> 1] < 11 * n) + 4 * (had > rest) + self.hibits]; q = see[0] >> see[1]; see[0] = see[0] - q & 0xFFFF; q = q or 1
            else: see = self.dummy; q = 1
            tot = q + hi; x = rc.count(tot)
            if x < hi:
                a = 0
                for s in ps:
                    fr = m[s + 1]; a += fr
                    if a > x: break
                rc.take(a - fr, fr)
                if see[1] < 7:
                    see[2] -= 1
                    if not see[2]: see[0] = see[0] << 1 & 0xFFFF; see[2] = 3 << see[1] & 255; see[1] += 1
                self.found = s; sym = m[s]; h[c + 2 >> 1] += 4; m[s + 1] = fr + 4
                if fr + 4 > 124: self._rescale()
                self.run = self.run0; self._update(); return sym
            if x >= tot: raise ValueError('damaged data')
            rc.take(hi, tot - hi); see[0] = see[0] + tot & 0xFFFF; mask.update(m[a] for a in ps)


def unpack7(src: bytes, props: bytes, size: int) -> bytes:
    """A PPMd stream of a 7-Zip archive."""
    if size > MAX_PPMD: raise ValueError('PPMd compression: larger than the limit')
    order, mem = struct.unpack('<BI', props[:5]); m, rc, out = Model(order, mem), Range7(src), bytearray()
    try:
        while len(out) < size:
            c = m.decode(rc)
            if c < 0: raise ValueError('cut short')
            out.append(c)
    except (IndexError, ZeroDivisionError, OverflowError): raise ValueError('damaged data') from None
    return bytes(out)
