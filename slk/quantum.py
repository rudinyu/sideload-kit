"""Module 7 helper: Quantum compression of old cabinets: a range coder with seven small adaptive models. Written from the published format."""
from __future__ import annotations

_DX = [0, 0, 0, 0] + [i for i in range(1, 20) for _ in range(2)]
_DB = [sum(1 << x for x in _DX[:i]) for i in range(42)]
_LX = [0] * 6 + [i for i in range(1, 6) for _ in range(4)] + [0]
_LB = [sum(1 << x for x in _LX[:i]) for i in range(26)] + [254]

class Counts:
    """Symbols with cumulative counts, highest first: f[i] counts symbol i and all after it."""
    def __init__(self, first: int, n: int): self.s, self.f, self.n, self.left = [first + i for i in range(n)], [n - i for i in range(n + 1)], n, 4
    def add(self, i: int) -> None:
        f = self.f
        for k in range(i): f[k] += 8
        if f[0] <= 3800: return
        self.left -= 1
        if self.left:
            for k in range(self.n - 1, -1, -1): f[k] = max(f[k] >> 1, f[k + 1] + 1)
            return
        self.left = 50; own = [(f[k] - f[k + 1] + 1) >> 1 for k in range(self.n)]; s = self.s
        for a in range(self.n - 1):                              # this exact way of sorting decides about equal counts
            for b in range(a + 1, self.n):
                if own[a] < own[b]: own[a], own[b], s[a], s[b] = own[b], own[a], s[b], s[a]
        f[self.n] = 0
        for k in range(self.n - 1, -1, -1): f[k] = own[k] + f[k + 1]

def models(window: int) -> list[Counts]:
    """Literals in four groups, distances for lengths 3, 4 and more, lengths, kind of the next item."""
    n = window * 2; return [Counts(64 * i, 64) for i in range(4)] + [Counts(0, min(n, 24)), Counts(0, min(n, 36)), Counts(0, n), Counts(0, 27), Counts(0, 7)]

def unpack(blocks: list[bytes], sizes: list[int], window: int) -> bytes:
    """Content of a cabinet folder; every block gives at most 32768 bytes. Raises ValueError."""
    if not 10 <= window <= 21: raise ValueError('bad Quantum window')
    ms, out = models(window), bytearray()
    for src, size in zip(blocks, sizes):
        p, end, b = 16, len(src) * 8 + 64, src + bytes(16); hi, lo, c = 0xFFFF, 0, int.from_bytes(b[:2], 'big'); goal = len(out) + size
        def bits(n):
            nonlocal p
            v = int.from_bytes(b[p >> 3:(p >> 3) + 4], 'big') >> 32 - (p & 7) - n & (1 << n) - 1; p += n; return v
        def sym(m):
            nonlocal hi, lo, c, p
            r, f = hi - lo + 1, m.f; x = ((c - lo + 1) * f[0] - 1) // r & 0xFFFF; i = 1
            while i < m.n and f[i] > x: i += 1
            v, t = m.s[i - 1], f[0]; hi = lo + f[i - 1] * r // t - 1; lo += f[i] * r // t; m.add(i)
            while True:
                if (lo ^ hi) & 0x8000:
                    if not lo & 0x4000 or hi & 0x4000: break
                    c ^= 0x4000; lo &= 0x3FFF; hi |= 0x4000
                lo = lo << 1 & 0xFFFF; hi = hi << 1 & 0xFFFF | 1; c = c << 1 & 0xFFFF | b[p >> 3] >> 7 - (p & 7) & 1; p += 1
                if p > end: raise ValueError('cut short')
            return v
        while len(out) < goal:
            k = sym(ms[8])
            if k < 4: out.append(sym(ms[k])); continue
            n = k - 1
            if k == 6: s = sym(ms[7]); n = _LB[s] + bits(_LX[s]) + 5
            s = sym(ms[k]); d = _DB[s] + bits(_DX[s]) + 1
            if d > len(out): raise ValueError('damaged Quantum data')
            out += (out[-d:] * (n // d + 1))[:n] if d < n else out[len(out) - d:len(out) - d + n]
        if len(out) != goal: raise ValueError('damaged Quantum data')
    return bytes(out)
