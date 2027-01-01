"""Module 7 helper: Deflate64, the variant of Deflate with a 64 KB window that Windows Explorer writes for large ZIP files."""
from __future__ import annotations

MAX_OUT = 200_000_000
_LB = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3]
_LX = [0] * 8 + [i for i in range(1, 6) for _ in range(4)] + [16]
_DX = [0, 0] + [i for i in range(15) for _ in range(2)]
_DB = [1 + sum(1 << x for x in _DX[:i]) for i in range(32)]
_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)

def _table(lens: list[int]) -> tuple[list[int], int]:
    """table[next bits, first bit lowest] = symbol << 4 | length; 0 where no code is."""
    w = max(lens, default=0); t, code = [0] * (1 << w), 0
    for n in range(1, w + 1):
        for s, l in enumerate(lens):
            if l != n: continue
            if code >= 1 << n: raise ValueError('damaged code table')
            for i in range(int(f'{code:0{n}b}'[::-1], 2), 1 << w, 1 << n): t[i] = s << 4 | n
            code += 1
        code <<= 1
    return t, (1 << w) - 1

_FIXED = _table([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8), _table([5] * 32)

def inflate(src: bytes, size: int | None = None, limit: int = MAX_OUT, nsis: bool = False) -> bytes:
    """Content of a Deflate64 stream, size bytes of it when given. nsis: plain Deflate as NSIS writes it, without the second length of stored blocks. Raises ValueError."""
    limit = limit if size is None else size
    if size is not None and size > MAX_OUT: raise ValueError('larger than the limit')
    out, p, end = bytearray(), 0, len(src) * 8; b = src + bytes(8)
    def bits(n):
        nonlocal p
        v = int.from_bytes(b[p >> 3:(p >> 3) + 4], 'little') >> (p & 7) & (1 << n) - 1; p += n
        if p > end: raise ValueError('cut short')
        return v
    last = 0
    while not last and (size is None or len(out) < size):
        last, kind = bits(1), bits(2)
        if kind == 0:
            p = (p + 7) // 8 * 8; n = bits(16); nsis or bits(16); o = p >> 3
            if o + n > len(src): raise ValueError('cut short')
            out += src[o:o + n]; p += n * 8; continue
        if kind == 3: raise ValueError('damaged data')
        if kind == 2:
            nl, nd, nc = bits(5) + 257, bits(5) + 1, bits(4) + 4; small = [0] * 19
            for i in range(nc): small[_ORDER[i]] = bits(3)
            (t, mask), ls = _table(small), []
            while len(ls) < nl + nd:
                v = t[int.from_bytes(b[p >> 3:(p >> 3) + 3], 'little') >> (p & 7) & mask]; p += v & 15; s = v >> 4
                if not v or s == 16 and not ls: raise ValueError('damaged data')
                ls += [s] if s < 16 else [ls[-1]] * (bits(2) + 3) if s == 16 else [0] * (bits(3) + 3 if s == 17 else bits(7) + 11)
            (lt, lm), (dt, dm) = _table(ls[:nl]), _table(ls[nl:nl + nd])
        else: (lt, lm), (dt, dm) = _FIXED
        while True:
            v = lt[int.from_bytes(b[p >> 3:(p >> 3) + 3], 'little') >> (p & 7) & lm]; p += v & 15; s = v >> 4
            if not v or p > end: raise ValueError('damaged data' if not v else 'cut short')
            if s < 256: out.append(s); continue
            if s == 256: break
            if s > 285: raise ValueError('damaged data')
            n = 258 if nsis and s == 285 else _LB[s - 257] + bits(_LX[s - 257]); v = dt[int.from_bytes(b[p >> 3:(p >> 3) + 3], 'little') >> (p & 7) & dm]; p += v & 15
            if not v: raise ValueError('damaged data')
            d = _DB[v >> 4] + bits(_DX[v >> 4])
            if d > len(out): raise ValueError('damaged data')
            if d >= n: k = len(out) - d; out += out[k:k + n]
            else: out += (out[-d:] * (n // d + 1))[:n]
            if len(out) > limit:
                if size is None: raise ValueError('larger than the limit')
                break
    if size is not None and len(out) < size: raise ValueError('cut short')
    return bytes(out if size is None else out[:size])
