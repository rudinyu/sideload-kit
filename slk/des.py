"""Module 2 helper: DES and Triple DES decryption (FIPS 46-3), for texts that .NET programs keep encrypted. Pure Python, about 50 KB/s."""
from __future__ import annotations

_P = lambda s: [int(x) - 1 for x in s.split()]
_IP = [(58 if i < 32 else 57) + 2 * (i // 8 % 4) - 8 * (i % 8) - 1 for i in range(64)]
_PBOX = _P('16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25')
_PC1 = _P('57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4')
_PC2 = _P('14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32')
_BOX = ('e4d12fb83a6c5907' '0f74e2d1a6cb9538' '41e8d62bfc973a50' 'fc8249175b3ea06d', 'f18e6b34972dc05a' '3d47f28ec01a69b5' '0e7ba4d158c6932f' 'd8a13f42b67c05e9',
        'a09e63f51dc7b428' 'd709346a285ecbf1' 'd6498f30b12c5ae7' '1ad069874fe3b52c', '7de3069a1285bc4f' 'd8b56f03472c1ae9' 'a690cb7df13e5284' '3f06a1d8945bc72e',
        '2c417ab6853fd0e9' 'eb2c47d150fa3986' '421bad78f9c5630e' 'b8c71e2d6f09a453', 'c1af92680d34e75b' 'af427c9561de0b38' '9ef528c3704a1db6' '432c95fabe17608d',
        '4b2ef08d3c975a61' 'd0b7491ae35c2f86' '14bdc37eaf680592' '6bd814a7950fe23c', 'd2846fb1a93e50c7' '1fd8a374c56b0e92' '7b419ce206adf358' '21e74a8dfc90356b')

def _pick(v: int, n: int, t: list[int]) -> int:
    """Bits t (0 = highest) of the n-bit number v."""
    r = 0
    for i in t: r = r << 1 | v >> n - 1 - i & 1
    return r

def _boxes() -> list[list[int]]:
    """S-box and the permutation after it, as 8 tables of 64."""
    return [[_pick(int(b[((v >> 4 & 2) | v & 1) * 16 + (v >> 1 & 15)], 16) << 28 - 4 * k, 32, _PBOX) for v in range(64)] for k, b in enumerate(_BOX)]
_T = _boxes()
_FP = [0] * 64
for _i, _v in enumerate(_IP): _FP[_v] = _i

def _keys(key: bytes) -> list[int]:
    k = _pick(int.from_bytes(key, 'big'), 64, _PC1); c, d, out = k >> 28, k & 0xFFFFFFF, []
    for r in range(16):
        n = 1 if r in (0, 1, 8, 15) else 2; c, d = (c << n | c >> 28 - n) & 0xFFFFFFF, (d << n | d >> 28 - n) & 0xFFFFFFF; out.append(_pick(c << 28 | d, 56, _PC2))
    return out

def _block(v: int, rounds: list[list[int]]) -> int:
    v = _pick(v, 64, _IP)
    for ks in rounds:
        l, r = v >> 32, v & 0xFFFFFFFF
        for k in ks:
            e = (r & 1) << 33 | r << 1 | r >> 31; f = 0                     # the expansion, as eight overlapping groups of 6 bits
            for i in range(8): f |= _T[i][(e >> 28 - 4 * i & 63) ^ (k >> 42 - 6 * i & 63)]
            l, r = r, l ^ f
        v = r << 32 | l
    return _pick(v, 64, _FP)

def decrypt(key: bytes, iv: bytes | None, data: bytes) -> bytes:
    """Whole blocks; key of 8 (DES), 16 or 24 bytes (Triple DES); iv None for ECB. Padding is left on."""
    if len(key) not in (8, 16, 24) or len(data) % 8: raise ValueError('bad key or length')
    ks = [_keys(key[i:i + 8]) for i in range(0, len(key), 8)]; ks = ks + ks[:1] if len(ks) == 2 else ks
    rounds = [ks[0][::-1]] if len(ks) == 1 else [ks[2][::-1], ks[1], ks[0][::-1]]; out, prev = bytearray(), int.from_bytes(iv or bytes(8), 'big')
    for i in range(0, len(data), 8): c = int.from_bytes(data[i:i + 8], 'big'); out += (_block(c, rounds) ^ (prev if iv is not None else 0)).to_bytes(8, 'big'); prev = c
    return bytes(out)
