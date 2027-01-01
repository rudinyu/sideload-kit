"""Module 7 helper: AES, for archives locked with a password that is public knowledge ('infected'). Pure Python, about 1 MB in a few seconds."""
from __future__ import annotations
import struct

def _tables():
    exp, log, x = [0] * 512, [0] * 256, 1
    for i in range(255): exp[i] = exp[i + 255] = x; log[x] = i; x ^= (x << 1) ^ (0x11B if x & 0x80 else 0); x &= 0xFF
    mul = lambda a, b: exp[log[a] + log[b]] if a and b else 0
    sbox = [0] * 256
    for i in range(256):
        v = exp[255 - log[i]] if i else 0; s = 0x63
        for k in range(5): s ^= (v << k | v >> (8 - k)) & 0xFF
        sbox[i] = s
    inv = [0] * 256
    for i, s in enumerate(sbox): inv[s] = i
    e0 = [mul(s, 2) << 24 | s << 16 | s << 8 | mul(s, 3) for s in sbox]
    d0 = [mul(s, 14) << 24 | mul(s, 9) << 16 | mul(s, 13) << 8 | mul(s, 11) for s in inv]
    ror = lambda t, n: [v >> n | (v << (32 - n)) & 0xFFFFFFFF for v in t]
    return sbox, inv, [e0] + [ror(e0, n) for n in (8, 16, 24)], [d0] + [ror(d0, n) for n in (8, 16, 24)]

S, INV, _E, _D = _tables()

def _expand(key: bytes) -> list[int]:
    nk = len(key) // 4; w = list(struct.unpack(f'>{nk}I', key)); rc = 1
    sub = lambda v: S[v >> 24] << 24 | S[v >> 16 & 255] << 16 | S[v >> 8 & 255] << 8 | S[v & 255]
    for i in range(nk, 4 * (nk + 7)):
        t = w[-1]
        if i % nk == 0: t = sub((t << 8 | t >> 24) & 0xFFFFFFFF) ^ rc << 24; rc = rc << 1 ^ (0x11B if rc & 0x80 else 0)
        elif nk > 6 and i % nk == 4: t = sub(t)
        w.append(w[i - nk] ^ t)
    return w

def _run(w, T, box, step, a, b, c, d):
    """One block; step is 1 for encryption and 3 for decryption (the row shift goes the other way)."""
    t0, t1, t2, t3 = T; n = len(w) - 4
    a ^= w[0]; b ^= w[1]; c ^= w[2]; d ^= w[3]
    for i in range(4, n, 4):
        s = (a, b, c, d)
        a, b, c, d = (t0[s[j] >> 24] ^ t1[s[(j + step) & 3] >> 16 & 255] ^ t2[s[(j + 2) & 3] >> 8 & 255] ^ t3[s[(j - step) & 3] & 255] ^ w[i + j] for j in range(4))
    s = (a, b, c, d)
    return tuple((box[s[j] >> 24] << 24 | box[s[(j + step) & 3] >> 16 & 255] << 16 | box[s[(j + 2) & 3] >> 8 & 255] << 8 | box[s[(j - step) & 3] & 255]) ^ w[n + j] for j in range(4))

def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Whole blocks only; padding is left in place."""
    w = _expand(key); im = [_D[0][S[v]] for v in range(256)]; ror = lambda v, n: v >> n | (v << (32 - n)) & 0xFFFFFFFF
    rk = [w[i:i + 4] for i in range(0, len(w), 4)][::-1]
    mix = lambda v: im[v >> 24] ^ ror(im[v >> 16 & 255], 8) ^ ror(im[v >> 8 & 255], 16) ^ ror(im[v & 255], 24)
    dk = [v for i, r in enumerate(rk) for v in (r if i in (0, len(rk) - 1) else map(mix, r))]
    words = struct.unpack(f'>{len(data) // 16 * 4}I', data[:len(data) // 16 * 16]); out, p = [], struct.unpack('>4I', iv)
    for i in range(0, len(words), 4):
        blk = words[i:i + 4]; x = _run(dk, _D, INV, 3, *blk); out += [x[j] ^ p[j] for j in range(4)]; p = blk
    return struct.pack(f'>{len(out)}I', *out)

def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    w = _expand(key); return b''.join(struct.pack('>4I', *_run(w, _E, S, 1, *struct.unpack_from('>4I', data, i))) for i in range(0, len(data), 16))

def ctr_zip(key: bytes, data: bytes) -> bytes:
    """Counter mode as WinZip uses it: little-endian counter from 1."""
    w = _expand(key); n = (len(data) + 15) // 16; ks = bytearray()
    for i in range(1, n + 1): ks += struct.pack('>4I', *_run(w, _E, S, 1, *struct.unpack('>4I', i.to_bytes(16, 'little'))))
    return (int.from_bytes(data, 'big') ^ int.from_bytes(ks[:len(data)], 'big')).to_bytes(len(data), 'big') if data else b''
