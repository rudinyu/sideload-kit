"""Module 7: 7-Zip archives. LZMA, LZMA2, Deflate, BZip2, stored, the x86 and ARM filters, BCJ2, and AES with a known password. Every file is checked
against its CRC. PPMd and Deflate64 are reported as not opened."""
from __future__ import annotations
import bz2, hashlib, lzma, re, struct, zlib
from . import aes, deflate64, ppmd

MAX_AES, MAX_BCJ2 = 30_000_000, 60_000_000           # bytes; both are pure Python
SIGN = b"7z\xbc\xaf'\x1c"


class Locked(ValueError):
    """Needs a password."""


class _In:
    def __init__(self, b: bytes): self.b, self.p = b, 0
    def byte(self) -> int: self.p += 1; return self.b[self.p - 1]
    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.b): raise ValueError('damaged header')
        self.p += n; return self.b[self.p - n:self.p]
    def num(self) -> int:
        f, v, mask = self.byte(), 0, 0x80
        for i in range(8):
            if not f & mask: return v | (f & mask - 1) << 8 * i
            v |= self.byte() << 8 * i; mask >>= 1
        return v
    def count(self) -> int:
        n = self.num()
        if n > 200_000: raise ValueError('damaged header')
        return n
    def flags(self, n: int) -> list[bool]: b = self.take((n + 7) // 8); return [bool(b[i >> 3] & 0x80 >> (i & 7)) for i in range(n)]
    def digests(self, n: int) -> list[int | None]:
        have = [True] * n if self.byte() else self.flags(n); return [struct.unpack('<I', self.take(4))[0] if h else None for h in have]


def _streams(r: _In) -> dict:
    pos, packs, folders, subs = 0, [], [], None
    while (t := r.byte()):
        if t == 6:
            pos = r.num(); n = r.count()
            while (k := r.byte()):
                if k == 9: packs = [r.num() for _ in range(n)]
                elif k == 10: r.digests(n)
                else: raise ValueError('damaged header')
        elif t == 7:
            if r.byte() != 11: raise ValueError('damaged header')
            n = r.count()
            if r.byte(): raise ValueError('unusual header')
            folders = [_folder(r) for _ in range(n)]
            while (k := r.byte()):
                if k == 12:
                    for f in folders: f['sizes'] = [r.num() for _ in range(f['outs'])]
                elif k == 10:
                    for f, c in zip(folders, r.digests(n)): f['crc'] = c
                else: raise ValueError('damaged header')
        elif t == 8:
            subs = [1] * len(folders); sizes = None; k = r.byte()
            if k == 13: subs = [r.count() for _ in folders]; k = r.byte()
            sizes = []
            for f, n in zip(folders, subs):
                part = [r.num() for _ in range(n - 1)] if k == 9 else []; sizes.append(part + [_size(f) - sum(part)] if n else [])
            if k == 9: k = r.byte()
            crcs = [[f['crc']] if n == 1 and f['crc'] is not None else None for f, n in zip(folders, subs)]
            if k == 10:
                ds = iter(r.digests(sum(n for n, c in zip(subs, crcs) if c is None))); crcs = [c if c is not None else [next(ds) for _ in range(n)] for n, c in zip(subs, crcs)]; k = r.byte()
            if k: raise ValueError('damaged header')
            for f, s, c, n in zip(folders, sizes, crcs, subs): f['files'] = list(zip(s, c or [None] * n))
        else: raise ValueError('damaged header')
    for f in folders: f.setdefault('files', [(_size(f), f['crc'])])
    return dict(pos=pos, packs=packs, folders=folders)

def _folder(r: _In) -> dict:
    coders, ins, outs = [], 0, 0
    for _ in range(r.count()):
        f = r.byte(); cid = r.take(f & 15); ni, no = (r.count(), r.count()) if f & 16 else (1, 1)
        coders.append(dict(id=cid, ins=range(ins, ins + ni), outs=range(outs, outs + no), props=r.take(r.num()) if f & 32 else b'')); ins += ni; outs += no
        if ins > 32 or outs > 32: raise ValueError('damaged header')
    binds = {}
    for _ in range(outs - 1): i = r.num(); binds[i] = r.num()
    free = [i for i in range(ins) if i not in binds]; n = ins - len(binds)
    return dict(coders=coders, outs=outs, binds=binds, packed=[r.num() for _ in range(n)] if n > 1 else free, crc=None, sizes=[0] * outs)

def _size(f: dict) -> int: return next(s for i, s in enumerate(f['sizes']) if i not in f['binds'].values())

def _raw(data: bytes, filt: dict, size: int) -> bytes:
    out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt]).decompress(data, size) if size else b''
    if len(out) != size: raise ValueError('cut short')
    return out

def _filter(filt: dict, data: bytes) -> bytes:
    """A branch or delta filter from liblzma: the data is wrapped as stored LZMA2 chunks so that the filter sees a proper end."""
    w = b''.join(bytes([1 if not i else 2]) + struct.pack('>H', len(data[i:i + 65536]) - 1) + data[i:i + 65536] for i in range(0, len(data), 65536)) + b'\0'
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt, dict(id=lzma.FILTER_LZMA2, dict_size=1 << 16)]).decompress(w)

_BRANCH = {b'\x03\x03\x01\x03': lzma.FILTER_X86, b'\x04': lzma.FILTER_X86, b'\x03\x03\x02\x05': lzma.FILTER_POWERPC, b'\x03\x03\x04\x01': lzma.FILTER_IA64, b'\x03\x03\x05\x01': lzma.FILTER_ARM, b'\x03\x03\x07\x01': lzma.FILTER_ARMTHUMB, b'\x03\x03\x08\x05': lzma.FILTER_SPARC}

def _code(c: dict, ins: list[bytes], size: int, pwd: str | None) -> bytes:
    i, p = c['id'], c['props']
    if i == b'\0': return ins[0][:size]
    if i == b'\x21': n = p[0] & 63; return _raw(ins[0], dict(id=lzma.FILTER_LZMA2, dict_size=max(4096, min((2 | n & 1) << n // 2 + 11, size))), size)
    if i == b'\x03\x01\x01':
        d, dic = struct.unpack('<BI', p[:5])
        if d >= 225: raise ValueError('damaged header')
        return _raw(ins[0], dict(id=lzma.FILTER_LZMA1, lc=d % 9, lp=d // 9 % 5, pb=d // 45, dict_size=max(4096, min(dic, size))), size)
    if i in _BRANCH: return _filter(dict(id=_BRANCH[i]), ins[0])
    if i == b'\x03': return _filter(dict(id=lzma.FILTER_DELTA, dist=p[0] + 1), ins[0])
    if i == b'\x04\x01\x08': return zlib.decompressobj(-15).decompress(ins[0], size)
    if i == b'\x04\x02\x02': return bz2.BZ2Decompressor().decompress(ins[0], size)
    if i == b'\x03\x03\x01\x1b': return bcj2(*ins, size)
    if i == b'\x06\xf1\x07\x01':
        if pwd is None: raise Locked('needs a password')
        if len(ins[0]) > MAX_AES: raise ValueError('encrypted and too large to decrypt here')
        a, b = p[0], p[1] if len(p) > 1 else 0; ns, nv = (a >> 7) + (b >> 4), (a >> 6 & 1) + (b & 15); salt, iv = p[2:2 + ns], p[2 + ns:2 + ns + nv]
        return aes.cbc_decrypt(_key(pwd, salt, a & 63), iv.ljust(16, b'\0'), ins[0])[:size]
    if i == b'\x03\x04\x01': return ppmd.unpack7(ins[0], p, size)
    if i == b'\x04\x01\x09': return deflate64.inflate(ins[0], size)
    raise ValueError(f'compression {i.hex()} is not supported')

_keys: dict = {}
def _key(pwd: str, salt: bytes, power: int) -> bytes:
    if power > 22: raise ValueError('unusual encryption')
    if (pwd, salt, power) not in _keys:
        b, h = salt + pwd.encode('utf-16le'), hashlib.sha256()
        for k in range(0, 1 << power, 4096): h.update(b''.join(b + n.to_bytes(8, 'little') for n in range(k, min(k + 4096, 1 << power))))
        _keys[pwd, salt, power] = h.digest()
    return _keys[pwd, salt, power]

def bcj2(main: bytes, call: bytes, jump: bytes, rc: bytes, size: int) -> bytes:
    """Branch converter with four streams: calls and jumps are kept apart, a range coder says which ones were converted."""
    if size > MAX_BCJ2: raise ValueError('larger than the limit')
    probs, rng, code, rp = [1024] * 258, 0xFFFFFFFF, int.from_bytes(rc[1:5], 'big'), 5
    out, mp, cp, jp, prev = bytearray(), 0, 0, 0, 0; find = re.compile(rb'[\xe8\xe9]|\x0f[\x80-\x8f]').search
    while len(out) < size:
        m = find(main, mp - 1 if prev == 0x0F and mp and 0x80 <= main[mp] < 0x90 else mp) if mp < len(main) else None
        e = m.end() if m else len(main); take = main[mp:min(e, mp + size - len(out))]; out += take; mp += len(take)
        if not m or len(out) >= size: break
        b = out[-1]; before = out[-2] if len(out) > 1 else 0; prev = b
        k = before if b == 0xE8 else 256 if b == 0xE9 else 257
        bound = (rng >> 11) * probs[k]
        if code < bound: rng = bound; probs[k] += 2048 - probs[k] >> 5; bit = 0
        else: rng -= bound; code -= bound; probs[k] -= probs[k] >> 5; bit = 1
        if rng < 1 << 24: rng = rng << 8 & 0xFFFFFFFF; code = (code << 8 | (rc[rp] if rp < len(rc) else 0)) & 0xFFFFFFFF; rp += 1
        if bit:
            if b == 0xE8: v = int.from_bytes(call[cp:cp + 4], 'big'); cp += 4
            else: v = int.from_bytes(jump[jp:jp + 4], 'big'); jp += 4
            v = v - (len(out) + 4) & 0xFFFFFFFF; out += v.to_bytes(4, 'little')[:size - len(out)]; prev = out[-1]
    if len(out) != size: raise ValueError('cut short')
    return bytes(out)

def _plausible(raw: bytes, st: dict, pwd: str) -> bool:
    """Quick password test on the first 64 KB of an encrypted stream; False only when the password is certainly wrong."""
    o = 32 + st['pos']; k = 0
    for f in st['folders']:
        c = next((c for c in f['coders'] if c['id'] == b'\x06\xf1\x07\x01'), None)
        if c and c['ins'][0] in f['packed']:
            j = k + f['packed'].index(c['ins'][0]); at = o + sum(st['packs'][:j]); head = _code(c, [raw[at:at + min(st['packs'][j], 65536)]], 65536, pwd)
            n = next((n for n in f['coders'] if f['binds'].get(n['ins'][0]) == c['outs'][0] and n['id'] in (b'\x21', b'\x03\x01\x01')), None)
            if n is None: return True
            try: _code(n, [head], max(f['sizes']), pwd)
            except lzma.LZMAError: return False
            except ValueError: pass                         # only the start was given
            return True
        k += len(f['packed'])
    return True

def _unpack(raw: bytes, st: dict, k: int, pwd: str | None, limit: int) -> bytes:
    """Content of folder k."""
    f = st['folders'][k]
    if max(f['sizes'], default=0) > limit: raise ValueError('larger than the limit')
    first = sum(len(g['packed']) for g in st['folders'][:k]); o = 32 + st['pos'] + sum(st['packs'][:first]); src = {}
    for i, n in zip(f['packed'], st['packs'][first:first + len(f['packed'])]): src[i] = raw[o:o + n]; o += n
    def out(j, depth=0):
        c = next((c for c in f['coders'] if j in c['outs']), None)
        if depth > 8 or not c or any(i not in src and i not in f['binds'] for i in c['ins']): raise ValueError('damaged header')
        return _code(c, [src[i] if i in src else out(f['binds'][i], depth + 1) for i in c['ins']], f['sizes'][j], pwd)
    data = out(next(i for i in range(f['outs']) if i not in f['binds'].values()))
    if f['crc'] is not None and zlib.crc32(data) != f['crc']: raise Locked('wrong password') if any(c['id'] == b'\x06\xf1\x07\x01' for c in f['coders']) else ValueError('checksum is wrong')
    return data

def read(raw: bytes, limit: int, pwd: str | None = None) -> tuple[list[dict], list[str], bool]:
    """([{name, data, offset}], problems, needs a password). Raises Locked when even the names are encrypted, ValueError when damaged."""
    try:
        off, n, crc = struct.unpack_from('<QQI', raw, 12); h = raw[32 + off:32 + off + n]
        if not n: return [], [], False
        if len(h) != n or zlib.crc32(h) != crc: raise ValueError('header is damaged or cut off')
        for _ in range(4):
            r = _In(h); t = r.byte()
            if t == 1: break
            if t != 23: raise ValueError('damaged header')
            h = _unpack(raw, _streams(r), 0, pwd, 50_000_000)
        st, names, empty = dict(folders=[]), [], []
        while (t := r.byte()):
            if t == 2:
                while r.byte(): r.take(r.num())
            elif t in (3, 4): st = _streams(r)
            elif t == 5:
                nf = r.count(); empty = [False] * nf
                while (k := r.num()):
                    b = _In(r.take(r.num()))
                    if k == 14: empty = b.flags(nf)
                    elif k == 17 and not b.byte(): names = b.b[1:].decode('utf-16le', 'replace').split('\0')[:nf]
            else: raise ValueError('damaged header')
    except (struct.error, IndexError, StopIteration, lzma.LZMAError, zlib.error, OSError) as ex: raise ValueError(f'damaged archive ({ex or type(ex).__name__})') from None
    if pwd is not None and not _plausible(raw, st, pwd): raise Locked('wrong password')
    todo = iter(n for n, e in zip(names, empty) if not e); out, bad, locked, total = [], [], False, 0
    for k, f in enumerate(st['folders']):
        mine = [(next(todo, f'file{k}'), s, c) for s, c in f['files']]
        try: data = _unpack(raw, st, k, pwd, limit - total)
        except Locked: locked = True; continue
        except (ValueError, struct.error, IndexError, StopIteration, lzma.LZMAError, zlib.error, OSError, TypeError) as ex: bad.append(f'{len(mine)} files, first {mine[0][0]!r}: {ex or "damaged"}' if mine else str(ex)); continue
        total += len(data); at = 0; off = 32 + st['pos'] + sum(st['packs'][:sum(len(g['packed']) for g in st['folders'][:k])])
        for name, s, c in mine:
            d = data[at:at + s]; at += s
            if c is not None and zlib.crc32(d) != c: locked |= any(x['id'] == b'\x06\xf1\x07\x01' for x in f['coders']); bad.append(f'{name!r}: checksum is wrong'); continue
            out.append(dict(name=name, data=d, offset=off))
    return out, bad, locked
