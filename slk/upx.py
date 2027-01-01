"""Module 7: undo UPX. The file is unpacked by reading UPX's own description of it; nothing in it is executed, which is why other packers, whose
unpacking code would have to run, are only reported.

UPX stores the first sections as one compressed block (NRV2B/2D/2E or LZMA) and keeps the original headers, imports and relocations inside it. Both checksums
of the block (Adler-32, packed and unpacked) are verified. Files whose UPX marks were altered on purpose are reported as not unpacked."""
from __future__ import annotations
import lzma, struct, zlib

MAX_OUT = 200_000_000


def _nrv(src: bytes, size: int, kind: str, width: int) -> bytes:
    """UCL NRV2B / 2D / 2E; the control bits come in units of `width` bytes, little-endian."""
    out, p, buf, left, last, n = bytearray(), 0, 0, 0, 1, len(src)
    def bit():
        nonlocal p, buf, left
        if not left:
            if p + width > n: raise ValueError('compressed data is cut short')
            buf = int.from_bytes(src[p:p + width], 'little'); p += width; left = 8 * width
        left -= 1; return buf >> left & 1
    while True:
        while bit():
            if p >= n or len(out) >= size: raise ValueError('compressed data is damaged')
            out.append(src[p]); p += 1
        off = 1
        while True:
            off = off * 2 + bit()
            if bit(): break
            if kind != 'b': off = (off - 1) * 2 + bit()
            if off > 1 << 26: raise ValueError('compressed data is damaged')
        ln = 0
        if off == 2: off = last; ln = bit() if kind != 'b' else 0
        else:
            if p >= n: raise ValueError('compressed data is cut short')
            off = (off - 3) * 256 + src[p]; p += 1
            if off == 0xFFFFFFFF: break
            if kind != 'b': ln = ~off & 1; off >>= 1
            off += 1; last = off
        if kind == 'b': ln = bit()
        if kind == 'e':
            if ln: ln = 1 + bit()
            elif bit(): ln = 3 + bit()
            else:
                ln = 1
                while True:
                    ln = ln * 2 + bit()
                    if bit(): break
                    if ln > size: raise ValueError('compressed data is damaged')
                ln += 3
        else:
            ln = ln * 2 + bit()
            if not ln:
                ln = 1
                while True:
                    ln = ln * 2 + bit()
                    if bit(): break
                    if ln > size: raise ValueError('compressed data is damaged')
                ln += 2
        ln += 1 + (off > (0xD00 if kind == 'b' else 0x500))
        if off > len(out) or len(out) + ln > size: raise ValueError('compressed data is damaged')
        if off >= ln: k = len(out) - off; out += out[k:k + ln]
        else: out += (out[-off:] * (ln // off + 1))[:ln]
    return bytes(out)

_METHODS = {2: ('b', 4), 3: ('b', 1), 4: ('b', 2), 5: ('d', 4), 6: ('d', 1), 7: ('d', 2), 8: ('e', 4), 9: ('e', 1), 10: ('e', 2)}

def _expand(src: bytes, size: int, method: int) -> bytes:
    if method in _METHODS: out = _nrv(src, size, *_METHODS[method])
    elif method == 14:
        lc, lp, pb = src[1] & 15, src[1] >> 4, src[0] & 7
        if src[0] >> 3 != lc + lp or lc + lp > 4: raise ValueError('unusual LZMA settings')
        try: out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_LZMA1, lc=lc, lp=lp, pb=pb, dict_size=max(4096, size))]).decompress(src[2:], size)
        except lzma.LZMAError: raise ValueError('compressed data is damaged') from None
    elif method == 15:
        try: out = zlib.decompressobj(-15).decompress(src, size)
        except zlib.error: raise ValueError('compressed data is damaged') from None
    else: raise ValueError(f'compression method {method} is not known')
    if len(out) != size: raise ValueError('compressed data is cut short')
    return out

def header(raw: bytes, second: int) -> int | None:
    """File offset of UPX's description, recognised by the checksum of the packed block, so that a changed 'UPX!' mark does not matter.
    second: file offset where the second section starts; the description ends there."""
    places = [second - 32]; i = raw.find(b'UPX!', 0, 8192)
    while i >= 0: places.append(i); i = raw.find(b'UPX!', i + 4, 8192)
    for i in places:
        if i < 64 or i + 32 > len(raw): continue
        fmt, method, packed, size = raw[i + 5], raw[i + 6], *struct.unpack_from('<I', raw, i + 20), *struct.unpack_from('<I', raw, i + 16)
        if fmt in (9, 36) and (method in _METHODS or method in (14, 15)) and 0 < packed <= len(raw) - i - 32 and packed < size <= MAX_OUT and zlib.adler32(raw[i + 32:i + 32 + packed]) == struct.unpack_from('<I', raw, i + 12)[0]: return i
    return None

def _branches(b: bytearray, kind: int, mark: int, add: int) -> None:
    """Turn absolute branch targets back into distances, in place. kind: UPX filter number."""
    if kind not in (0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x24, 0x25, 0x26, 0x36, 0x46, 0x49): raise ValueError(f'filter {kind:#x} is not known')
    ops = {1: b'\xe8', 2: b'\xe9', 0: b'\xe8\xe9'}[kind % 16 % 3] if kind < 0x30 else b'\xe8\xe9'; i, end, last = 0, len(b) - 5, 0
    while i < end:
        c = b[i]
        if c in ops or kind == 0x49 and i and last != i and b[i - 1] == 0x0F and 0x80 <= c <= 0x8F:
            if kind < 0x20: v = int.from_bytes(b[i + 1:i + 5], 'little' if kind < 0x14 else 'big') - i - 1 - add
            elif b[i + 1] == mark: v = int.from_bytes(b[i + 2:i + 5], 'big') - i - 1 - add
            else: i += 1; continue
            b[i + 1:i + 5] = (v & 0xFFFFFFFF).to_bytes(4, 'little'); i += 4; last = i + 1
        i += 1

def _imports(o: bytearray, p: int, names: int, rva0: int, directory: int, img: bytes, packed_dir: int, wide: int) -> None:
    """Rebuild the import directory (RVA `directory`) and its tables inside o, whose first byte is RVA rva0. p: offset of UPX's list."""
    order, flag = [], 1 << 8 * wide - 1
    text = lambda b, a: bytes(b[a:b.index(0, a)]) + b'\0'
    while (at := struct.unpack_from('<I', o, p)[0]):
        dll, iat, items = text(img, packed_dir + at), struct.unpack_from('<I', o, p + 4)[0], []; p += 8
        while o[p]:
            if o[p] == 1: n = text(o, p + 1); items.append(n); p += 1 + len(n)
            elif o[p] == 0xFF: items.append(flag | struct.unpack_from('<H', o, p + 1)[0]); p += 3
            else: items.append(int.from_bytes(img[packed_dir + (a := struct.unpack_from('<I', o, p + 1)[0]):packed_dir + a + wide], 'little')); p += 5
        p += 1; order.append((dll, iat, items))
        if len(order) > 4096: raise ValueError('import list is damaged')
    def put(a, b):
        if a < 0 or a + len(b) > len(o): raise ValueError('import list is damaged')
        o[a:a + len(b)] = b
    d, n = directory - rva0, names - rva0; base = n2 = n + (sum(len(x[0]) for x in order) + 1 & ~1)
    for dll, iat, items in order:
        if names: put(n, dll); put(d + 12, struct.pack('<I', n + rva0)); n += len(dll)
        else: put(struct.unpack_from('<I', o, d + 12)[0] - rva0, dll)
        put(d + 16, struct.pack('<I', iat + rva0)); d += 20
        for i in items + [0]:
            if isinstance(i, bytes):
                if names:
                    if n2 - base & 1: n2 -= 1
                    put(n2 + 2, i); put(iat, (n2 + rva0).to_bytes(wide, 'little')); n2 += 2 + len(i)
                else: put(int.from_bytes(o[iat:iat + wide], 'little') - rva0 + 2, i)
            else: put(iat, i.to_bytes(wide, 'little'))
            iat += wide

def _relocs(o: bytearray, p: int, big: int, rva0: int, base: int, wide: int) -> bytes:
    """Put absolute addresses back (UPX keeps them relative and byte-swapped); returns the relocation table."""
    at, spots = -4, []
    while (c := o[p]):
        p += 1
        if c < 0xF0: at += c
        else:
            d = (c & 15) << 16 | o[p] | o[p + 1] << 8; p += 2
            if not d: d, = struct.unpack_from('<I', o, p); p += 4
            at += d
        if at < 0 or at + wide > len(o): raise ValueError('relocation list is damaged')
        v = int.from_bytes(o[at:at + wide], 'big') + base + rva0; o[at:at + wide] = (v & (1 << 8 * wide) - 1).to_bytes(wide, 'little'); spots.append((at + rva0, 3 if wide == 4 else 10))
    p += 1
    for k in ((2 if big & 4 else 1), 1) if big & 6 == 6 else ((2 if big & 4 else 1),) if big & 6 else ():
        while (v := struct.unpack_from('<I', o, p)[0]): spots.append((v + rva0, k)); p += 4
        p += 4
    pages: dict[int, list] = {}
    for a, k in sorted(spots): pages.setdefault(a & ~0xFFF, []).append(k << 12 | a & 0xFFF)
    out = b''.join(struct.pack(f'<II{len(v) + (len(v) & 1)}H', a, 8 + 2 * (len(v) + (len(v) & 1)), *v, *[0] * (len(v) & 1)) for a, v in pages.items())
    return out

def _resources(o: bytearray, rva0: int, root: int, img: bytes, old: int, icons: int) -> None:
    """UPX leaves icons and version text unpacked and moves the directory (RVA old in img) with them; put both back at RVA root."""
    end, todo, seen = 0, [(0, 0, 0)], set()
    tree = bytearray(img[old:old + 0x100000])
    while todo:
        a, depth, kind = todo.pop()
        if a in seen or depth > 3 or len(seen) > 20000: raise ValueError('resource directory is damaged')
        seen.add(a); n = sum(struct.unpack_from('<HH', tree, a + 12)); end = max(end, a + 16 + 8 * n)
        for k in range(n):
            name, to = struct.unpack_from('<II', tree, a + 16 + 8 * k); t = name if not depth else kind
            if name >> 31: s = name & 0x7FFFFFFF; end = max(end, s + 2 + 2 * struct.unpack_from('<H', tree, s)[0])
            if to >> 31: todo.append((to & 0x7FFFFFFF, depth + 1, t)); continue
            rva, size = struct.unpack_from('<II', tree, to); end = max(end, to + 16)
            if rva > root and rva >= old:
                home, = struct.unpack_from('<I', img, rva - 4); struct.pack_into('<I', tree, to, home); home -= rva0
                if home < 0 or home + size > len(o): raise ValueError('resource directory is damaged')
                o[home:home + size] = img[rva:rva + size]
                if t == 14 and icons: struct.pack_into('<H', o, home + 4, icons); icons = 0
    if root - rva0 + end > len(o): raise ValueError('resource directory is damaged')
    o[root - rva0:root - rva0 + end] = tree[:end]

def unpack(raw: bytes, img: bytes, second: int, end: int) -> tuple[bytes, list[str]] | None:
    """(the original program, parts that could not be restored), or None when the file is not packed with UPX. Raises ValueError when it is but cannot
    be unpacked. img: the packed file as laid out in memory; second: file offset of its second section; end: file offset where its sections end."""
    i = header(raw, second)
    if i is None: return None
    method, (ua, _, size, packed, fsize), kind, mark = raw[i + 6], struct.unpack_from('<5I', raw, i + 8), raw[i + 28], raw[i + 29]
    try:
        o = bytearray(_expand(raw[i + 32:i + 32 + packed], size, method))
        if zlib.adler32(o) != ua: raise ValueError('checksum is wrong')
        lf, = struct.unpack_from('<I', raw, 60); p, = struct.unpack_from('<I', o, size - 4); wide = 8 if raw[i + 5] == 36 else 4; hl = 0x108 if wide == 8 else 0xF8
        h = bytearray(o[p:p + hl]); ns, = struct.unpack_from('<H', h, 6)
        if h[:4] != b'PE\0\0' or not 0 < ns <= 96: raise ValueError('original header is missing')
        secs = [struct.unpack_from('<8sIIII', o, p + hl + 40 * k) for k in range(ns)]; table = o[p + hl:p + hl + 40 * ns]; p += hl + 40 * ns; rva0 = secs[0][2]
        code_size, = struct.unpack_from('<I', h, 28); code, = struct.unpack_from('<I', h, 44); base = struct.unpack_from('<Q' if wide == 8 else '<I', h, 48 if wide == 8 else 52)[0]; dirs = hl - 128
        new = lambda k: struct.unpack_from('<II', h, dirs + 8 * k); old = lambda k: struct.unpack_from('<II', raw, lf + dirs + 8 * k)
        if kind: a = code - rva0; part = o[a:a + code_size]; _branches(part, kind, mark, a); o[a:a + code_size] = part
    except (struct.error, IndexError) as ex: raise ValueError(f'damaged ({ex})') from None
    bad, spoiled = [], False
    def step(what, go):
        nonlocal spoiled
        try: go()
        except (ValueError, struct.error, IndexError, OverflowError) as ex: bad.append(f'{what} ({ex})'); spoiled = True
    x = bytearray(o)                                                                                           # the lists lie behind the sections, which are filled meanwhile
    if new(1)[0]: step('import table', lambda: _imports(o, struct.unpack_from('<I', x, p)[0], struct.unpack_from('<I', x, p + 4)[0], rva0, new(1)[0], img, old(1)[0], wide)); p += 8
    rel = new(5)
    if rel[0] and rel[1] and not struct.unpack_from('<H', h, 22)[0] & 1:
        if rel[1] == 8: o[rel[0] - rva0:rel[0] - rva0 + 8] = bytes((0, 0, 0, 0, 8, 0, 0, 0))
        else:
            def go():
                t = _relocs(o, struct.unpack_from('<I', x, p)[0], x[p + 4], rva0, base, wide); a = rel[0] - rva0
                if a < 0 or a + len(t) > len(o): raise ValueError('does not fit')
                o[a:a + len(t)] = t
            step('relocations', go); p += 5
    if new(0)[1] and new(0)[0] != old(0)[0]:
        def go():
            a, n = old(0); d = bytearray(img[a:a + n]); shift = new(0)[0] - a; f, nn = struct.unpack_from('<II', d, 20)
            for k in (12, 28, 32, 36): struct.pack_into('<I', d, k, struct.unpack_from('<I', d, k)[0] + shift)
            tf, tn = struct.unpack_from('<II', img, a + 28)
            for t, c, always in ((tf, f, False), (tn, nn, True)):
                for k in range(c):
                    v, = struct.unpack_from('<I', d, t - a + 4 * k)
                    if always or a <= v < a + n: struct.pack_into('<I', d, t - a + 4 * k, v + shift)
            s = new(0)[0] - rva0
            if s < 0 or s + n > len(o): raise ValueError('does not fit')
            o[s:s + n] = d
        step('export table', go)
    if new(2)[0]: step('resources', lambda: _resources(o, rva0, new(2)[0], img, old(2)[0], struct.unpack_from('<H', x, p)[0]))
    out = bytearray(raw[:lf] + h + table)
    for _, vs, va, rs, rp in secs:
        if not rp: continue
        if rp + rs > MAX_OUT: raise ValueError('original header is damaged')
        out += bytes(max(0, rp + rs - len(out))); d = o[va - rva0:va - rva0 + rs]; out[rp:rp + len(d)] = d
    return bytes(out) + raw[end:], bad
