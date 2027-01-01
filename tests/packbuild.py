"""Small writers for the archive formats slk reads. Contents are invented and harmless. bsdtar reads the plain ones, which was checked by hand."""
import hashlib, hmac, lzma, struct, zlib
from slk import aes, cab as _cab, rar as _rar

crc = lambda b: struct.pack('<I', zlib.crc32(b))
pad = lambda b: b.ljust(-(-len(b) // 16) * 16, b'\0')


def cbc(key, iv, data):
    out = b''
    for i in range(0, len(data), 16): iv = aes.ecb_encrypt(key, bytes(a ^ b for a, b in zip(iv, data[i:i + 16]))); out += iv
    return out


class Bits:
    """Writes bits, highest first."""
    def __init__(self): self.v = self.n = 0
    def put(self, v, n): self.v = self.v << n | v; self.n += n; return self
    def bytes(self): p = -self.n % 8; return (self.v << p).to_bytes((self.n + p) // 8, 'big')


# --- 7-Zip ---
def num(v):
    for i in range(9):
        if v < 1 << 7 * (i + 1) or i == 8: return bytes([0xFF00 >> i & 0xFF | (v >> 8 * i if i < 8 else 0)]) + (v & (1 << 8 * i) - 1).to_bytes(i, 'little')

LZMA1 = dict(id=lzma.FILTER_LZMA1, lc=3, lp=0, pb=2, dict_size=1 << 16)
squash = lambda d: lzma.compress(d, lzma.FORMAT_RAW, filters=[LZMA1])
LZ = lambda d: dict(id=b'\x03\x01\x01', props=b'\x5d' + struct.pack('<I', 1 << 16), size=len(d))


def sevenz(files, coders=None, packs=None, binds=(), packed=(), hide=None):
    """files: {name: data}, in one folder. coders/packs describe other methods; hide: password that encrypts the content and the header."""
    body = b''.join(files.values()); sz = len(body)
    if coders is None: coders, packs = [LZ(body)], [squash(body)]
    def enc(pack, cod):
        iv, salt = b'I' * 16, b'salt'; h = hashlib.sha256(b''.join(salt + hide.encode('utf-16le') + i.to_bytes(8, 'little') for i in range(1 << 6))).digest()
        return cbc(h, iv, pad(pack)), [cod, dict(id=b'\x06\xf1\x07\x01', props=bytes([0x80 | 0x40 | 6, 2 << 4 | 15]) + salt[:3] + iv, size=len(pack))]
    if hide: salt3 = b'sal'; iv = b'I' * 16
    def info(pos, packs, coders, binds, packed, c, subs=b''):
        out = b'\x06' + num(pos) + num(len(packs)) + b'\x09' + b''.join(num(len(p)) for p in packs) + b'\0\x07\x0b\x01\0' + num(len(coders))
        for k in coders:
            ni = k.get('ins', 1); out += bytes([len(k['id']) | (16 if ni > 1 else 0) | (32 if k.get('props') else 0)]) + k['id'] + (num(ni) + num(1) if ni > 1 else b'') + (num(len(k['props'])) + k['props'] if k.get('props') else b'')
        out += b''.join(num(a) + num(b) for a, b in binds) + b''.join(map(num, packed)) + b'\x0c' + b''.join(num(k['size']) for k in coders) + b'\x0a\x01' + crc(c) + b'\0' + subs
        return out + b'\0'
    def lock(pack, cod):
        key = hashlib.sha256(b''.join(salt3 + hide.encode('utf-16le') + i.to_bytes(8, 'little') for i in range(1 << 6))).digest()
        return cbc(key, iv, pad(pack)), [cod, dict(id=b'\x06\xf1\x07\x01', props=bytes([0x80 | 0x40 | 6, 2 << 4 | 15]) + salt3 + iv, size=len(pack))], [(0, 1)]
    if hide: p, coders, binds = lock(packs[0], coders[0]); packs = [p]
    d = list(files.values()); subs = b'\x08\x0d' + num(len(d)) + (b'\x09' + b''.join(num(len(x)) for x in d[:-1]) if len(d) > 1 else b'') + (b'\x0a\x01' + b''.join(map(crc, d)) if len(d) > 1 else b'') + b'\0'
    names = b'\0' + b''.join(n.encode('utf-16le') + b'\0\0' for n in files)
    head = b'\x01\x04' + info(0, packs, coders, binds, packed, body, subs) + b'\x05' + num(len(d)) + b'\x11' + num(len(names)) + names + b'\0\0'; blob = b''.join(packs)
    if hide: p, hc, hb = lock(squash(head), LZ(head)); head = b'\x17' + info(len(blob), [p], hc, hb, (), head); blob += p
    tail = struct.pack('<QQ', len(blob), len(head)) + crc(head); return b"7z\xbc\xaf'\x1c\0\x04" + crc(tail) + tail + blob + head


def bcj2(data):
    """(main, call, jump, range coder) streams; every branch whose target lies inside the data is converted."""
    main, call, jump, bits, i = bytearray(), b'', b'', [], 0; prev = 0
    while i < len(data):
        c = data[i]; main.append(c); i += 1; last, prev = prev, c
        if not (c in (0xE8, 0xE9) or last == 0x0F and c & 0xF0 == 0x80): continue
        k = last if c == 0xE8 else 256 if c == 0xE9 else 257; v = i + 4 + int.from_bytes(data[i:i + 4], 'little') & 0xFFFFFFFF if i + 4 <= len(data) else 1 << 32
        hit = v < len(data); bits.append((k, hit))
        if hit:
            if c == 0xE8: call += v.to_bytes(4, 'big')
            else: jump += v.to_bytes(4, 'big')
            prev = data[i + 3]; i += 4
    low, rng, p, out, n = 0, 0xFFFFFFFF, [1024] * 258, 0, 0                   # range coder on a big integer: carries come free
    for k, hit in bits:
        b = (rng >> 11) * p[k]
        if hit: low += b; rng -= b; p[k] -= p[k] >> 5
        else: rng = b; p[k] += 2048 - p[k] >> 5
        if rng < 1 << 24: rng <<= 8; low <<= 8; n += 1
    return bytes(main), call, jump, low.to_bytes(n + 5, 'big') + bytes(4)


# --- codes: every table is complete (no unused bit patterns), because other readers insist on that ---
def even(n):
    """Code lengths for n symbols that fill the code space: the first ones are one bit shorter."""
    w = (n - 1).bit_length(); k = (1 << w) - n; return [w - 1] * k + [w] * (n - k)

def canon(ls):
    """[(code, length)] in the usual order."""
    out, c = [None] * len(ls), 0
    for l in range(1, max(ls) + 1):
        for i, x in enumerate(ls):
            if x == l: out[i] = (c, l); c += 1
        c <<= 1
    return out


# --- cabinets ---
def cab(files, kind=1):
    """kind 0 stored, 1 MSZIP, 0x1003 LZX (64 KB window, coded with plain 9-bit codes)."""
    body = b''.join(files.values()); ch = [body[i:i + 32768] for i in range(0, len(body), 32768)]; prev, packs = b'', []
    if kind == 1:
        for c in ch: z = zlib.compressobj(9, zlib.DEFLATED, -15, 9, 0, prev) if prev else zlib.compressobj(9, zlib.DEFLATED, -15); packs.append(b'CK' + z.compress(c) + z.flush()); prev = c
    elif kind & 15 == 3: packs = [lzx(body)]; assert len(ch) == 1
    else: packs = ch
    d = b''
    for p, c in zip(packs, ch): h = struct.pack('<HH', len(p), len(c)); d += struct.pack('<I', _cab._sum(h, _cab._sum(p))) + h + p
    ent, at = b'', 0
    for n, v in files.items(): ent += struct.pack('<IIHHHH', len(v), at, 0, 0, 0, 0x20) + n.encode() + b'\0'; at += len(v)
    start = 36 + 8 + len(ent); return b'MSCF' + struct.pack('<5I', 0, start + len(d), 0, 44, 0) + struct.pack('<BBHHHHH', 3, 1, 1, len(files), 0, 1, 0) + struct.pack('<IHH', start, len(ch), kind) + ent + d


def lzx(body, size=12_000_000):
    """One verbatim block: literals, plus a copy whenever the last 8 bytes repeat 8 bytes back. The call translation is on unless size is 0."""
    from slk.cab import _BASE, _EXTRA
    data = bytearray(body)
    i = data.find(b'\xe8') if size else -1
    while 0 <= i < len(data) - 10:
        a, = struct.unpack_from('<i', data, i + 1)
        if -i <= a < size - i: struct.pack_into('<i', data, i + 1, a + i)
        elif size - i <= a < size: struct.pack_into('<i', data, i + 1, a - size)
        i = data.find(b'\xe8', i + 5)
    w = Bits().put(1, 1).put(size >> 16, 16).put(size & 0xFFFF, 16) if size else Bits().put(0, 1)
    w.put(1, 3).put(len(data), 24); nmain = 256 + 32 * 8
    main = canon([9] * nmain)
    for ls in ([9] * 256, [9] * (nmain - 256), even(249)):                     # lengths, each coded as 17 - length (the previous length is 0)
        small = [1 if s in (17 - ls[0], 17 - ls[-1] if ls[0] != ls[-1] else 0) else 0 for s in range(20)]; c = canon(small)
        for x in small: w.put(x, 4)
        for x in ls: w.put(*c[17 - x])
    i = 0
    while i < len(data):
        if i >= 8 and data[i:i + 8] == data[i - 8:i] and i + 8 <= len(data):
            f = 8 + 2; s = next(k for k in range(3, 32) if _BASE[k] <= f < _BASE[k + 1]); w.put(*main[256 + s * 8 + 6]).put(f - _BASE[s], _EXTRA[s]); i += 8
        else: w.put(*main[data[i]]); i += 1
    b = w.bytes(); b += b'\0' * (len(b) % 2); return bytes(x for k in range(0, len(b), 2) for x in (b[k + 1], b[k]))


# --- compiled help ---
def chm(files, stored=()):
    """One LZX frame per reset interval. stored: names kept in the uncompressed section."""
    def enc(v):
        out = [v & 127]
        while v := v >> 7: out.append(v & 127 | 128)
        return bytes(out[::-1])
    body = b''.join(d for n, d in files.items() if n not in stored); parts = [lzx(body[i:i + 32768], 0) for i in range(0, len(body), 32768)]; content = b''.join(parts); starts = [sum(map(len, parts[:i])) for i in range(len(parts))]
    reset = struct.pack('<4I3Q', 2, len(parts), 8, 40, len(body), len(content), 32768) + struct.pack(f'<{len(parts)}Q', *starts); S = '::DataSpace/Storage/MSCompressed/'
    plain = {**{n: files[n] for n in stored}, S + 'ControlData': struct.pack('<I4s6I', 6, b'LZXC', 2, 1, 2, 1, 0, 0)[:28], S + 'Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable': reset, S + 'Content': content}
    ents, at = [('/', 0, 0, 0)], 0
    for n, d in plain.items(): ents.append((n, 0, at, len(d))); at += len(d)
    at = 0
    for n, d in files.items():
        if n not in stored: ents.append((n, 1, at, len(d))); at += len(d)
    chunks, cur, num = [], b'', 0
    for n, s, o, k in sorted(ents, key=lambda e: e[0].lower()):
        e = enc(len(n.encode())) + n.encode() + enc(s) + enc(o) + enc(k)
        if len(cur) + len(e) > 4096 - 20 - 8: chunks.append((cur, num)); cur, num = b'', 0
        cur += e; num += 1
    chunks.append((cur, num)); N = len(chunks); none = 0xFFFFFFFF
    d = b''.join(b'PMGL' + struct.pack('<4I', 4096 - 20 - len(c), 0, i - 1 if i else none, i + 1 if i + 1 < N else none) + c.ljust(4096 - 22, b'\0') + struct.pack('<H', k) for i, (c, k) in enumerate(chunks)); depth, root = 1, none
    if N > 1:                                                     # an index chunk, needed by other readers only
        ix = b''.join(c[:1 + c[0]] + enc(i) for i, (c, _) in enumerate(chunks)); d += b'PMGI' + struct.pack('<I', 4096 - 8 - len(ix)) + ix.ljust(4096 - 10, b'\0') + struct.pack('<H', N); depth, root = 2, N
    guid = bytes.fromhex('6a92025d2e21d0119df900a0c922e6ec'); itsp = b'ITSP' + struct.pack('<12I', 1, 84, 10, 4096, 2, depth, root, 0, N - 1, none, len(d) // 4096, 0x409) + guid + struct.pack('<4I', 84, none, none, none); dirs = itsp + d
    head = 0x60; base = head + 24 + len(dirs); blob = b''.join(plain.values())
    return b'ITSF' + struct.pack('<5I', 3, head, 1, 0x12345678, 0x409) + bytes.fromhex('10fd017caa7bd0119e0c00a0c922e6ec') + bytes.fromhex('11fd017caa7bd0119e0c00a0c922e6ec') + struct.pack('<5Q', head, 24, head + 24, len(dirs), base) + struct.pack('<IIQII', 0x1FE, 0, base + len(blob), 0, 0) + dirs + blob


def encode(text):
    """What the Script Encoder writes."""
    import base64
    from slk.encoded import ESCAPES, OUT, PICK
    esc = {v: '@' + k for k, v in ESCAPES.items()}; num = lambda v: base64.b64encode(struct.pack('<I', v & 0xFFFFFFFF)).decode()
    s = ''.join(esc[c] if c in esc else chr(OUT[(0 if c == '\t' else ord(c) - 31) * 3 + PICK[i & 63]]) if c == '\t' or 32 <= ord(c) < 128 else c for i, c in enumerate(text))
    return '#@~^' + num(len(s)) + s + num(sum(map(ord, text))) + '^#~@'


# --- RAR ---
def _code(w, *sizes):
    """Announce one complete code per size; returns their codes."""
    small = even(20); c = canon(small); out = []
    for x in small: w.put(x, 4)
    for n in sizes:
        ls = even(n); out.append(canon(ls))
        for l in ls: w.put(*c[l])
    return out


def _runs(data):
    """('lit', byte) and ('copy', distance 8, length 8)."""
    i = 0
    while i < len(data):
        if i >= 8 and data[i:i + 8] == data[i - 8:i] and i + 8 <= len(data): yield 'copy', 0; i += 8
        else: yield 'lit', data[i]; i += 1


def rar5(files, method=3, pwd=None, hide=False, calls=False):
    """files: {name: data}. hide also encrypts the names."""
    v = lambda n: b''.join(bytes([n >> 7 * i & 127 | (128 if n >> 7 * (i + 1) else 0)]) for i in range(max(1, -(-n.bit_length() // 7))))
    salt, iv, out = b'S' * 16, b'V' * 16, b'Rar!\x1a\x07\x01\0'; k = hk = ck = None
    if pwd: k, hk, c = (hashlib.pbkdf2_hmac('sha256', pwd.encode(), salt, 16 + x) for x in (0, 16, 32)); ck = bytes(c[j] ^ c[j + 8] ^ c[j + 16] ^ c[j + 24] for j in range(8)); ck += hashlib.sha256(ck).digest()[:4]
    def head(body, plain=False):
        h = v(len(body)) + body; h = crc(h) + h; return h if plain or not hide else iv + cbc(k, iv, pad(h))
    if hide: out += head(b'\x04\0\0\x01\x04' + salt + ck, True)
    out += head(b'\x01\0\0')
    for name, d in files.items():
        raw = d if not calls else bytearray(d)
        if calls:
            i = 0
            while i < len(raw) - 4:
                i += 1
                if raw[i - 1] == 0xE8:
                    a = int.from_bytes(raw[i:i + 4], 'little'); t = a + i & 0xFFFFFFFF
                    if t < 0x1000000: raw[i:i + 4] = t.to_bytes(4, 'little')
                    i += 4
        p = bytes(raw)
        if method:
            w = Bits(); lit, dis, _, _ = _code(w, 306, 64, 16, 44)
            if calls: w.put(*lit[256]).put(0, 2).put(0, 8).put(3, 2); [w.put(x, 8) for x in struct.pack('<I', len(p))]; w.put(1, 3)
            for kind, b in _runs(p):
                if kind == 'lit': w.put(*lit[b])
                else: w.put(*lit[262 + 6]).put(*dis[5]).put(1, 1)
            b = w.bytes(); fl = 0xC0 | (w.n - 1) % 8 | 0x10; n = len(b).to_bytes(3, 'little'); p = bytes([fl, 0x5A ^ fl ^ n[0] ^ n[1] ^ n[2]]) + n + b
        x, sum_ = b'', crc(d)
        if pwd:
            p = cbc(k, iv, pad(p)); r = b'\x01\0\x03\x04' + salt + iv + ck; x = v(len(r)) + r; t = struct.unpack('<8I', hmac.new(hk, sum_, 'sha256').digest()); c = 0
            for y in t: c ^= y
            sum_ = struct.pack('<I', c)
        out += head(b'\x02' + v(2 | (1 if x else 0)) + (v(len(x)) if x else b'') + v(len(p)) + v(4) + v(len(d)) + v(0o100644) + sum_ + v(method << 7) + v(1) + v(len(name.encode())) + name.encode() + x) + p
    return out + head(b'\x05\0\0')


def rar4(files, method=3, pwd=None):
    """RAR 2.9 layout; the names stay readable."""
    out = b'Rar!\x1a\x07\0' + _h4(0x73, 0, bytes(6))
    for name, d in files.items():
        p, salt = d, b'SALTsalt'
        if method:
            w = Bits().put(0, 2); lit, dis, _, _ = _code(w, 299, 60, 17, 28)
            for kind, b in _runs(d):
                if kind == 'lit': w.put(*lit[b])
                else: w.put(*lit[271 + 5]).put(*dis[5]).put(1, 1)
            p = w.put(*lit[256]).put(0, 2).bytes()
        if pwd: key, iv = _rar._key4(pwd, salt); p = cbc(key, iv, pad(p))
        n = name.encode(); out += _h4(0x74, 0x8000 | (0x404 if pwd else 0), struct.pack('<IIBIIBBHI', len(p), len(d), 2, zlib.crc32(d), 0, 29, 0x30 + method, len(n), 0x20) + n + (salt if pwd else b'')) + p
    return out + _h4(0x7B, 0x4000, b'')

def _h4(t, fl, body): h = struct.pack('<BHH', t, fl, 7 + len(body)) + body; return struct.pack('<H', zlib.crc32(h) & 0xFFFF) + h


# --- Windows installer, OneNote ---
def msi(tables, streams=None):
    """Streams of an installer database, for docbuild.ole(). tables: {name: ([(column, 's' or 2)], rows)}; streams: {name: data}."""
    a = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._'
    def enc(s, table=False):
        out, i = '\u4840' if table else '', 0
        while i < len(s):
            if s[i] in a and i + 1 < len(s) and s[i + 1] in a: out += chr(0x3800 + a.index(s[i]) + (a.index(s[i + 1]) << 6)); i += 2
            else: out += chr(0x4800 + a.index(s[i])) if s[i] in a else s[i]; i += 1
        return out
    strs = ['']; ref = lambda s: strs.index(s) if s in strs else strs.append(s) or len(strs) - 1
    cell = lambda v, k: struct.pack('<H', ref(v) if k == 's' else v + 0x8000)
    pack = lambda cols, rows: b''.join(cell(r[i], k) for i, (_, k) in enumerate(cols) for r in rows)
    out = {enc(t, True): pack(c, rows) for t, (c, rows) in tables.items()}
    out[enc('_Columns', True)] = pack([('t', 's'), ('n', 2), ('name', 's'), ('type', 2)], [(t, i + 1, c, 0x0D48 if k == 's' else 0x0502) for t, (cs, _) in tables.items() for i, (c, k) in enumerate(cs)])
    data = [s.encode() for s in strs[1:]]; out[enc('_StringPool', True)] = struct.pack('<I', 1252) + b''.join(struct.pack('<HH', len(s), 1) if len(s) < 65536 else struct.pack('<HHI', 0, 1, len(s)) for s in data)
    out[enc('_StringData', True)] = b''.join(data); return out | {enc(n): d for n, d in (streams or {}).items()}


def one(files, names=()):
    """A OneNote section with attached files."""
    g = bytes.fromhex('e716e3bd65261145a4c48d4d0b7a9eac'); out = bytes.fromhex('e4525c7b8cd8a74daeb15378d02996d3') + bytes(1008)
    out += b''.join(n.encode('utf-16le') + bytes(6) for n in names)
    return out + b''.join(g + struct.pack('<Q', len(d)) + bytes(12) + d + b'\xaa' * 24 for d in files)


# --- UPX ---
def nrv(data, kind):
    """UCL NRV2B/2D/2E ('b', 'd', 'e') with 32-bit units: literals, and a copy whenever 8 bytes repeat 8 bytes back (every second time as 'same distance')."""
    out, at, left = bytearray(), 0, 0
    def bit(b):
        nonlocal at, left
        if not left: at = len(out); out.extend(bytes(4)); left = 32
        left -= 1; struct.pack_into('<I', out, at, struct.unpack_from('<I', out, at)[0] | b << left)
    def high(h):
        if kind == 'b':
            s = bin(h)[3:]
            for k, c in enumerate(s): bit(int(c)); bit(int(k == len(s) - 1))
        else: step(h); bit(1)
    def step(h):
        p, b = h >> 1, h & 1
        if p > 1: step((p >> 1) + 1); bit(0); bit(p & 1)
        bit(b)
    last, i = 1, 0
    while i < len(data):
        if i >= 8 and data[i:i + 8] == data[i - 8:i] and i + 8 <= len(data):
            bit(0)
            if last == 8: high(2); _ = kind != 'b' and bit(0)
            elif kind == 'b': high((8 - 1 >> 8) + 3); out.append(7)
            else: high(((7 << 1 | 1) >> 8) + 3); out.append(7 << 1 | 1)
            last = 8
            for b in {'b': (0, 0, 0, 0, 1, 1), 'd': (0, 0, 0, 1, 1), 'e': (0, 0, 0, 0, 1)}[kind]: bit(b)
            i += 8
        else: bit(1); out.append(data[i]); i += 1
    bit(0); high(0x1000002); out.append(255); return bytes(out)


def upx(imports, code, kind, method=2, mark=0x17, wide=8, pointers=(), name=b'UPX', res=b'icon data', export=True):
    """(packed file, the original). A two-section program is laid out here and packed the way UPX does it. imports: {dll: [name or ordinal]};
    pointers: code offsets that hold absolute addresses; kind: filter number or 0."""
    base, hl = (0x180000000, 0x108) if wide == 8 else (0x400000, 0xF8); enc = lambda v: (v & (1 << 8 * wide) - 1).to_bytes(wide, 'little'); align = lambda v, a: -(-v // a) * a
    text = bytearray(code); tsize = align(len(text), 0x200); text = text.ljust(0x1000, b'\0'); assert tsize <= 0x1000
    for p in pointers: text[p:p + wide] = enc(base + 0x2010)
    data = bytearray(0x1000); ndll = len(imports); d, names = 0, 0x400; strs = sum(len(n) + 1 for n in imports); low = names + align(strs, 2); iat = 0x200; listing = b''; dllpos = names; side = b''; imp0 = 0x40
    for dll, fs in imports.items():
        struct.pack_into('<5I', data, d, 0, 0, 0, 0x2000 + dllpos, 0x2000 + iat); data[dllpos:dllpos + len(dll)] = dll.encode(); dllpos += len(dll) + 1; d += 20
        listing += struct.pack('<II', imp0 + len(side), 0x1000 + iat); side += dll.encode() + b'\0'
        for f in fs:
            if isinstance(f, int): data[iat:iat + wide] = enc(1 << 8 * wide - 1 | f); listing += b'\xff' + struct.pack('<H', f)
            else:
                if low - names - align(strs, 2) & 1: low -= 1
                data[low + 2:low + 2 + len(f)] = f.encode(); data[iat:iat + wide] = enc(0x2000 + low); low += 3 + len(f); listing += b'\1' + f.encode() + b'\0'
            iat += wide
        iat += wide; listing += b'\0'
    listing += bytes(4)
    def exp(at): return struct.pack('<IIHHIIIIIII', 0, 0, 0, 0, at + 50, 1, 1, 1, at + 40, at + 44, at + 48) + struct.pack('<IIH', 0x1000, at + 56, 0) + b'x.dll\0' + b'Run\0'
    def tree(at): return struct.pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, 3, 0x80000018) + struct.pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, 1, 0x80000030) + struct.pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, 1033, 0x48) + struct.pack('<4I', at, len(res), 0, 0)
    if export: e = exp(0x2800); data[0x800:0x800 + len(e)] = e
    data[0x900:0x958] = tree(0x2980); data[0x980:0x980 + len(res)] = res
    rel = bytearray()
    if pointers: n = len(pointers) + len(pointers) % 2; rel += struct.pack('<II', 0x1000, 8 + 2 * n) + b''.join(struct.pack('<H', (3 if wide == 4 else 10) << 12 | p) for p in pointers) + bytes(2 * (n - len(pointers))); data[0xA00:0xA00 + len(rel)] = rel
    def head(secs, ep, dirs, opt_code):
        h = b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664 if wide == 8 else 0x14C, len(secs), 0, 0, 0, hl - 24, 0x2022 if wide == 8 else 0x2102)
        h += struct.pack('<HBBIIIII', 0x20B if wide == 8 else 0x10B, 14, 0, opt_code, 0, 0, ep, 0x1000) + (struct.pack('<Q', base) if wide == 8 else struct.pack('<II', 0x2000, base))
        h += struct.pack('<IIHHHHHHIIIIHH', 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, max(s[1] + s[2] for s in secs), 0x400, 0, 3, 0) + (struct.pack('<4Q', *[0x1000] * 4) if wide == 8 else struct.pack('<4I', *[0x1000] * 4)) + struct.pack('<II', 0, 16)
        h += b''.join(struct.pack('<II', *dirs.get(k, (0, 0))) for k in range(16)); assert len(h) == hl
        return h + b''.join(struct.pack('<8sIIIIIIHHI', n, vs, va, rs, rp, 0, 0, 0, 0, ch) for n, vs, va, rs, rp, ch in secs)
    dos = b'MZ'.ljust(60, b'\0') + struct.pack('<I', 0x80); dos = dos.ljust(0x80, b'\0'); dirs = {1: (0x2000, 20 * ndll + 20), 2: (0x2900, 0x90)} | ({0: (0x2800, 60)} if export else {}) | ({5: (0x2A00, len(rel))} if pointers else {})
    oh = head([(b'.text', 0x1000, 0x1000, tsize, 0x400, 0x60000020), (b'.data', 0x1000, 0x2000, 0x1000, 0x400 + tsize, 0xC0000040)], 0x1000, dirs, tsize); original = (dos + oh).ljust(0x400, b'\0') + bytes(text[:tsize]) + bytes(data)
    # what UPX keeps: pointers relative and byte-swapped, branches absolute, tables empty
    o = bytearray(text + data)
    for p in pointers: o[p:p + wide] = (0x1010).to_bytes(wide, 'big')
    o[0x1000:0x1000 + 20 * ndll] = bytes(20 * ndll); o[0x1200:iat + 0x1000] = bytes(iat - 0x200); o[0x1000 + names:0x1000 + low] = bytes(low - names); o[0x1800:0x183C] = bytes(60); o[0x1900:0x1958] = bytes(88); o[0x1980:0x1980 + len(res)] = bytes(len(res)); o[0x1A00:0x1A00 + len(rel)] = bytes(len(rel))
    if kind:
        i = last = 0
        while i < tsize - 5:
            jcc = kind == 0x49 and i and last != i and o[i - 1] == 0x0F and 0x80 <= o[i] <= 0x8F
            if o[i] in {0x24: b'\xe8', 0x14: b'\xe8', 0x12: b'\xe9'}.get(kind, b'\xe8\xe9') or jcc:
                v = i + 1 + int.from_bytes(o[i + 1:i + 5], 'little') & 0xFFFFFFFF
                if kind < 0x20: o[i + 1:i + 5] = v.to_bytes(4, 'little' if kind < 0x14 else 'big'); i += 4; last = i + 1
                elif v < 0x1000000: o[i + 1:i + 5] = bytes([mark]) + v.to_bytes(3, 'big'); i += 4; last = i + 1
                else: assert o[i + 1] != mark
            i += 1
    lst = len(o); o += listing; rp = len(o); at = -4
    for p in pointers: assert p - at < 0xF0; o.append(p - at); at = p
    o.append(0); ex = len(o); o += oh + struct.pack('<II', lst, 0x2000 + names) + (struct.pack('<IB', rp, 0) if pointers else b'') + struct.pack('<H', 0); o += struct.pack('<I', ex); raw = bytes(o)
    body = {2: lambda: nrv(raw, 'b'), 5: lambda: nrv(raw, 'd'), 8: lambda: nrv(raw, 'e'), 14: lambda: bytes([3 << 3 | 2, 3]) + lzma.compress(raw, lzma.FORMAT_RAW, filters=[dict(LZMA1, lc=3)]), 15: lambda: zlib.compress(raw)[2:-4]}[method]()
    v1 = align(0x1000 + len(raw), 0x1000); size1 = align(len(body), 0x200); v2 = v1 + align(size1, 0x1000); third = bytearray(0x400); third[imp0:imp0 + len(side)] = side
    if export: third[0x200:0x23C] = exp(v2 + 0x200)
    third[0x280:0x2D8] = tree(v2 + 0x304); third[0x300:0x304] = struct.pack('<I', 0x2980); third[0x304:0x304 + len(res)] = res
    ph = (name + b'!' if len(name) == 3 else name) + struct.pack('<4B5I4B', 13, 36 if wide == 8 else 9, method, 9, zlib.adler32(raw), zlib.adler32(body), len(raw), len(body), len(original), kind, mark if kind > 0x20 else 0, 0, 0)
    h = dos + head([(name + b'0', v1 - 0x1000, 0x1000, 0, 0x400, 0xE0000080), (name + b'1', align(size1, 0x1000), v1, size1, 0x400, 0xE0000040), (b'.rsrc', 0x1000, v2, 0x400, 0x400 + size1, 0xC0000040)], v1, {1: (v2, 20), 2: (v2 + 0x280, 0x90)} | ({0: (v2 + 0x200, 60)} if export else {}), size1)
    return h.ljust(0x3E0, b'\0') + ph + body.ljust(size1, b'\0') + bytes(third), original
