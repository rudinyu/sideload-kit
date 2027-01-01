"""Writers of small disks for the tests: NTFS (also readable by macOS), dynamic VHD, VHDX, partition tables."""
import struct, uuid, zlib

CS, RS = 4096, 1024

def squeeze(d):
    """LZNT1 with matches of one distance: the last 4, 1 or 100 bytes."""
    out = b''
    for b in range(0, len(d), 4096):
        c, o, body = d[b:b + 4096], 0, b''
        while o < len(c):
            fl, grp = 0, b''
            for i in range(8):
                if o >= len(c): break
                w, p = 12, o - 1
                while p >= 16: w -= 1; p >>= 1
                top = (1 << w) - 1 + 3; best = (0, 0)
                for dist in (4, 1, 100):
                    if dist <= o and dist <= 1 << 16 - w:
                        n = 0
                        while n < top and o + n < len(c) and c[o + n] == c[o + n - dist]: n += 1
                        best = max(best, (n, dist))
                if best[0] >= 3: fl |= 1 << i; grp += struct.pack('<H', best[1] - 1 << w | best[0] - 3); o += best[0]
                else: grp += c[o:o + 1]; o += 1
            body += bytes([fl]) + grp
        out += struct.pack('<H', 0xB000 | len(body) - 1) + body if len(body) < 4096 else struct.pack('<H', 0x3FFF) + c.ljust(4096, b'\0')
    return out

def ntfs(files, clusters=2048, packed=(), streams=None, split=(), scatter=False):
    """{path: content}. packed: names stored compressed; streams: {path: {name: content}}; split: names whose clusters are not in one run;
    scatter: the file table itself is in two pieces."""
    disk = bytearray(clusters * CS); free = [16 + 40]; used = set(range(16 + 40))
    def put(data, pieces=1):
        out, n = [], (len(data) + CS - 1) // CS; part = max(1, -(-n // pieces)) if n else 1
        for i in range(0, n, part):
            k = min(part, n - i); c = free[0]; free[0] += k + (pieces > 1) * 3; d = data[i * CS:(i + k) * CS]; disk[c * CS:c * CS + len(d)] = d; used.update(range(c, c + k)); out.append((c, k))
        return out
    def runs(rs):
        out, last = b'', 0
        for c, n in rs:
            L = n.to_bytes((n.bit_length() + 8) // 8, 'little')
            if c is None: out += bytes([len(L)]) + L; continue
            d = c - last; last = c; O = d.to_bytes((d.bit_length() + 8) // 8, 'little', signed=True); out += bytes([len(O) << 4 | len(L)]) + L + O
        return out + b'\0'
    ids = [0]
    def res(t, d, name='', idx=0):
        ids[0] += 1; nm = name.encode('utf-16le'); o = (24 + len(nm) + 7) & ~7; n = (o + len(d) + 7) & ~7
        return (struct.pack('<IIBBHHHIHBB', t, n, 0, len(name), 24, 0, ids[0], len(d), o, idx, 0) + nm).ljust(o, b'\0') + d.ljust(n - o, b'\0')
    def non(t, rs, size, name='', comp=0):
        ids[0] += 1; nm = name.encode('utf-16le'); h = 72 if comp else 64; o = (h + len(nm) + 7) & ~7; r = runs(rs); n = (o + len(r) + 7) & ~7; vc = sum(k for _, k in rs)
        return (struct.pack('<IIBBHHHQQHHIQQQ', t, n, 1, len(name), h, 1 if comp else 0, ids[0], 0, vc - 1, o, 4 if comp else 0, 0, vc * CS, size, size) + (struct.pack('<Q', sum(k for c, k in rs if c is not None) * CS) if comp else b'') + nm).ljust(o, b'\0') + r.ljust(n - o, b'\0')
    def data(d, name='', comp=False, pieces=1):
        if comp:
            rs = []
            for i in range(0, len(d), 16 * CS):
                u = d[i:i + 16 * CS]; z = squeeze(u); k = (len(z) + CS - 1) // CS
                if not any(u): rs.append((None, 16))
                elif k < 16: rs += put(z) + [(None, 16 - k)]
                else: rs += put(u.ljust(16 * CS, b'\0'))
            return non(0x80, rs, len(d), name, 1)
        return res(0x80, d, name) if len(d) < 300 else non(0x80, put(d, pieces), len(d), name)
    T = struct.pack('<4Q', *[133500000000000000] * 4); seq = lambda i: max(1, i) if i < 16 else 1; ref = lambda i: i | seq(i) << 48
    def fname(parent, name, size, isdir, flags=0x20): return struct.pack('<Q', ref(parent)) + T + struct.pack('<QQIIBB', (size + CS - 1) // CS * CS, size, flags | (0x10000000 if isdir else 0), 0, len(name.encode('utf-16le')) // 2, 3) + name.encode('utf-16le')
    def rec(i, attrs, flags=1, base=0):
        b = struct.pack('<4sHHQHHHHIIQHHI', b'FILE', 48, 3, 0, seq(i), 1, 56, flags, 0, RS, base, 50, 0, i); b = b.ljust(56, b'\0') + b''.join(sorted(attrs, key=lambda a: a[0])) + struct.pack('<II', 0xFFFFFFFF, 0); assert len(b) <= RS, (i, len(b))
        b = bytearray(b.ljust(RS, b'\0')); struct.pack_into('<I', b, 24, len(b.rstrip(b'\0')) + 8 & ~7); b[48:50] = b'\1\0'
        for k in (1, 2): b[48 + 2 * k:50 + 2 * k] = b[k * 512 - 2:k * 512]; b[k * 512 - 2:k * 512] = b'\1\0'
        return bytes(b)
    def index(ents):
        body = b''
        for i, fn in sorted(ents, key=lambda e: e[1][66:].decode('utf-16le').upper().encode('utf-16be')): n = (16 + len(fn) + 7) & ~7; body += (struct.pack('<QHHI', ref(i), n, len(fn), 0) + fn).ljust(n, b'\0')
        body += struct.pack('<QHHI', 0, 16, 0, 2); return res(0x90, struct.pack('<IIIB3x', 0x30, 1, CS, 1) + struct.pack('<IIII', 16, 16 + len(body), 16 + len(body), 0) + body, '$I30')
    dirs, names, n = {'': 5}, {}, 24
    for p in files:
        for k in range(1, p.count('/') + 1):
            if (q := '/'.join(p.split('/')[:k])) not in dirs: dirs[q] = n; n += 1
    for p in files: names[p] = n; n += 1
    total = (n + 7) // 8 * 8; kids = {q: [] for q in dirs}; recs = {}; up = lambda p: p.rpartition('/')[0]; std = lambda: res(0x10, T + bytes(16))
    for p, d in files.items():
        i = names[p]; fn = fname(dirs[up(p)], p.rpartition('/')[2], len(d), False); kids[up(p)].append((i, fn)); recs[i] = [std(), res(0x30, fn, idx=1), data(d, comp=p in packed, pieces=3 if p in split else 1)] + [data(x, s) for s, x in (streams or {}).get(p, {}).items()]
    for q, i in dirs.items():
        if q: kids[up(q)].append((i, fname(dirs[up(q)], q.rpartition('/')[2], 0, True)))
    for q, i in dirs.items(): recs[i] = [std(), res(0x30, fname(dirs[up(q)] if q else 5, q.rpartition('/')[2] or '.', 0, True), idx=1), index(kids[q])]
    flags = {i: 3 for i in dirs.values()}
    attrdef = b''.join(s.encode('utf-16le').ljust(128, b'\0') + struct.pack('<IIIIQQ', t, 0, 0, f, a, b) for s, t, f, a, b in (('$STANDARD_INFORMATION', 16, 0x40, 48, 48), ('$ATTRIBUTE_LIST', 32, 0x80, 0, 2**64 - 1), ('$FILE_NAME', 48, 0x42, 68, 578), ('$VOLUME_NAME', 96, 0x40, 2, 256), ('$VOLUME_INFORMATION', 112, 0x40, 12, 12), ('$DATA', 128, 0, 0, 2**64 - 1), ('$INDEX_ROOT', 144, 0x40, 0, 2**64 - 1), ('$INDEX_ALLOCATION', 160, 0x80, 0, 2**64 - 1), ('$BITMAP', 176, 0x80, 0, 2**64 - 1))) + bytes(160)
    upper = b''.join(struct.pack('<H', ord(u) if len(u := chr(c).upper()) == 1 and not 0xD800 <= c < 0xE000 and ord(u) < 65536 else c) for c in range(65536))
    boot = bytearray(8192); boot[:84] = struct.pack('<3s8sHB7xBHHHIIIQQQbxxxbxxxQI', b'\xebR\x90', b'NTFS    ', 512, CS // 512, 0xF8, 0, 63, 255, 0, 0, 0x800080, clusters * 8 - 1, 16, 8, -10, 1, 0x1234567890ABCDEF, 0)[:84]; boot[510:512] = b'\x55\xaa'
    sysf = {2: ('$LogFile', non(0x80, put(b'\xff' * (512 << 10)), 512 << 10)), 4: ('$AttrDef', non(0x80, put(attrdef), len(attrdef))), 7: ('$Boot', non(0x80, [(0, 2)], 8192)), 10: ('$UpCase', non(0x80, put(upper), len(upper))), 1: ('$MFTMirr', non(0x80, [(8, 1)], 4096)), 8: ('$BadClus', res(0x80, b'')), 9: ('$Quota', res(0x80, b''))}
    sysf[6] = ('$Bitmap', None); bits = put(bytes((clusters + 7) // 8)); mft = [(16, total * RS // CS // 2), (36, total * RS // CS - total * RS // CS // 2)] if scatter else [(16, -(-total * RS // CS))]; assert mft[-1][0] + mft[-1][1] <= 56
    bm = bytearray((clusters + 7) // 8)
    for c in used | set(range(clusters, len(bm) * 8)): bm[c >> 3] |= 1 << (c & 7)
    disk[bits[0][0] * CS:bits[0][0] * CS + len(bm)] = bm; sysf[6] = ('$Bitmap', non(0x80, bits, len(bm)))
    inuse = bytearray(-(-total // 64) * 8)
    for i in [*range(16), *range(24, n)]: inuse[i >> 3] |= 1 << (i & 7)
    sysf[0] = ('$MFT', non(0x80, mft, total * RS) + b''); recs[3] = [std(), res(0x30, fname(5, '$Volume', 0, False, 6), idx=1), res(0x60, 'TEST'.encode('utf-16le')), res(0x70, bytes(8) + b'\1\2\0\0'), res(0x80, b'')]
    for i, (nm, d) in sysf.items(): recs[i] = [std(), res(0x30, fname(5, nm, 0, False, 6), idx=1), d] + ([res(0xB0, bytes(inuse))] if i == 0 else [])
    for i in range(11, 16): recs[i] = [std(), res(0x80, b'')]
    table = b''.join(rec(i, recs[i], flags.get(i, 1)) if i in recs else rec(i, [], 0) for i in range(total)); o = 0
    for c, k in mft: disk[c * CS:(c + k) * CS] = table[o:o + k * CS].ljust(k * CS, b'\0'); o += k * CS
    disk[8 * CS:9 * CS] = table[:4096]; disk[:8192] = boot; disk[-512:] = boot[:512]
    return bytes(disk)

def mbr(part, start=63, kind=7): return (bytes(446) + struct.pack('<B3sB3sII', 0, b'\1\1\0', kind, b'\xfe\xff\xff', start, len(part) // 512) + bytes(48) + b'\x55\xaa').ljust(start * 512, b'\0') + part

def gpt(part, start=2048):
    ent = (uuid.UUID('EBD0A0A2-B9E5-4433-87C0-68B6B72699C7').bytes_le + uuid.uuid5(uuid.NAMESPACE_DNS, 'x').bytes_le + struct.pack('<QQQ', start, start + len(part) // 512 - 1, 0) + 'Basic'.encode('utf-16le')).ljust(128, b'\0') * 1 + bytes(127 * 128); last = start + len(part) // 512 + 33
    h = lambda me, other, at, crc=0: struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x10000, 92, crc, 0, me, other, 34, last - 34, uuid.uuid5(uuid.NAMESPACE_DNS, 'd').bytes_le, at, 128, 128, zlib.crc32(ent))
    full = lambda *a: h(*a, zlib.crc32(h(*a))).ljust(512, b'\0')
    return bytes(446) + struct.pack('<B3sB3sII', 0, b'\0\2\0', 0xEE, b'\xff\xff\xff', 1, last) + bytes(48) + b'\x55\xaa' + (full(1, last, 2) + ent).ljust((start - 1) * 512, b'\0') + part + ent + full(last, 1, last - 32)

def vhd(disk, dynamic=True, block=1 << 19):
    def footer(kind, at): f = bytearray(struct.pack('>8sIIQI4sI4sQQIII16sB', b'conectix', 2, 0x10000, at, 0, b'test', 0x10000, b'Wi2k', len(disk), len(disk), 0x03FF103F, kind, 0, b'u' * 16, 0).ljust(512, b'\0')); struct.pack_into('>I', f, 64, ~sum(f) & 0xFFFFFFFF); return bytes(f)
    if not dynamic: return disk + footer(2, 2**64 - 1)
    n = -(-len(disk) // block); bits = (block // 4096 + 511) // 512 * 512; bat, body = [], b''; base = 1536 + (4 * n + 511) // 512 * 512
    for i in range(n):
        b = disk[i * block:(i + 1) * block].ljust(block, b'\0')
        if not any(b): bat.append(0xFFFFFFFF); continue
        bm = bytearray(bits)
        for s in range(block // 512):
            if any(b[s * 512:s * 512 + 512]): bm[s >> 3] |= 128 >> (s & 7)
        bat.append((base + len(body)) // 512); body += bytes(bm) + b
    f = footer(3, 512); head = struct.pack('>8sQQIII', b'cxsparse', 2**64 - 1, 1536, 0x10000, n, block).ljust(1024, b'\0'); return f + head + struct.pack(f'>{n}I', *bat).ljust(base - 1536, b'\xff') + body + f

def vhdx(disk, block=1 << 20, sector=512, dirty=False):
    M = 1 << 20; n = -(-len(disk) // block); ratio = (sector << 23) // block; g = lambda s: uuid.UUID(s).bytes_le; bat, body = [], b''; at = 4 * M
    for i in range(n):
        if i and i % ratio == 0: bat.append(0)
        b = disk[i * block:(i + 1) * block].ljust(block, b'\0')
        if any(b): bat.append(at + len(body) | 6); body += b
        else: bat.append(0)
    head = lambda s: (b'head' + struct.pack('<IQ', 0, s) + bytes(32) + (b'L' * 16 if dirty else bytes(16)) + struct.pack('<HHIQ', 0, 1, M, M)).ljust(4096, b'\0')
    regs = b'regi' + struct.pack('<III', 0, 2, 0) + g('2DC27766-F623-4200-9D64-115E9BFD4A08') + struct.pack('<QII', 3 * M, M, 1) + g('8B7CA206-4790-4B9A-B8FE-575F050F886E') + struct.pack('<QII', 2 * M, M, 1)
    items = [('CAA16737-FA36-4D43-B3B6-33F0AA44E76B', struct.pack('<II', block, 0)), ('2FA54224-CD1B-4876-B211-5DBED83BF4B8', struct.pack('<Q', len(disk))), ('8141BF1D-A96F-4709-BA47-F233A8FAAB5F', struct.pack('<I', sector))]; tab, val = b'', b''
    for k, v in items: tab += g(k) + struct.pack('<IIII', 65536 + len(val), len(v), 4, 0); val += v
    d = bytearray(4 * M); d[:8] = b'vhdxfile'
    for o, b in ((65536, head(1)), (131072, head(2)), (196608, regs), (262144, regs), (M * 2, b'metadata' + struct.pack('<HH', 0, 3) + bytes(20) + tab), (2 * M + 65536, val), (3 * M, struct.pack(f'<{len(bat)}Q', *bat))): d[o:o + len(b)] = b
    return bytes(d) + body
