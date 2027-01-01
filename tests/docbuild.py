"""Small writers for the document formats slk reads, so that no real document is needed. Contents are invented and harmless."""
import io, struct, zipfile, zlib

END, FREE = 0xFFFFFFFE, 0xFFFFFFFF


def ole(files: dict[str, bytes]) -> bytes:
    """A compound file. Keys are paths; streams under 4096 bytes go to the mini stream, as the format demands."""
    ents = [dict(name='Root Entry', kind=5, kids=[], data=b'')]
    index = {'': 0}
    for path, data in files.items():
        parts = path.split('/')
        for i in range(1, len(parts) + 1):
            p = '/'.join(parts[:i])
            if p in index: continue
            index[p] = len(ents); ents.append(dict(name=parts[i - 1], kind=2 if i == len(parts) else 1, kids=[], data=data if i == len(parts) else b''))
            ents[index['/'.join(parts[:i - 1])]]['kids'].append(index[p])
    sectors, fat, mini, minifat = [], [], b'', []
    def put(data):
        if not data: return END
        first = len(sectors); chunks = [data[i:i + 512].ljust(512, b'\0') for i in range(0, len(data), 512)]
        for k, c in enumerate(chunks): sectors.append(c); fat.append(first + k + 1 if k + 1 < len(chunks) else END)
        return first
    for e in ents[1:]:
        e['size'] = len(e['data'])
        if e['kind'] == 2 and e['size'] < 4096:
            n = (e['size'] + 63) // 64; e['start'] = len(minifat) if n else END
            minifat += [len(minifat) + k + 1 for k in range(n - 1)] + ([END] if n else []); mini += e['data'].ljust(n * 64, b'\0')
        else: e['start'] = put(e['data'])
    ents[0]['start'], ents[0]['size'] = put(mini), len(mini)
    mf = put(struct.pack(f'<{len(minifat)}I', *minifat).ljust(-(-len(minifat) * 4 // 512) * 512, b'\xff')) if minifat else END
    for e in ents: e['right'] = FREE
    for e in ents:
        for a, b in zip(e['kids'], e['kids'][1:]): ents[a]['right'] = b
    d = b''
    for e in ents:
        n = (e['name'] + '\0').encode('utf-16le')
        d += n.ljust(64, b'\0') + struct.pack('<HBB3I', len(n), e['kind'], 1, FREE, e['right'], e['kids'][0] if e['kids'] else FREE) + bytes(36) + struct.pack('<IQ', e['start'], e['size'])
    dirs = put(d.ljust(-(-len(d) // 512) * 512, b'\0'))
    nfat = 1
    while nfat * 128 < len(sectors) + nfat: nfat += 1
    fs = list(range(len(sectors), len(sectors) + nfat)); full = fat + [0xFFFFFFFD] * nfat; full += [FREE] * (nfat * 128 - len(full))
    head = bytes.fromhex('d0cf11e0a1b11ae1') + bytes(16) + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + bytes(6) + struct.pack('<9I', 0, nfat, dirs, 0, 4096, mf, 1 if minifat else 0, END, 0)
    return head + struct.pack('<109I', *(fs + [FREE] * (109 - nfat))) + b''.join(sectors) + struct.pack(f'<{len(full)}I', *full)


def squeeze(data: bytes) -> bytes:
    """An MS-OVBA container made of literals only."""
    out = b'\x01'
    for i in range(0, len(data), 3600):
        c = b''.join(b'\0' + data[i:i + 3600][k:k + 8] for k in range(0, len(data[i:i + 3600]), 8)); out += struct.pack('<H', 0xB000 | len(c) - 1) + c
    return out


def vba(modules: dict[str, str], root: str = 'Macros', listed: bool = True) -> dict[str, bytes]:
    """Streams of a VBA project, for ole()."""
    rec = lambda i, v: struct.pack('<HI', i, len(v)) + v
    d, files = rec(3, struct.pack('<H', 1252)) + struct.pack('<HIIH', 9, 4, 1, 1), {}
    for n, src in modules.items():
        junk = b'compiled code ' * 5
        files[f'{root}/VBA/{n}'] = junk + squeeze(f'Attribute VB_Name = "{n}"\r\n{src}'.encode('cp1252'))
        d += rec(0x19, n.encode()) + rec(0x1A, n.encode()) + rec(0x32, n.encode('utf-16le')) + rec(0x31, struct.pack('<I', len(junk))) + rec(0x21, b'') + rec(0x2B, b'')
    return {f'{root}/VBA/dir': squeeze(d if listed else rec(3, b'\xe4\x04')), **files}


def native(name: str, data: bytes) -> bytes:
    """An Ole10Native stream: a file dropped into a document."""
    n = name.encode() + b'\0'; body = b'\x02\0' + n + n + b'\0\0\x03\0' + struct.pack('<I', len(n)) + n + struct.pack('<I', len(data)) + data
    return struct.pack('<I', len(body)) + body


def zipped(files: dict[str, bytes | str]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items(): z.writestr(n, d)
    return b.getvalue()


def ooxml(files: dict[str, bytes | str]) -> bytes: return zipped({'[Content_Types].xml': '<Types/>', 'word/document.xml': '<w:document/>', **files})


def rel(kind: str, target: str) -> str:
    return f'<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{target}" TargetMode="External"/></Relationships>'


def lnk(target: str = '', args: str = '', icon: str = '', machine: str = '', show: int = 1, extra: bytes = b'') -> bytes:
    flags = 0x80 | (2 if target else 0) | (32 if args else 0) | (64 if icon else 0)
    out = b'L\0\0\0' + bytes.fromhex('0114020000000000c000000000000046') + struct.pack('<I', flags) + bytes(36) + struct.pack('<I', show) + bytes(12)
    if target:
        t = target.encode() + b'\0'; body = bytes(16) + t + b'\0'
        out += struct.pack('<7I', 28 + len(body), 28, 1, 28, 44, 0, 44 + len(t)) + body
    for s in (args, icon):
        if s: out += struct.pack('<H', len(s)) + s.encode('utf-16le')
    if machine: out += struct.pack('<4I', 96, 0xA0000003, 88, 0) + machine.encode().ljust(16, b'\0') + bytes(64)
    return out + bytes(4) + extra


def pdf(objs: dict[int, str | tuple[str, bytes]], packed: dict[int, str] | None = None) -> bytes:
    """objs: number -> dictionary text, or (dictionary text, stream content: stored deflated). packed objects go into an object stream."""
    out = b'%PDF-1.7\n'
    if packed:
        head, body = '', ''
        for n, t in packed.items(): head += f'{n} {len(body)} '; body += t + ' '
        objs = {**objs, 900: (f'/Type /ObjStm /N {len(packed)} /First {len(head)}', (head + body).encode('latin-1'))}
    for n, o in objs.items():
        if isinstance(o, str): out += f'{n} 0 obj\n{o}\nendobj\n'.encode('latin-1'); continue
        z = zlib.compress(o[1]); out += f'{n} 0 obj\n<<{o[0]} /Filter /FlateDecode /Length {len(z)}>>\nstream\n'.encode() + z + b'\nendstream\nendobj\n'
    return out + b'trailer\n<</Root 1 0 R>>\n%%EOF\n'
