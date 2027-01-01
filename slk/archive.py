"""Module 7: ZIP, 7-Zip, RAR, cabinet and single-file (gzip, bzip2, xz) archives. Limits keep a zip bomb from filling the disk; whatever is left out is said so."""
from __future__ import annotations
import bz2, hashlib, hmac, io, lzma, struct, zipfile, zlib
from . import aes, cab, rar, sevenzip

MAX_ONE, MAX_ALL, MAX_COUNT = 200_000_000, 500_000_000, 300
PASSWORDS = (b'infected', b'malware', b'virus', b'password', b'1234', b'12345', b'123456')        # customs of people who share samples, and of lures

def name_of(i: zipfile.ZipInfo) -> str:
    """File name; old archives store it in the local code page, which Python reads as cp437."""
    if i.flag_bits & 0x800: return i.filename
    try: b = i.filename.encode('cp437')
    except UnicodeEncodeError: return i.filename
    for enc in ('ascii', 'utf-8', 'cp950', 'gbk'):
        try: return b.decode(enc)
        except UnicodeDecodeError: pass
    return i.filename

def read(z: zipfile.ZipFile, i: zipfile.ZipInfo, limit: int = MAX_ONE, pwd: bytes | None = None) -> bytes:
    """One member, at most limit bytes whatever its header claims. Raises ValueError when it is larger or damaged."""
    try:
        if i.compress_type == 99: return _winzip(z, i, limit, pwd)
        with z.open(i, pwd=pwd) as f: d = f.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, OSError) as ex: raise ValueError(str(ex) or 'damaged') from None
    if len(d) > limit: raise ValueError(f'larger than {limit} bytes')
    return d

def _winzip(z: zipfile.ZipFile, i: zipfile.ZipInfo, limit: int, pwd: bytes | None) -> bytes:
    """A member with WinZip AES encryption. RuntimeError for a wrong password, like zipfile."""
    k, x = 0, i.extra
    while k + 4 <= len(x) and struct.unpack_from('<H', x, k)[0] != 0x9901: k += 4 + struct.unpack_from('<H', x, k + 2)[0]
    if k + 11 > len(x) or x[k + 8] not in (1, 2, 3): raise ValueError('damaged')
    n, how = 8 + 8 * x[k + 8], struct.unpack_from('<H', x, k + 9)[0]
    if i.compress_size > sevenzip.MAX_AES: raise ValueError('encrypted and too large to decrypt here')
    z.fp.seek(i.header_offset); h = z.fp.read(30); a, b = struct.unpack_from('<HH', h, 26); z.fp.seek(a + b, 1); d = z.fp.read(i.compress_size); s = n // 2
    key = hashlib.pbkdf2_hmac('sha1', pwd or b'', d[:s], 1000, 2 * n + 2); body = d[s + 2:-10]
    if key[-2:] != d[s:s + 2] or hmac.new(key[n:2 * n], body, 'sha1').digest()[:10] != d[-10:]: raise RuntimeError('wrong password')
    body = aes.ctr_zip(key[:n], body)
    if how == 8: body = zlib.decompressobj(-15).decompress(body, limit + 1)
    elif how: raise ValueError(f'compression {how} is not supported')
    if len(body) > limit: raise ValueError(f'larger than {limit} bytes')
    return body

def _packed(raw: bytes, reader) -> dict:
    """analyze() for the readers that return (files, problems, needs a password)."""
    res = dict(iocs=[], findings=[], children=[], text=None); got, bad, locked, used = [], [], False, None
    note = lambda what, lvl='', seen='': res['findings'].append(dict(what=what, strength=lvl, where='file offset 0x0', seen=seen))
    try: got, bad, locked = reader(raw, MAX_ALL, None)
    except sevenzip.Locked: locked = True
    except ValueError as ex: note(f'NOT OPENED: {ex}'); return res
    for p in PASSWORDS if locked else ():
        try: g, b, l = reader(raw, MAX_ALL, p.decode())
        except ValueError: continue
        if len(g) > len(got): got, bad, locked, used = g, b, l, p.decode(); break
    if used: note('protected with a common password', 'medium', used)
    if locked: note('password-protected, so mail scanners cannot look inside', 'medium'); note('NOT OPENED: files need a password; unpack them yourself and analyse the folder')
    for b in bad[:20]: note(f'NOT OPENED: {b}')
    if len(got) > MAX_COUNT: note(f'NOT OPENED: only the first {MAX_COUNT} of {len(got)} files were read')
    res['children'] = [dict(c, note='archive member') for c in got[:MAX_COUNT]]
    return res

def analyze_7z(raw: bytes) -> dict: return _packed(raw, sevenzip.read)
def analyze_rar(raw: bytes) -> dict: return _packed(raw, rar.read)
def analyze_cab(raw: bytes) -> dict: return _packed(raw, lambda r, n, p: (*cab.read(r, n), False))

def analyze_single(raw: bytes) -> dict:
    """gzip, bzip2 or xz: one file, whose name only gzip may give."""
    def read_one(r, limit, _):
        name = r[10:r.index(b'\0', 10)].decode('latin-1') if r[:2] == b'\x1f\x8b' and r[3] & 0xC == 8 and b'\0' in r[10:] else 'content'
        z = zlib.decompressobj(31) if r[:2] == b'\x1f\x8b' else bz2.BZ2Decompressor() if r[:3] == b'BZh' else lzma.LZMADecompressor()
        try: d = z.decompress(r, MAX_ONE + 1)
        except (zlib.error, OSError, lzma.LZMAError, EOFError) as ex: raise ValueError(f'damaged archive ({ex})') from None
        return ([], [f'larger than {MAX_ONE} bytes'], False) if len(d) > MAX_ONE else ([dict(name=name, data=d, offset=0)], [] if z.eof else ['the end is missing'], False)
    return _packed(raw, read_one)

def analyze_tar(raw: bytes) -> dict:
    """tar: regular files only; links are ignored."""
    def read_tar(r, limit, _):
        import tarfile
        out, total = [], 0
        try:
            with tarfile.open(fileobj=io.BytesIO(r), mode='r:') as t:
                for m in t:
                    if not m.isreg(): continue
                    total += m.size
                    if total > limit or len(out) > MAX_COUNT: break
                    out.append(dict(name=m.name, data=t.extractfile(m).read(), offset=m.offset_data))
        except (tarfile.TarError, OSError, EOFError, ValueError) as ex: return out, [f'damaged archive ({ex})'], False
        return out, ['larger than the limit'] if total > limit else [], False
    return _packed(raw, read_tar)

def analyze(raw: bytes) -> dict:
    """Members as children ({name, data, offset of the local header, note}); findings for passwords and for anything not read."""
    res = dict(iocs=[], findings=[], children=[], text=None)
    note = lambda what, at=0, lvl='', seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=seen))
    try: z = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, ValueError, OSError) as ex: note(f'NOT OPENED: damaged archive ({ex})'); return res
    todo = [i for i in z.infolist() if not i.is_dir()]
    if len(todo) > MAX_COUNT: note(f'NOT OPENED: only the first {MAX_COUNT} of {len(todo)} files were read'); todo = todo[:MAX_COUNT]
    total, pwd, locked = 0, None, []
    for i in todo:
        nm = name_of(i)
        if i.flag_bits & 1:
            if pwd is None:
                for p in PASSWORDS if i.file_size < 50_000_000 else ():
                    try: read(z, i, pwd=p); pwd = p; note('protected with a common password', i.header_offset, 'medium', p.decode()); break
                    except (RuntimeError, ValueError): continue
            if pwd is None: locked.append(nm); continue
        try: d = read(z, i, min(MAX_ONE, MAX_ALL - total), pwd)
        except (ValueError, RuntimeError) as ex: note(f'NOT OPENED: {nm!r}: {ex}', i.header_offset); continue
        total += len(d); res['children'].append(dict(name=nm, data=d, offset=i.header_offset, note='ZIP member'))
    if locked: note('password-protected, so mail scanners cannot look inside', 0, 'medium', ', '.join(locked)[:100]); note(f'NOT OPENED: {len(locked)} files need a password; unpack them yourself and analyse the folder')
    return res
