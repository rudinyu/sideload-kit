"""Module 7: ZIP archives. Limits keep a zip bomb from filling the disk; whatever is left out is said so."""
from __future__ import annotations
import io, zipfile, zlib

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
        with z.open(i, pwd=pwd) as f: d = f.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, OSError) as ex: raise ValueError(str(ex) or 'damaged') from None
    if len(d) > limit: raise ValueError(f'larger than {limit} bytes')
    return d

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
