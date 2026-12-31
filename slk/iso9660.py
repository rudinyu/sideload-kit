"""Module 7 helper (next to container.py): a read-only, pure-Python ISO 9660 reader.

Side-loading chains are often delivered as a disk image (.img/.iso) holding the signed host
EXE, the trojanized DLL and the container side by side. This module lists and extracts those
files without mounting the image, so `report` can analyse the chain inside it.

Supported: ISO 9660 level 1/2 names from the primary volume descriptor (``FOO.EXE;1`` -> ``FOO.EXE``)
and Joliet names (UCS-2 BE) from a supplementary volume descriptor with escape ``%/@``, ``%/C``
or ``%/E``, which win when present. Subdirectories are walked. Rock Ridge, El Torito and
multi-extent files are not interpreted (only the first extent of a file is used).

Every entry carries ``lba`` (logical block number), ``size`` and ``offset`` = lba * 2048, the
FILE OFFSET of the file's data inside the image, so a finding in an extracted file can be
re-located in the image as ``<image>:<offset>``.
"""
from __future__ import annotations
import hashlib, os, re, struct
from . import winsafe

SECTOR = 2048
VD_START = 0x8000                     # system area = 16 sectors
JOLIET_ESCAPES = (b'%/@', b'%/C', b'%/E')
_MAX_DEPTH = 32


def is_iso(data: bytes) -> bool:
    """True when ``data`` starts with the ISO 9660 descriptor set (``CD001`` at offset 0x8001)."""
    return data[VD_START + 1:VD_START + 6] == b'CD001'


def _descriptors(data: bytes) -> list[dict]:
    """Volume descriptors in order: dict(type, offset, escape, root) until the set terminator (255)."""
    out, off = [], VD_START
    while off + SECTOR <= len(data) and data[off + 1:off + 6] == b'CD001':
        t = data[off]
        if t == 255: break
        out.append(dict(type=t, offset=off, escape=bytes(data[off + 88:off + 120]).rstrip(b'\0'),
                        block_size=struct.unpack_from('<H', data, off + 128)[0], root=_record(data, off + 156, False)))
        off += SECTOR
    return out


def _record(data: bytes, off: int, joliet: bool) -> dict | None:
    """Parse one directory record at file offset ``off``; None for a zero-length (padding) record."""
    n = data[off]
    if n == 0: return None
    lba = struct.unpack_from('<I', data, off + 2)[0]
    size = struct.unpack_from('<I', data, off + 10)[0]
    flags = data[off + 25]
    idlen = data[off + 32]
    ident = bytes(data[off + 33:off + 33 + idlen])
    if ident in (b'\x00', b'', b'\x01'): name = {b'\x01': '..'}.get(ident, '.')
    elif joliet: name = ident.decode('utf-16-be', errors='replace')
    else: name = ident.decode('ascii', errors='replace')
    return dict(length=n, lba=lba, size=size, flags=flags, is_dir=bool(flags & 0x02), ident=ident, name=name)


_VERSION = re.compile(r';\d{1,5}$')


def _iso_name(name: str) -> str:
    """ISO level-1 identifier -> plain name: drop ``;version`` and a trailing dot (``FOO.;1`` -> ``FOO``)."""
    name = name.split(';', 1)[0]
    return name[:-1] if name.endswith('.') and len(name) > 1 else name


def _joliet_name(name: str) -> str:
    """Joliet identifier -> plain name: some mastering tools keep a ``;1`` version there too."""
    return _VERSION.sub('', name)


def _walk(data: bytes, root: dict, joliet: bool) -> list[dict]:
    """Depth-first listing of every file under ``root``: path (``/``-joined), lba, size, offset."""
    out, seen = [], set()

    def visit(rec: dict, prefix: str, depth: int) -> None:
        if depth > _MAX_DEPTH or rec['lba'] in seen: return
        seen.add(rec['lba'])
        start, end = rec['lba'] * SECTOR, rec['lba'] * SECTOR + rec['size']
        if start >= len(data): return
        off = start
        while off < min(end, len(data)):
            if off + 33 > len(data): break
            r = _record(data, off, joliet)
            if r is None:                                   # padding: records never cross a sector
                off = (off // SECTOR + 1) * SECTOR; continue
            if r['length'] < 33: break
            off += r['length']
            if r['name'] in ('.', '..'): continue
            nm = _joliet_name(r['name']) if joliet else _iso_name(r['name'])
            path = f'{prefix}/{nm}' if prefix else nm
            if r['is_dir']: visit(r, path, depth + 1)
            else: out.append(dict(path=path, name=nm, lba=r['lba'], size=r['size'], offset=r['lba'] * SECTOR))
    visit(root, '', 0)
    return out


def list_files(data: bytes) -> list[dict]:
    """Files inside an ISO 9660 image, as ``[{path, name, lba, size, offset, names}]``.

    Names come from the Joliet SVD when the image has one, else from the PVD (level-1 names with
    the ``;1`` version stripped). ``names`` = 'joliet' or 'iso9660' says which. ``offset`` is the
    file offset of the file's first byte inside the image (= lba * 2048).
    Raises ValueError when the image carries no usable primary volume descriptor."""
    if not is_iso(data): raise ValueError('not an ISO 9660 image (no CD001 at 0x8001)')
    vds = _descriptors(data)
    pvd = next((v for v in vds if v['type'] == 1), None)
    if pvd is None or pvd['root'] is None: raise ValueError('ISO 9660: no primary volume descriptor')
    svd = next((v for v in vds if v['type'] == 2 and v['escape'][:3] in JOLIET_ESCAPES), None)
    if svd is not None and svd['root'] is not None:
        files = _walk(data, svd['root'], True)
        if files:
            for f in files: f['names'] = 'joliet'
            return files
    files = _walk(data, pvd['root'], False)
    for f in files: f['names'] = 'iso9660'
    return files


_BAD = re.compile(r'[\x00-\x1f<>:"|?*\\]')


def safe_name(name: str) -> str:
    """One path component that cannot escape the extraction directory."""
    n = _BAD.sub('_', name).lstrip(' .').rstrip(' .')
    if winsafe.reserved(n): n = '_' + n              # NUL.txt is a device on Windows
    return n or '_'


def extract(data: bytes, out_dir: str) -> list[dict]:
    """Write every file of the image to ``out_dir/iso/<path>`` (subdirectories mirrored, names
    sanitised, '_' appended on Windows) and return ``list_files`` entries extended with ``out_path`` and ``sha256``.
    Files whose extent lies outside the image are written truncated and flagged ``truncated=True``."""
    files = list_files(data)
    base = os.path.join(out_dir, 'iso')
    os.makedirs(base, exist_ok=True)
    used = set()
    for f in files:
        parts = [safe_name(p) for p in f['path'].split('/')]
        parts[-1] = winsafe.disk_name(parts[-1])
        dst, n = os.path.join(base, *parts), 2
        while dst.lower() in used: dst = os.path.join(base, *parts[:-1], f'{n}_{parts[-1]}'); n += 1   # A.txt and a.txt
        used.add(dst.lower())
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        raw = data[f['offset']:f['offset'] + f['size']]
        if len(raw) < f['size']: f['truncated'] = True
        with open(dst, 'wb') as fh: fh.write(raw)
        f['out_path'] = dst
        f['sha256'] = hashlib.sha256(raw).hexdigest()
    return files


def describe(files: list[dict]) -> str:
    """One line per file: path, size, image offset."""
    return '\n'.join(f'{f["path"]}  {f["size"]} B  @ {f["offset"]:#x}' for f in files) or '- no files'
