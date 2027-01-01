"""Module 7: virtual disks (VHD, VHDX) and raw disk images: finds the partitions and takes the files out, without mounting anything."""
from __future__ import annotations
import struct, uuid
from typing import Callable
from . import archive, fat, ntfs

GAP = -1                                                   # a part of the disk that the file does not store: reads as zeros

class Disk:
    """A disk as its system saw it. where(offset) = (file offset or GAP, bytes that run along from there)."""
    def __init__(self, raw: bytes, size: int, where: Callable[[int], tuple[int, int]], base: int = 0):
        self.raw, self.size, self._where, self.base = raw, size, where, base

    def where(self, o: int) -> tuple[int, int]: return self._where(self.base + o)

    def read(self, o: int, n: int) -> bytes:
        """n bytes from disk offset o. Raises ValueError outside the disk or the file."""
        if o < 0 or n < 0 or self.base + o + n > self.size: raise ValueError('points outside the disk')
        out = []
        while n:
            f, k = self.where(o); k = min(k, n); d = bytes(k) if f == GAP else self.raw[f:f + k]
            if len(d) < k or not k: raise ValueError('disk image is cut short')
            out.append(d); o += k; n -= k
        return b''.join(out)

    def part(self, start: int) -> Disk: return Disk(self.raw, self.size, self._where, self.base + start)

def flat(raw: bytes, size: int | None = None) -> Disk:
    size = len(raw) if size is None else size
    return Disk(raw, size, lambda o: (o, size - o))

def vhd(raw: bytes) -> Disk:
    """Fixed and dynamic VHD. Raises ValueError, also for a disk that needs its parent file."""
    foot = next((raw[o:o + 512] for o in (len(raw) - 512, len(raw) - 511, 0) if raw[max(o, 0):max(o, 0) + 8] == b'conectix'), b'')
    if len(foot) < 84: raise ValueError('not a virtual disk')
    (head, size), kind = struct.unpack_from('>Q', foot, 16) + struct.unpack_from('>Q', foot, 48), struct.unpack_from('>I', foot, 60)[0]
    if kind == 2: return flat(raw, min(size, len(raw)))
    if kind == 4: raise ValueError('holds only the changes to another disk file')
    if kind != 3 or raw[head:head + 8] != b'cxsparse': raise ValueError('damaged virtual disk')
    table, = struct.unpack_from('>Q', raw, head + 16); n, block = struct.unpack_from('>II', raw, head + 28)
    if block < 512 or block & block - 1 or n > 1 << 22 or table + 4 * n > len(raw): raise ValueError('damaged virtual disk')
    bat = struct.unpack_from(f'>{n}I', raw, table); bits = (block // 4096 + 511) // 512 * 512
    def where(o):
        k, i = divmod(o, block)
        if k >= n or bat[k] == 0xFFFFFFFF: return GAP, block - i
        at, s = bat[k] * 512, i // 512; byte = raw[at + s // 8:at + s // 8 + 1]
        if not byte: raise ValueError('disk image is cut short')
        if byte == b'\xff' and not s % 8 and not i % 512: return at + bits + i, 4096
        return (at + bits + i if byte[0] >> 7 - s % 8 & 1 else GAP), 512 - i % 512
    return Disk(raw, size, where)

_guid = lambda s: uuid.UUID(s).bytes_le
_BAT, _META = _guid('2DC27766-F623-4200-9D64-115E9BFD4A08'), _guid('8B7CA206-4790-4B9A-B8FE-575F050F886E')
_PARAM, _SIZE, _SECTOR = _guid('CAA16737-FA36-4D43-B3B6-33F0AA44E76B'), _guid('2FA54224-CD1B-4876-B211-5DBED83BF4B8'), _guid('8141BF1D-A96F-4709-BA47-F233A8FAAB5F')

def vhdx(raw: bytes) -> tuple[Disk, bool]:
    """(disk, the last changes are only in its log). Raises ValueError."""
    def entries(at, sig, count_at, first, step):
        if raw[at:at + len(sig)] != sig: return []
        n, = struct.unpack_from('<H', raw, at + count_at)
        return [raw[at + first + step * i:at + first + step * (i + 1)] for i in range(min(n, 2047))]
    regs = {e[:16]: struct.unpack_from('<QI', e, 16) for t in (256 << 10, 192 << 10) for e in entries(t, b'regi', 8, 16, 32) if len(e) == 32}
    if _BAT not in regs or _META not in regs: raise ValueError('damaged virtual disk')
    m = regs[_META][0]; meta = {e[:16]: struct.unpack_from('<II', e, 16) for e in entries(m, b'metadata', 10, 32, 32) if len(e) == 32}
    try: (block, flags), (size,), (sector,) = (struct.unpack_from(f, raw, m + meta[k][0]) for k, f in ((_PARAM, '<II'), (_SIZE, '<Q'), (_SECTOR, '<I')))
    except (KeyError, struct.error): raise ValueError('damaged virtual disk') from None
    if flags & 2: raise ValueError('holds only the changes to another disk file')
    if block < 1 << 20 or block & block - 1 or sector not in (512, 4096): raise ValueError('damaged virtual disk')
    ratio = (sector << 23) // block; bat, have = regs[_BAT]
    def where(o):
        k, i = divmod(o, block); e = k + k // ratio
        if 8 * e + 8 > have: raise ValueError('damaged virtual disk')
        v = raw[bat + 8 * e:bat + 8 * e + 8]
        if len(v) < 8: raise ValueError('disk image is cut short')
        v, = struct.unpack('<Q', v)
        return (v >> 20 << 20) + i if v & 7 == 6 else GAP, block - i
    heads = [(struct.unpack_from('<Q', raw, o + 8)[0], raw[o + 48:o + 64]) for o in (64 << 10, 128 << 10) if raw[o:o + 4] == b'head']
    return Disk(raw, size, where), bool(heads) and any(max(heads)[1])

def system(boot: bytes) -> str:
    """'NTFS', 'exFAT', 'FAT' or '' for the first 512 bytes of a partition."""
    if len(boot) < 512 or boot[510:512] != b'\x55\xaa': return ''
    if boot[3:11] == b'NTFS    ': return 'NTFS'
    if boot[3:11] == b'EXFAT   ': return 'exFAT'
    size, per, spare, fats = struct.unpack_from('<HBHB', boot, 11)
    return 'FAT' if boot[0] in (0xEB, 0xE9) and size in (512, 1024, 2048, 4096) and per and not per & per - 1 and spare and fats in (1, 2) else ''

def partitions(d: Disk) -> list[tuple[int, str]]:
    """[(start in bytes, file system)] of the partitions whose file system is known; the whole disk when it has no table."""
    boot = d.read(0, 512)
    if s := system(boot): return [(0, s)]
    if boot[510:512] != b'\x55\xaa': return []
    out = []; starts = []
    for sec in (512, 4096):
        try: h = d.read(sec, 92)
        except ValueError: continue
        if h[:8] != b'EFI PART': continue
        at, = struct.unpack_from('<Q', h, 72); n, step = struct.unpack_from('<II', h, 80)
        for i in range(min(n, 256) if 128 <= step <= 4096 else 0):
            try: e = d.read(at * sec + i * step, 48)
            except ValueError: break
            if any(e[:16]): starts.append(struct.unpack_from('<Q', e, 32)[0] * sec)
        break
    else:
        def table(at, first):
            b = d.read(at, 512)
            for k in range(446, 510, 16):
                kind, start = b[k + 4], struct.unpack_from('<I', b, k + 8)[0] * 512
                if kind in (5, 15):
                    if start and len(starts) < 64: table((first or 0) + start, first or start)
                elif kind and start: starts.append(at + start)
        try: table(0, 0)
        except (ValueError, RecursionError): pass
    for s in dict.fromkeys(starts):
        try: fs = system(d.read(s, 512))
        except ValueError: continue
        if fs: out.append((s, fs))
    return out

_SKIP = ('system volume information', '$recycle.bin', '.fseventsd', '.spotlight-v100', '.trashes')

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze: children are the files of every partition; their offsets are file offsets of the first byte stored."""
    res = dict(iocs=[], findings=[], children=[], text=None); say = lambda what, lvl='', at=0, seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=seen))
    try:
        if raw[:8] == b'vhdxfile':
            d, log = vhdx(raw)
            if log: say('the disk was not closed properly: its last changes may be missing here', 'info')
        elif b'conectix' in (raw[:8], raw[-512:-504], raw[-511:-503]): d = vhd(raw)
        else: d = flat(raw)
        parts = partitions(d)
    except (ValueError, struct.error) as ex: say(f'NOT OPENED: {ex}'); return res
    if not parts: say('NOT OPENED: no FAT, exFAT or NTFS file system was found (the disk may be encrypted or empty)'); return res
    total = 0
    for start, fs in parts:
        p = d.part(start); reader = ntfs.files if fs == 'NTFS' else fat.files
        try:
            for f in reader(p):
                if f['path'].split('/')[0].lower() in _SKIP or f['path'].rsplit('/', 1)[-1].startswith('._'): continue
                at = max(f['at'], 0)
                if f.get('error'): say(f'NOT OPENED: {f["path"]!r}: {f["error"]}', '', at); continue
                if total + f['size'] > archive.MAX_ALL or len(res['children']) >= archive.MAX_COUNT: say('NOT OPENED: the rest of the files on the disk'); break
                try: data = f['read']()
                except (ValueError, struct.error, IndexError) as ex: say(f'NOT OPENED: {f["path"]!r}: {ex or "damaged"}', '', at); continue
                total += len(data); res['children'].append(dict(name=f['path'], data=data, offset=at, note=f'file on the {fs} disk' + (', hidden' if f['hidden'] else '')))
                if ':' in f['path'] and not f['path'].lower().endswith(':zone.identifier'): say('file hidden in an alternate data stream', 'medium', at, f['path'][:100])
        except (ValueError, struct.error, IndexError) as ex: say(f'NOT OPENED: {fs} file system at {start:#x}: {ex or "damaged"}')
    res['children'] = [c for c in res['children'] if not c['name'].lower().endswith(':zone.identifier')]
    return res
