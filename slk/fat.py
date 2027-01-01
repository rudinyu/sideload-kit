"""Module 7 helper: files of a FAT12, FAT16, FAT32 or exFAT file system. disk: see vdisk.Disk, starting at the partition."""
from __future__ import annotations
import struct
from typing import Iterator

MAX_DIR, MAX_FILES, DEEP = 16 << 20, 20_000, 40

def files(disk) -> Iterator[dict]:
    """{path, size, hidden, at: file offset of the content, read(), error?} for every file that is not deleted. Raises ValueError."""
    b = disk.read(0, 512); ex = b[3:11] == b'EXFAT   '
    if ex:
        fat_at, _, heap, count, root = struct.unpack_from('<5I', b, 80); ss, cs = 1 << b[108], 1 << b[108] + b[109]
        if not 9 <= b[108] <= 12 or b[109] > 25: raise ValueError('damaged file system')
        bits, fixed = 32, None
    else:
        ss, per, spare, fats, slots, small, _, per_fat = struct.unpack_from('<HBHBHHBH', b, 11); big, fat32, _, _, root = struct.unpack_from('<IIHHI', b, 32); cs = ss * per
        if not ss or not per: raise ValueError('damaged file system')
        fat_at, tables = spare, fats * (per_fat or fat32); fixed = None if not slots else ((spare + tables) * ss, slots * 32)
        heap = spare + tables + (slots * 32 + ss - 1) // ss; count = ((small or big) - heap) // per; bits = 12 if count < 4085 else 16 if count < 65525 else 32
        if count < 1: raise ValueError('damaged file system')
    fat = disk.read(fat_at * ss, min((count + 2) * bits // 8 + 1, 64 << 20)); end = {12: 0xFF8, 16: 0xFFF8}.get(bits, 0xFFFFFF8)
    def after(c):
        if bits == 12: v, = struct.unpack_from('<H', fat, c + c // 2); return v >> 4 if c & 1 else v & 0xFFF
        v, = struct.unpack_from('<H' if bits == 16 else '<I', fat, c * bits // 8); return v if ex or bits == 16 else v & 0xFFFFFFF
    place = lambda c: heap * ss + (c - 2) * cs
    def chain(c, size, straight=False):
        """Content that starts at cluster c; size None: until the chain ends (a directory)."""
        out, left, n = [], MAX_DIR if size is None else size, 0
        while left > 0:
            if not 2 <= c < count + 2 or n > count: raise ValueError('damaged cluster chain')
            k = min(cs, left); out.append(disk.read(place(c), k)); left -= k; n += 1
            if left <= 0: break
            c = c + 1 if straight else after(c)
            if size is None and c >= end: break
        return b''.join(out)
    seen, total = set(), 0
    def one(path, c, size, attr, straight=False):
        f = dict(path=path, size=size, hidden=bool(attr & 6), at=-1, read=lambda: chain(c, size, straight) if size else b'')
        if size:
            try: f['at'] = disk.where(place(c))[0]
            except ValueError: f['error'] = 'damaged cluster chain'
        return f
    def folder(data, path, deep):
        nonlocal total
        longname, k = {}, 0
        while k + 32 <= len(data) and data[k]:
            e = data[k:k + 32]; k += 32
            if ex:
                if e[0] != 0x85: continue
                attr, = struct.unpack_from('<H', e, 4); more = [data[k + 32 * i:k + 32 * i + 32] for i in range(e[1])]; k += 32 * e[1]
                st = next((m for m in more if m[:1] == b'\xc0'), None)
                if not st: continue
                name = b''.join(m[2:] for m in more if m[:1] == b'\xc1').decode('utf-16le', 'replace')[:st[3]]; c, size = struct.unpack_from('<IQ', st, 20); straight = bool(st[1] & 2)
            else:
                attr, straight = e[11], False
                if e[0] == 0xE5: longname = {}; continue
                if attr & 63 == 15: longname[e[0] & 63] = e[1:11] + e[14:26] + e[28:32]; continue
                name = b''.join(longname[i] for i in sorted(longname)).decode('utf-16le', 'replace').split('\0')[0]; longname = {}
                if attr & 8 or e[0] == 0x2E: continue
                if not name:
                    a, x = (b'\xe5' + e[1:8] if e[0] == 5 else e[:8]).decode('cp437').rstrip(), e[8:11].decode('cp437').rstrip()
                    a, x = a.lower() if e[12] & 8 else a, x.lower() if e[12] & 16 else x; name = f'{a}.{x}' if x else a
                c = struct.unpack_from('<H', e, 26)[0] | (struct.unpack_from('<H', e, 20)[0] << 16 if bits == 32 else 0); size, = struct.unpack_from('<I', e, 28)
            name = name.replace('/', '_'); total += 1
            if total > MAX_FILES: raise ValueError('too many files')
            if attr & 16:
                if c in seen or deep > DEEP or not c: continue
                seen.add(c)
                try: inner = chain(c, size if ex else None, straight)
                except ValueError as er: yield dict(path=path + name, size=0, hidden=False, at=-1, error=str(er)); continue
                yield from folder(inner, path + name + '/', deep + 1)
            else: yield one(path + name, c, size, attr, straight)
    yield from folder(disk.read(*fixed) if fixed else chain(root, None), '', 0)
