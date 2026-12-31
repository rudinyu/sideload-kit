"""Module 7 helper (next to carve.py): guess the *structure* of an unknown container.

Given a high-entropy blob it tries, cheaply and in order: a single-byte-XOR'd length table at
the start of the file, a plain size prefix, an x64 unpacker stub in front of the payload, an
ISO 9660 image, and finally an entropy profile. It only guesses where the pieces are; decrypting
them stays in families/ (the drivers know the cipher). Every number reported is a FILE OFFSET.
"""
from __future__ import annotations
import struct
from . import carve

SMALL_TRAILER = 8192          # bytes allowed after the last blob before a table is only 'loose'
_WIDTHS = ((4, '<I'), (2, '<H'), (8, '<Q'))


def _xor_tables(data: bytes, max_table: int) -> list[dict]:
    """Try every single-byte XOR key on the first max_table bytes, read them as N little-endian
    sizes (uint32 any fit; uint16/uint64 only on an exact fit) and keep the plausible tables."""
    n_total, hdr_raw = len(data), data[:max_table]
    small = max(64, min(SMALL_TRAILER, n_total // 8))
    out = []
    for key in range(256):
        hdr = bytes(c ^ key for c in hdr_raw)
        for width, fmt in _WIDTHS:
            for n in range(1, max_table // width + 1):
                hlen = n * width
                sizes = list(struct.unpack_from('<%d%s' % (n, fmt[1]), hdr, 0))
                if not all(0 < s < n_total for s in sizes): continue
                trailer = n_total - hlen - sum(sizes)
                if trailer < 0: continue
                if width != 4 and trailer != 0: continue
                if trailer == 0: score, fit = 100.0, 'exact fit'
                elif trailer <= small: score, fit = 80.0 - 10.0 * trailer / small, 'small trailer'
                else: score, fit = (30.0 if n == 1 else 40.0), 'loose (sizes fit, large trailer)'
                score -= 0.1 * n
                rest = hdr[hlen:]
                if rest and not any(rest): score += 5.0; fit += ', header padding zero'
                offs, o = [], hlen
                for s in sizes: offs.append(o); o += s
                out.append(dict(kind='xor_len_table', xor=key, width=width, entries=n, header_len=hlen,
                                sizes=sizes, trailer=trailer, blob_offsets=offs, score=round(score, 2),
                                note=f'{fit}; header = {n} x uint{width*8} LE lengths XOR {key:#04x}'))
    return out


def _payload_start(data: bytes, thr: float = 7.5, win: int = 0x1000) -> int | None:
    for off in range(0, len(data), win):
        if carve.entropy(data[off:off + win]) > thr: return off
    return None


def guess(data: bytes, max_table: int = 16, min_entropy: float = 7.5) -> list[dict]:
    """Candidate structures for an unknown blob, best first; an 'entropy_profile' entry is always last.

    Kinds: xor_len_table (xor, width, entries, header_len, sizes, trailer, blob_offsets),
    size_prefix, x64_stub (payload_start_guess), iso9660, entropy_profile (windows, overall).
    Each carries score (higher = more plausible) and low_entropy=True when the whole file is
    below min_entropy (then a length table is less likely to mean encryption). Offsets are file offsets.
    """
    n = len(data)
    overall = round(carve.entropy(data), 3)
    low = overall < min_entropy
    cands: list[dict] = []
    if n >= 8:
        cands += _xor_tables(data, min(max_table, n))
        for skip in (4, 8):
            if struct.unpack_from('<I', data, 0)[0] == n - skip:
                cands.append(dict(kind='size_prefix', header_len=skip, payload_offset=skip, size=n - skip, score=90.0,
                                  note=f'leading uint32 == len-{skip}'))
    if carve.looks_like_code_x64(data[:8]):
        cands.append(dict(kind='x64_stub', payload_start_guess=_payload_start(data), score=70.0,
                          note='unpacker stub precedes payload; emulate (see rainmeter_bin)'))
    if data[0x8001:0x8006] == b'CD001':
        cands.append(dict(kind='iso9660', marker_offset=0x8001, score=95.0,
                          note='ISO 9660 image: extract files from the image first'))
    cands.sort(key=lambda c: (-c['score'], c.get('entries', 0)))
    cands.append(dict(kind='entropy_profile', overall=overall, windows=carve.entropy_map(data, 0x10000), score=0.0,
                      note='per-64KB entropy' + (' (low overall entropy: probably not encrypted)' if low else '')))
    for c in cands: c['low_entropy'] = low
    return cands


def summary(c: dict) -> str:
    """One-phrase description of a candidate (what the header is), for tables."""
    k = c['kind']
    if k == 'xor_len_table':
        return f'{c["entries"]} x uint{c["width"]*8} length table XOR {c["xor"]:#04x}, trailer {c["trailer"]} B'
    if k == 'size_prefix': return f'uint32 size prefix ({c["size"]} B payload)'
    if k == 'x64_stub': return 'x64 code stub + payload'
    if k == 'iso9660': return 'ISO 9660 image'
    if k == 'entropy_profile':
        e = [w for _, w in c['windows']]
        return f'entropy overall {c["overall"]}, windows {min(e):.2f}..{max(e):.2f}' if e else f'entropy {c["overall"]}'
    return k


def locate(c: dict) -> str:
    """Where the pieces are, as hex file offsets."""
    k = c['kind']
    if k == 'xor_len_table':
        return f'header 0x0-{c["header_len"]:#x}; blobs @ ' + ', '.join(f'{o:#x}' for o in c['blob_offsets'])
    if k == 'size_prefix': return f'payload @ {c["payload_offset"]:#x}'
    if k == 'x64_stub':
        p = c.get('payload_start_guess')
        return 'stub @ 0x0' + (f'; high-entropy payload from ~{p:#x}' if p is not None else '')
    if k == 'iso9660': return f'CD001 @ {c["marker_offset"]:#x}'
    if k == 'entropy_profile': return ' '.join(f'{o:#x}:{e}' for o, e in c['windows'][:8]) + (' ...' if len(c['windows']) > 8 else '')
    return '-'


def describe(cands: list[dict]) -> str:
    """Markdown bullet list, one candidate per line (score, what, where, note)."""
    return '\n'.join(f'- [{c["score"]:.1f}] {c["kind"]}: {summary(c)} — {locate(c)} — {c["note"]}' for c in cands) or '- no candidates'
