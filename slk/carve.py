"""Module 7 helpers: entropy, embedded-PE carving, header repair."""
import math, collections, struct, re

def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values()) or 0.0     # 'or 0.0' turns -0.0 into 0.0

def entropy_map(b, chunk=0x10000):
    return [(off, round(entropy(b[off:off+chunk]), 2)) for off in range(0, len(b), chunk)]

def find_pe(data):
    """Yield offsets of MZ headers whose e_lfanew points at PE\\0\\0."""
    for m in re.finditer(b'MZ', data):
        o = m.start()
        if o + 0x40 > len(data): continue
        lf = struct.unpack_from('<I', data, o + 0x3c)[0]
        if 0x40 <= lf < 0x1000 and data[o+lf:o+lf+4] == b'PE\0\0': yield o

def looks_like_code_x64(b):
    """Cheap heuristic: common x64 prologue bytes. At least two bytes must fit: a single one (push rbp, a
    bare REX prefix) took about 1 in 130 encrypted containers for code."""
    return b[:4] in (b'H\x89\\$', b'H\x8b\xc4', b'L\x8b\xdc', b'H\x81\xec') or b[:3] in (b'H\x83\xec', b'H\x89L', b'H\x89T', b'@SH', b'@UH') or \
        b[:2] in (b'\x55\x48', b'\x55\x41', b'\x55\x53', b'\x55\x56', b'\x55\x57', b'\x55\x8b', b'@S', b'@U', b'@V', b'@W')

def score_plaintext(b):
    """Lower entropy or recognizable header => higher score."""
    s = 8 - entropy(b[:512])
    if b[:2] == b'MZ': s += 10
    if looks_like_code_x64(b): s += 3
    return s
