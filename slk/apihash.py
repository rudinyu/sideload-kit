"""Module 3: API-hash resolution.

Hash functions are pluggable. Each takes (name: str, seed: int) -> int.
Dictionary of export names lives in data/api_names.txt (one per line); add
module names (kernel32.dll ...) there too, since many loaders hash both.
"""
import re, os
from .disasm import text_instructions

M32 = 0xffffffff
def fnv1a_lower(name, seed=0x811c9dc5, prime=0x1000193):
    h = seed
    for c in name.lower().encode(): h = ((h ^ c) * prime) & M32
    return h
def fnv1a(name, seed=0x811c9dc5, prime=0x1000193):
    h = seed
    for c in name.encode(): h = ((h ^ c) * prime) & M32
    return h
def ror13(name, seed=0, upper=True):
    a = seed
    for c in name.encode():
        a = ((a >> 13) | (a << 19)) & M32
        a = (a + ((c - 0x20) if (upper and c >= 0x61) else c)) & M32
    return a
def ror13_utf16(name, seed=0):
    a = seed
    for c in (name + '\0').encode('utf-16le'):
        a = ((a >> 13) | (a << 19)) & M32; a = (a + c) & M32
    return a
def djb2(name, seed=5381):
    h = seed
    for c in name.encode(): h = (h * 33 + c) & M32
    return h
def crc32(name, seed=0):
    import zlib; return zlib.crc32(name.encode(), seed) & M32

ALGOS = dict(fnv1a_lower=fnv1a_lower, fnv1a=fnv1a, ror13=ror13, ror13_utf16=ror13_utf16, djb2=djb2, crc32=crc32)

def load_names(extra=None):
    p = os.path.join(os.path.dirname(__file__), '..', 'data', 'api_names.txt')
    names = set()
    if os.path.exists(p):
        names |= {l.strip() for l in open(p) if l.strip() and not l.startswith('#')}
    if extra: names |= set(extra)
    names |= {n.replace('Nt', 'Zw', 1) for n in names if n.startswith('Nt')}   # Zw twins
    return names

def resolve(target, names, algo='fnv1a_lower', seed=None, combine_dll=None):
    """Return names whose hash equals target. combine_dll: list of dll names whose
    hash is *added* to the function hash (Metasploit-style)."""
    f = ALGOS[algo]
    out = []
    for n in names:
        if combine_dll:
            for d in combine_dll:
                h = (f(d) + f(n)) & M32
                if h == target: out.append(f"{d}!{n}")
        else:
            h = f(n, seed) if seed is not None else f(n)
            if h == target: out.append(n)
    return out

SEED_RE = re.compile(r'^(r\d+d|e[a-d]x|e[sd]i|ebp), (0x[0-9a-f]{5,8})$')
def scan_seed_cmp_pairs(pe, window=0x200):
    """Find 'mov REG, imm32 ... cmp REG, imm32' pairs in .text -> [(cmp_va, seed, target)]."""
    ins = text_instructions(pe)
    seeds, out = {}, []
    for i in ins:
        m = SEED_RE.match(i.op_str)
        if not m: continue
        reg, imm = m.group(1), int(m.group(2), 16)
        if i.mnemonic == 'mov': seeds[reg] = (imm, i.address)
        elif i.mnemonic == 'cmp' and reg in seeds:
            s, sa = seeds.pop(reg)
            if i.address - sa <= window: out.append((i.address, s, imm))
    return out

IMM_CALL_RE = re.compile(r'^ecx, (0x[0-9a-f]{5,8})$')
def scan_imm_calls(pe, resolver_va):
    """Find 'mov ecx, imm32' immediately preceding 'call resolver_va' -> [(call_va, imm)]."""
    ins = text_instructions(pe); out = []
    for k, i in enumerate(ins):
        if i.mnemonic == 'call' and i.op_str == hex(resolver_va):
            for j in ins[max(0, k-5):k]:
                m = IMM_CALL_RE.match(j.op_str)
                if j.mnemonic == 'mov' and m: out.append((i.address, int(m.group(1), 16)))
    return out
