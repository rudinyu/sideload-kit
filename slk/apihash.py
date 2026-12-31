"""Module 3: API-hash resolution.

Hash functions are pluggable. Each takes (name: str, seed: int) -> int.
Dictionary of export names lives in slk/data/api_names.txt (one per line); add
module names (kernel32.dll ...) there too, since many loaders hash both.
"""
import re, os
from typing import Iterable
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

DEFAULT_NAMES_PATH = os.path.join(os.path.dirname(__file__), 'data', 'api_names.txt')

def load_names(extra: Iterable[str] | None = None, path: str | None = None) -> set[str]:
    """Export-name dictionary: slk/data/api_names.txt (or `path`) plus `extra`; Nt* names get Zw twins.
    Comment lines (#...) and blanks are skipped."""
    p = path or DEFAULT_NAMES_PATH
    names: set[str] = set()
    if os.path.exists(p):
        names |= {l.strip() for l in open(p, encoding='utf-8') if l.strip() and not l.startswith('#')}
    if extra: names |= set(extra)
    names |= {n.replace('Nt', 'Zw', 1) for n in names if n.startswith('Nt')}   # Zw twins
    return names

# --- resolution --------------------------------------------------------------------------
# One table per (algo, seed, combine_dll, names): hashing the whole dictionary once makes each
# resolve() a dict lookup instead of len(names) hash computations per call site.
_TABLES: dict[tuple, dict[int, list[str]]] = {}

def build_table(names: Iterable[str], algo: str = 'fnv1a_lower', seed: int | None = None,
                combine_dll: Iterable[str] | None = None) -> dict[int, list[str]]:
    """Hash every name once -> {hash: [names]} (sorted lists, so output is deterministic).
    combine_dll: dll names whose hash is *added* to the function hash (Metasploit-style);
    entries are then 'dll!name'. Cached per (algo, seed, tuple(combine_dll), frozenset(names))."""
    key = (algo, seed, tuple(combine_dll) if combine_dll else None, frozenset(names))
    t = _TABLES.get(key)
    if t is not None: return t
    f = ALGOS[algo]
    t = {}
    for n in sorted(key[3]):
        if key[2]:
            for d in key[2]:
                t.setdefault((f(d) + f(n)) & M32, []).append(f"{d}!{n}")
        else:
            t.setdefault(f(n, seed) if seed is not None else f(n), []).append(n)
    _TABLES[key] = t
    return t

def clear_cache() -> None:
    """Drop every cached hash table (e.g. after ALGOS is monkeypatched)."""
    _TABLES.clear()

def resolve(target: int, names: Iterable[str], algo: str = 'fnv1a_lower', seed: int | None = None,
            combine_dll: Iterable[str] | None = None) -> list[str]:
    """Names whose hash equals target (a 32-bit immediate from the sample); [] if none.
    combine_dll: list of dll names whose hash is *added* to the function hash (Metasploit-style),
    results are then 'dll!name'. Uses build_table()'s cache."""
    return list(build_table(names, algo, seed, combine_dll).get(target, []))

SEED_RE = re.compile(r'^(r\d+d|e[a-d]x|e[sd]i|ebp), (0x[0-9a-f]{5,8})$')
def scan_seed_cmp_sites(pe, window: int = 0x200) -> list[dict]:
    """Find 'mov REG, imm32 ... cmp REG, imm32' pairs in .text (the seed/target of an inlined hash loop).
    Returns [{mov_va, cmp_va, seed, target, reg, mov_bytes, cmp_bytes}] with the raw instruction bytes,
    so a signature can be built from them; VAs are ImageBase + RVA."""
    ins = text_instructions(pe)
    seeds, out = {}, []
    for i in ins:
        m = SEED_RE.match(i.op_str)
        if not m: continue
        reg, imm = m.group(1), int(m.group(2), 16)
        if i.mnemonic == 'mov': seeds[reg] = (imm, i)
        elif i.mnemonic == 'cmp' and reg in seeds:
            s, mv = seeds.pop(reg)
            if i.address - mv.address <= window:
                out.append(dict(mov_va=mv.address, cmp_va=i.address, seed=s, target=imm, reg=reg,
                                mov_bytes=bytes(mv.bytes), cmp_bytes=bytes(i.bytes)))
    return out

def scan_seed_cmp_pairs(pe, window: int = 0x200) -> list[tuple[int, int, int]]:
    """Compatibility wrapper over scan_seed_cmp_sites: [(cmp_va, seed, target)]."""
    return [(s['cmp_va'], s['seed'], s['target']) for s in scan_seed_cmp_sites(pe, window)]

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
