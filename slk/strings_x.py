"""Module 4: string recovery — XOR brute force, static stack strings, emulated stack strings."""
import re
from .disasm import text_instructions, split_functions, engine
from .emu import Emu
from unicorn import UC_HOOK_CODE

PRINT = re.compile(rb'[\x20-\x7e]{5,}')

_GOOD = frozenset(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:\\/_-%')
_KEYS = [(k, bytes(c ^ k for c in range(256)), bytes(c for c in range(256) if 0x20 <= c ^ k < 0x7f), bytes(c for c in range(256) if c ^ k in _GOOD)) for k in range(1, 128)]      # printable text stays printable only with these keys

def xor_bruteforce(data, min_score=0.9, min_len=5):
    """For every printable run try single-byte keys; report (offset, key, plaintext)."""
    out = []
    for m in PRINT.finditer(data):
        x = m.group()
        if len(x) < min_len: continue
        best = None
        for k, table, shown, good in _KEYS:
            if x.translate(None, shown): continue                       # something would not be printable
            sc = 1 - len(x.translate(None, good)) / len(x)
            if best is None or sc > best[0]: best = (sc, k, table)
        if best and best[0] >= min_score:
            o = x.translate(best[2])
            if o.lower() != o.upper(): out.append((m.start(), best[1], o))
    return out

def xor_region(data, key):
    return bytes(c ^ key for c in data)

def emulated_stack_strings(pe, count: int = 50_000, min_len: int = 5, timeout_s: float = 2.0):
    """Run every .text function in isolation and harvest strings left on its stack.

    Every ``call`` (e8 rel32, ff /2, ff /3 — decided by capstone, not raw bytes) is skipped
    and rax/eax is set to a fake heap pointer; the first ``ret`` stops the function. The Emu
    mode follows ``pe.is64`` (x64 or x86 stack-only calling convention). Each function
    is capped at ``count`` instructions and ``timeout_s`` seconds of wall clock.
    Returns [(function_va, bytes)]; wide strings are prefixed with b'W:'. The VA is the start
    of the function the string was seen in (ImageBase-relative RVA = va - pe.base)."""
    ins = text_instructions(pe)
    funcs = split_functions(ins)
    by_addr = {i.address: i for i in ins}
    md = engine(pe.is64, detail=False)
    found = {}
    for f in funcs:
        fa = f[0].address
        e = Emu(avoid=(pe.base, len(pe.img)), mode='x64' if pe.is64 else 'x86')
        e.map_image(pe.img, pe.base)
        def hook(mu, addr, size, ud, e=e):
            i = by_addr.get(addr)
            if i is None:
                i = next(iter(md.disasm(e.rd(addr, min(size, 15)), addr)), None)
                if i is None: return
            if i.mnemonic == 'call':
                mu.reg_write(e.R_AX, e.HEAP + 0x2000); mu.reg_write(e.R_IP, addr + i.size)
            elif i.mnemonic in ('ret', 'retn', 'retf'):
                mu.emu_stop()
        e.mu.hook_add(UC_HOOK_CODE, hook)
        try: e.run_function(fa, [e.HEAP + 0x1000] * 4, count=count, timeout=int(timeout_s * 1_000_000))
        except Exception: pass
        # only the touched part: regex over 4 MB of untouched zeros was >90% of the run time. The one
        # zero put back completes the last UTF-16 character.
        stk = e.rd(e.STACK, e.STACK_SZ).strip(b'\0') + b'\0'
        for m in PRINT.finditer(stk):
            s = m.group()
            if len(s) >= min_len and s not in found: found[s] = fa
        for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % min_len, stk):
            s = b'W:' + m.group().decode('utf-16le').encode()
            if s not in found: found[s] = fa
    return [(va, s) for s, va in found.items()]
