"""Module 4: string recovery — XOR brute force, static stack strings, emulated stack strings."""
import re
from .disasm import text_instructions, split_functions
from .emu import Emu
from unicorn.x86_const import *

PRINT = re.compile(rb'[\x20-\x7e]{5,}')

def xor_bruteforce(data, min_score=0.9, min_len=5):
    """For every printable run try single-byte keys; report (offset, key, plaintext)."""
    out = []
    good = set(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:\\/_-%')
    for m in PRINT.finditer(data):
        x = m.group()
        if len(x) < min_len: continue
        best = None
        for k in range(1, 256):
            o = bytes(c ^ k for c in x)
            if all(0x20 <= c < 0x7f for c in o):
                sc = sum(c in good for c in o) / len(o)
                if best is None or sc > best[0]: best = (sc, k, o)
        if best and best[0] >= min_score and best[2].lower() != best[2].upper():
            out.append((m.start(), best[1], best[2]))
    return out

def xor_region(data, key):
    return bytes(c ^ key for c in data)

def emulated_stack_strings(pe, count=20000, min_len=5):
    """Run every function in isolation (calls skipped, ret stops), scan the stack for strings."""
    ins = text_instructions(pe)
    funcs = split_functions(ins)
    found = {}
    for f in funcs:
        fa = f[0].address
        e = Emu()
        e.map_image(pe.img, pe.base)
        # skip every call: treat callee as returning a fake pointer
        def hook(mu, addr, size, ud, e=e):
            b = e.rd(addr, min(size, 15))
            if b[:1] == b'\xe8' or (b[:2] in (b'\xff\x15',)) or (len(b) > 1 and b[0] == 0xff and (b[1] & 0x38) == 0x10):
                mu.reg_write(UC_X86_REG_RAX, e.HEAP + 0x2000); mu.reg_write(UC_X86_REG_RIP, addr + size)
            elif b[:1] == b'\xc3' or b[:1] == b'\xc2': mu.emu_stop()
        e.mu.hook_add(1 << 2, hook)  # UC_HOOK_CODE
        try: e.run_function(fa, [e.HEAP + 0x1000] * 4, count=count)
        except Exception: pass
        stk = e.rd(e.STACK, e.STACK_SZ)
        for m in PRINT.finditer(stk):
            s = m.group()
            if len(s) >= min_len and s not in found: found[s] = fa
        for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % min_len, stk):
            s = b'W:' + m.group().decode('utf-16le').encode()
            if s not in found: found[s] = fa
    return [(va, s) for s, va in found.items()]
