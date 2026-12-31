"""Family module: Rainmeter.dll (rustdll.dll template, ordinal 8 = run) + Rainmeter.bin.

Step 1  unpack:  emulate the BIN's ror13-hashed stub until it calls the inner DLL entry,
                 dump the mapped image (MZ/PE signatures stripped; e_lfanew 0x110).
Step 2  config:  locate the 0xA94 config blob (xref with 'cmp rdx,0xa94'), emulate only
                 the decrypt routine with HeapAlloc/memcpy served in Python, parse fields.
"""
import sys, os, struct, argparse, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from slk.pe_load import PEImage
from slk.emu import Emu, BUILTIN
from slk.apihash import ror13, load_names, scan_imm_calls, resolve
from slk.disasm import engine, text_instructions, rip_target
from slk.carve import entropy
from unicorn.x86_const import *

def find_resolver(d: bytes, window: int = 0x1000) -> tuple[int | None, int | None]:
    """ror13 resolver = the function that calls the hash routine (the one containing 'ror eax, 0xd').
    Scans the first ``window`` bytes of the BIN (file offsets == emulated offsets from BIN base).
    Returns (resolver_off, hashfn_off); either is None when not found — pass --resolver-off then."""
    md = engine(); ins = list(md.disasm(d[:window], 0))
    starts = [0] + [ins[k+1].address for k, i in enumerate(ins) if i.mnemonic == 'int3' and k + 1 < len(ins) and ins[k+1].mnemonic != 'int3']
    def fstart(a): return max(s for s in starts if s <= a)
    ror = next((i.address for i in ins if i.mnemonic == 'ror' and i.op_str == 'eax, 0xd'), None)
    if ror is None: return None, None
    hashfn = fstart(ror)
    callers = [i.address for i in ins if i.mnemonic == 'call' and i.op_str == hex(hashfn)]
    if not callers: return None, hashfn
    return fstart(callers[0]), hashfn

def is_candidate(raw: bytes) -> bool:
    """Byte-level test for this container: not a PE and starts with x64 code (the ror13 stub)."""
    from slk.carve import looks_like_code_x64
    return len(raw) > 0x1000 and raw[:2] != b'MZ' and looks_like_code_x64(raw[:8])

def unpack(bin_path: str, out_dir: str, entry_off: int | None = None, resolver_off: int | None = None,
           window: int = 0x1000) -> dict:
    """Emulate the BIN's stub until it calls the inner DLL entry and dump that image.
    entry_off / resolver_off are file offsets into the BIN (default: 0 and auto-detected).
    Returns {path, base (VA the inner image was mapped at by the stub), entry (VA), size,
    imports_resolved, resolver_off, hashfn_off, entry_off} — all offsets are BIN file offsets."""
    d = open(bin_path, 'rb').read()
    BIN = 0x10000000
    e = Emu(); e.map_image(d, BIN)
    names = load_names()
    resolver, hashfn = resolver_off, None
    if resolver is None:
        resolver, hashfn = find_resolver(d, window)
        print(f'ror13 resolver detected at BIN offset {resolver:#x}' if resolver is not None else 'ror13 resolver NOT detected',
              f'(hash fn {hashfn:#x})' if hashfn is not None else '')
    else:
        print(f'ror13 resolver offset overridden: {resolver:#x}')
    if resolver is None: raise SystemExit('resolver not found in first %#x bytes; pass --resolver-off (and --window)' % window)
    dlls = ['kernel32.dll', 'ntdll.dll', 'kernelbase.dll']
    def resolve_hook(em):
        hv = em.reg(UC_X86_REG_ECX)
        hit = resolve(hv, names, 'ror13', None, dlls)      # cached table: dll-hash + name-hash (Metasploit style)
        if not hit:
            em.unhandled = 'ror13 hash %#x (not in the dictionary)' % hv
            print('unknown', em.unhandled, '-> stop'); em.mu.emu_stop(); return
        name = hit[0]; short = name.split('!')[1]
        va = em.fake_ptr(name); em.on(va, name, BUILTIN.get(short))      # no built-in handler -> calling it stops
        em.ret(va)
    e.on(BIN + resolver, 'resolver', resolve_hook)
    # stop when the stub does 'call rax' with rax outside the BIN and inside an allocation (the inner DLL entry)
    state = {}
    def hook(mu, addr, size, ud):
        if BIN <= addr < BIN + 0x100000:
            b = e.rd(addr, 2)
            if b == b'\xff\xd0':        # call rax
                rax = mu.reg_read(UC_X86_REG_RAX)
                if any(a <= rax < a + s for a, s in e.allocs):
                    state['entry'] = rax; state['base'] = mu.reg_read(UC_X86_REG_RBX); mu.emu_stop()
    e.mu.hook_add(1 << 2, hook)
    # entry: first function (offset 0) takes a context pointer and calls main
    e.run_function(BIN + (entry_off or 0), [e.TEB + 0x1000])
    if 'entry' not in state: raise SystemExit('did not reach inner entry (%s); calls=%s' % (e.stop_reason() or 'stub returned', e.calls[-10:]))
    base = state['base']
    # find the allocation holding base
    alloc = next((a, s) for a, s in e.allocs if a <= base < a + s)
    img = e.rd(base, alloc[0] + alloc[1] - base)
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, 'inner_mapped.bin'); open(p, 'wb').write(img)
    nimp = len([n for n in e.names.values() if not n.startswith('hmod')])
    print(f'inner DLL mapped at {base:#x}, entry {state["entry"]:#x}, {len(img)} bytes -> {p}')
    print('imports resolved by stub:', nimp)
    return dict(path=p, base=base, entry=state['entry'], size=len(img), imports_resolved=nimp,
                resolver_off=resolver, hashfn_off=hashfn, entry_off=entry_off or 0)

def decrypt_config(mapped_path: str, base: int, out_dir: str, cfg_len: int = 0xa94) -> tuple[bytes, dict]:
    """Find the config blob (xref of 'cmp rdx, cfg_len') in the mapped inner DLL and emulate only its
    decrypt routine with heap/memcpy imports served in Python. Returns (plaintext, info) where info =
    {rva (config blob RVA), len, decrypt_entry_va, decrypt_entry_rva, imports_hit, path, entropy}."""
    pe = PEImage(mapped_path, mapped=True, base=base)
    ins = text_instructions(pe)
    # locate: 'cmp rdx, 0xa94' near a 'lea rax,[rip+X]' pointing into .data  => config blob
    cfg_rva = None
    for k, i in enumerate(ins):
        if i.mnemonic == 'cmp' and i.op_str == f'rdx, {hex(cfg_len)}':
            for j in ins[max(0, k-6):k]:
                t = rip_target(j)
                if t and j.mnemonic == 'lea': cfg_rva = t - pe.base
            if cfg_rva: break
    if cfg_rva is None: raise SystemExit('config blob xref not found')
    # decrypt entry: first 'call' after the 01 02 03 04 check whose target is called with (rcx=buf, rdx=len) — take the 2nd call after the cmp
    k0 = next(k for k, i in enumerate(ins) if i.mnemonic == 'cmp' and i.op_str == f'rdx, {hex(cfg_len)}')
    calls = [i for i in ins[k0:k0+60] if i.mnemonic == 'call' and i.op_str.startswith('0x')]
    dec_va = int(calls[1].op_str, 16)
    print(f'config blob RVA {cfg_rva:#x} len {cfg_len:#x}; decrypt entry {dec_va:#x} (RVA {dec_va - pe.base:#x})')
    e = Emu(avoid=(pe.base, len(pe.img))); e.map_image(pe.img, pe.base)
    e.on_many(pe.iat_values())
    buf = e.alloc(0x2000); e.wr(buf, pe.read(cfg_rva, cfg_len))
    e.run_function(dec_va, [buf, cfg_len])
    if e.stop_reason(): raise SystemExit('config decrypt stopped early: %s' % e.stop_reason())
    out = e.rd(buf, cfg_len)
    print('imports hit:', sorted(set(e.calls)), 'entropy %.2f' % entropy(out))
    p = os.path.join(out_dir, 'config_dec.bin'); open(p, 'wb').write(out)
    return out, dict(rva=cfg_rva, len=cfg_len, decrypt_entry_va=dec_va, decrypt_entry_rva=dec_va - pe.base,
                     imports_hit=sorted(set(e.calls)), path=p, entropy=round(entropy(out), 2))

def parse_config(d: bytes) -> dict:
    """Split the decrypted 0xA94-byte config into fields (offsets are into the plaintext blob)."""
    def cs(o, n=256): return d[o:o+n].split(b'\0')[0].decode(errors='replace')
    def ws(o, n=256): return d[o:o+n*2].decode('utf-16le', errors='replace').split('\0')[0]
    cfg = dict(c2=[], group=ws(0x430), version=ws(0x630), service_name=ws(0x670), display_name=ws(0x6D4),
               description=ws(0x738), install_dir=ws(0x864), host_exe=ws(0x92C), dll=ws(0x990), payload=ws(0x9F4),
               flags=[hex(x) for x in struct.unpack_from('<5I', d, 0xa80)])
    for o in (0x000, 0x10C, 0x218, 0x324):
        cfg['c2'].append(dict(host=cs(o), port=struct.unpack_from('<H', d, o+0x100)[0], proto=ws(o+0x102, 4)))
    return cfg

def analyze(container_path: str, out_dir: str, entry_off: int | None = None, resolver_off: int | None = None,
            window: int = 0x1000) -> dict:
    """unpack -> decrypt_config -> parse_config as one call (what main() does). Returns a JSON-friendly
    dict: family, container, resolver_off/hashfn_off (BIN file offsets), inner={path, base, entry, size,
    imports_resolved}, config={rva, len, decrypt_entry_va, decrypt_entry_rva, imports_hit, path},
    parsed=parse_config(...), stages=[rows for the decryption-stage table]."""
    u = unpack(container_path, out_dir, entry_off=entry_off, resolver_off=resolver_off, window=window)
    cfg, ci = decrypt_config(u['path'], u['base'], out_dir)
    name = os.path.basename(container_path)
    stages = [dict(stage='stub unpack (inner DLL)', input=f'{name}+{u["entry_off"]:#x}',
                   cipher='ror13-hashed stub, emulated to its "call rax" into the inner image',
                   key_source=f'resolver @ {name}+{u["resolver_off"]:#x}', output=u['path'],
                   location=f'mapped at {u["base"]:#x}, entry {u["entry"]:#x}, {u["imports_resolved"]} imports'),
              dict(stage='config decrypt', input=f'inner RVA {ci["rva"]:#x} ({ci["len"]:#x} bytes)',
                   cipher=f'routine at inner RVA {ci["decrypt_entry_rva"]:#x} emulated; imports: ' + ', '.join(ci['imports_hit']),
                   key_source='inside the routine', output=ci['path'], location=f'entropy {ci["entropy"]:.2f}')]
    return dict(family='rainmeter_bin', container=container_path, resolver_off=u['resolver_off'], hashfn_off=u['hashfn_off'],
                inner={k: u[k] for k in ('path', 'base', 'entry', 'size', 'imports_resolved')},
                config=ci, parsed=parse_config(cfg), stages=stages)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('bin'); ap.add_argument('-o', '--out', default='out_rainmeter')
    ap.add_argument('--resolver-off', type=lambda x: int(x, 0), help='BIN file offset of the ror13 resolver (skip detection)')
    ap.add_argument('--entry-off', type=lambda x: int(x, 0), help='BIN file offset to start emulating at (default 0)')
    ap.add_argument('--window', type=lambda x: int(x, 0), default=0x1000, help='bytes scanned for the ror13 stub')
    a = ap.parse_args()
    r = analyze(a.bin, a.out, entry_off=a.entry_off, resolver_off=a.resolver_off, window=a.window)
    import json; print(json.dumps(r['parsed'], ensure_ascii=False, indent=2))
if __name__ == '__main__': main()
