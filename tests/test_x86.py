"""P1: x86 (PE32) support — Emu mode='x86' stdcall/cdecl, 32-bit fixture, apihash/strings/triage on 32-bit code."""
import os
from slk import disasm, apihash, strings_x, triage
from slk.emu import Emu
from conftest import bind_iat
from fixtures.pe_writer import (EXPECTED_MNEMONICS_X86, CODE_X86_XOR55, CODE_X86_FNV, X86_XOR33_ITEMS,
                                FNV_SEED, FNV_TARGET)


def test_headers_and_iat(pe86, fx86):
    assert not pe86.is64 and pe86.base == 0x10000000
    assert pe86.pe.OPTIONAL_HEADER.Magic == 0x10b and pe86.pe.FILE_HEADER.Machine == 0x14c
    assert pe86.pe.FILE_HEADER.Characteristics & 0x2000
    names = sorted(f"{i['dll']}!{i['name']}" for i in pe86.imports())
    assert names == ['kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc', 'msvcrt.dll!memcpy']
    for n in names:
        assert pe86.iat_map()[pe86.base + fx86.rvas['iat:' + n]] == n
    slots = sorted(fx86.rvas['iat:' + n] for n in names)
    assert slots[1] - slots[0] == 4                      # 4-byte IAT entries


def test_hand_assembly_disassembles_32bit(pe86, fx86):
    sizes = {'xor55': len(CODE_X86_XOR55), 'fnv': len(CODE_X86_FNV),
             'xor33': sum(6 if isinstance(i, tuple) else len(i) for i in X86_XOR33_ITEMS)}
    for fn, want in EXPECTED_MNEMONICS_X86.items():
        rva = fx86.rvas[fn]
        ins = disasm.disasm(pe86.img, rva, rva + sizes[fn], pe86.base, is64=False)
        assert [i.mnemonic for i in ins] == want, fn
        assert sum(i.size for i in ins) == sizes[fn], fn
    # IAT calls are absolute `call dword ptr [ImageBase+slot]`
    rva = fx86.rvas['xor33']
    calls = [i.op_str for i in disasm.disasm(pe86.img, rva, rva + sizes['xor33'], pe86.base, is64=False) if i.mnemonic == 'call']
    want = ['dword ptr [%#x]' % (pe86.base + fx86.rvas['iat:' + n]) for n in
            ('kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc', 'msvcrt.dll!memcpy', 'msvcrt.dll!memcpy')]
    assert calls == want


def test_xor55_acceptance(pe86, fx86):
    """The brief's acceptance test: mov eax,[esp+4]; xor eax,0x55; ret returns arg ^ 0x55."""
    e = Emu(mode='x86')
    e.map_image(pe86.img, pe86.base)
    assert e.run_function(pe86.base + fx86.rvas['xor55'], [0x1234]) == 0x1234 ^ 0x55
    assert e.fault is None and e.unhandled is None
    assert e.run_function(pe86.base + fx86.rvas['xor55'], [0xffffffff]) == 0xffffffff ^ 0x55


def test_x86_layout_fits_32_bits():
    e = Emu(mode='x86')
    assert e.ptr == 4 and e.RET_MAGIC < 2**32
    assert all(s + z <= 2**32 for _, s, z in e.regions())
    assert e.STACK == Emu.STACK and e.HEAP == Emu.HEAP and e.FAKE == Emu.FAKE


def test_xor33_stdcall_under_emulation(pe86, fx86):
    """stdcall xor33(buf,len) calling HeapAlloc (stdcall, handler pops 12) and memcpy (cdecl) through a 32-bit IAT."""
    e = Emu(mode='x86')
    e.map_image(pe86.img, pe86.base)
    bind_iat(e, pe86)
    src = bytes(range(0x40, 0x60))
    buf = e.alloc(0x1000); e.wr(buf, src)
    eax = e.run_function(pe86.base + fx86.rvas['xor33'], [buf, len(src)])
    assert e.unhandled is None and e.fault is None
    assert eax == len(src)
    assert e.rd(buf, len(src)) == bytes(b ^ 0x33 for b in src)
    assert e.calls == ['kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc', 'msvcrt.dll!memcpy', 'msvcrt.dll!memcpy']
    assert e.pops[[p for p, n in e.names.items() if n == 'kernel32.dll!HeapAlloc'][0]] == 12
    assert e.pops[[p for p, n in e.names.items() if n == 'msvcrt.dll!memcpy'][0]] == 0
    assert e.mu.reg_read(e.R_SP) == Emu.STACK + Emu.STACK_SZ // 2 + 4 + 8   # ret 8 popped its args cleanly


def test_x86_args_and_ret_pop(pe86):
    """arg(n) reads [esp+4+4n]; ret(val, pop=n) drops n extra bytes (explicit override of the stdcall table)."""
    e = Emu(mode='x86')
    e.map_image(pe86.img, pe86.base)
    seen = {}
    def h(em):
        seen['args'] = [em.arg(i) for i in range(3)]; em.ret(0x77, pop=8)
    p = e.fake_ptr('x!custom'); e.on(p, 'x!custom', h)
    # tiny trampoline in FAKE page? no — just call the handler address directly from run_function
    e._prep([0x11, 0x22, 0x33]); e.stop_va = e.RET_MAGIC
    e.mu.reg_write(e.R_IP, p)
    e.mu.emu_start(p, e.RET_MAGIC, count=10)
    assert seen['args'] == [0x11, 0x22, 0x33]
    assert e.mu.reg_read(e.R_AX) == 0x77
    assert e.mu.reg_read(e.R_SP) == Emu.STACK + Emu.STACK_SZ // 2 + 4 + 8


def test_unhandled_api_stops_x86(pe86, fx86):
    e = Emu(mode='x86')
    e.map_image(pe86.img, pe86.base)
    for slot_va, name in pe86.iat_map().items():
        e.wrptr(slot_va, e.fake_ptr(name))       # fake pointer, NO handler
    buf = e.alloc(0x1000)
    e.run_function(pe86.base + fx86.rvas['xor33'], [buf, 4])
    assert e.unhandled == 'kernel32.dll!GetProcessHeap'
    assert e.calls == []


def test_scan_seed_cmp_pairs_32bit(pe86, fx86):
    pairs = apihash.scan_seed_cmp_pairs(pe86)
    hits = [(va, s, t) for va, s, t in pairs if s == FNV_SEED and t == FNV_TARGET]
    assert len(hits) == 1
    fn = fx86.rvas['fnv']
    assert pe86.base + fn < hits[0][0] < pe86.base + fn + 0x40
    assert apihash.resolve(FNV_TARGET, apihash.load_names(['LoadLibraryA']), 'fnv1a_lower', FNV_SEED) == ['LoadLibraryA']


def test_emulated_stack_strings_x86(pe86):
    res = strings_x.emulated_stack_strings(pe86, count=20_000, timeout_s=1.0)
    assert all(isinstance(va, int) and isinstance(s, bytes) for va, s in res)


def test_xor_bruteforce_x86_rdata(pe86, fx86):
    from fixtures.pe_writer import XOR_PLAIN, XOR_KEY
    s = pe86.section('.rdata')
    hits = strings_x.xor_bruteforce(pe86.read(s.VirtualAddress, s.Misc_VirtualSize))
    assert (fx86.rvas['xor_string'] - s.VirtualAddress, XOR_KEY, XOR_PLAIN) in hits


def test_triage_x86(fx86_path):
    rec = triage.triage_file(fx86_path)
    assert rec['type'] == 'dll' and rec['arch'] == 'x86'
    assert rec['signature']['status'] == 'unsigned' and rec['exports']['module'] == 'fixture32.dll'
    assert rec['flags'] == []


def test_fs_points_at_teb_x86():
    """x86 code reads the TEB through fs:; the harness installs a GDT entry for it (FS_BASE is a no-op in 32-bit)."""
    e = Emu(mode='x86')
    e.wr32(e.TEB + 0x18, 0xfeedface)
    page = 0x00400000
    e.mu.mem_map(page, 0x1000)
    e.wr(page, bytes.fromhex('64A118000000' 'C3'))    # mov eax, fs:[0x18] ; ret
    assert e.run_function(page, []) == 0xfeedface
    assert e.fault is None
