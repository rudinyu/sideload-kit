"""Minimal from-scratch PE writer for test fixtures (bytes only: no assembler, no new deps).

Builds a tiny DLL whose ``.text`` holds hand-assembled functions, ``.rdata`` holds an
XOR-obfuscated string plus import/export tables and ``.data`` holds filler.
Conventions: every address returned is an RVA (offset from ImageBase); the file
offset of an RVA is ``rva - section.VirtualAddress + section.PointerToRawData``.
Nothing here is ever executed natively; the emulator tests run ``xor33`` under Unicorn.
"""
from __future__ import annotations
import struct, time
from dataclasses import dataclass, field

SECT_ALIGN, FILE_ALIGN = 0x1000, 0x200
TEXT_RVA, RDATA_RVA, DATA_RVA = 0x1000, 0x2000, 0x3000
IMAGE_BASE_X64 = 0x180000000
IMAGE_BASE_X86 = 0x10000000


def _align(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


class Blob:
    """Bump allocator for one section: append bytes and get back their RVA."""

    def __init__(self, rva: int) -> None:
        self.rva, self.buf = rva, bytearray()

    def add(self, b: bytes, align: int = 1) -> int:
        """Append ``b`` (padded to ``align``) and return its RVA."""
        while len(self.buf) % align:
            self.buf.append(0)
        r = self.rva + len(self.buf)
        self.buf += b
        return r

    def patch(self, rva: int, b: bytes) -> None:
        o = rva - self.rva
        self.buf[o:o + len(b)] = b


@dataclass
class Fixture:
    """Result of a builder: the file bytes, the RVA of every interesting item, the ImageBase."""
    data: bytes
    rvas: dict[str, int] = field(default_factory=dict)
    base: int = 0

    def write(self, path) -> str:
        """Write the PE to ``path`` and return it as a string."""
        with open(path, 'wb') as f:
            f.write(self.data)
        return str(path)


# ---- tables -----------------------------------------------------------------------
def add_imports(rd: Blob, dlls: dict[str, list[str]], is64: bool) -> dict:
    """Emit descriptors + ILT + IAT + hint/name strings into ``rd``.
    IAT slots are left equal to the ILT (name RVAs), as in a file on disk.
    Returns dict(dir=(rva,size), iat=(rva,size), slots={'dll!name': slot_rva})."""
    tw = 8 if is64 else 4
    fmt = '<Q' if is64 else '<I'
    desc_rva = rd.add(b'\0' * 20 * (len(dlls) + 1), align=4)
    ilt, iat, slots, names = {}, {}, {}, {}
    for dll, fns in dlls.items():
        ilt[dll] = rd.add(b'\0' * tw * (len(fns) + 1), align=tw)
    iat_rva = None
    for dll, fns in dlls.items():
        iat[dll] = rd.add(b'\0' * tw * (len(fns) + 1), align=tw)
        iat_rva = iat_rva if iat_rva is not None else iat[dll]
        for k, fn in enumerate(fns):
            slots[f'{dll}!{fn}'] = iat[dll] + k * tw
    iat_size = rd.rva + len(rd.buf) - iat_rva
    for dll, fns in dlls.items():
        for k, fn in enumerate(fns):
            hn = rd.add(b'\0\0' + fn.encode() + b'\0', align=2)
            rd.patch(ilt[dll] + k * tw, struct.pack(fmt, hn))
            rd.patch(iat[dll] + k * tw, struct.pack(fmt, hn))
    for dll in dlls:
        names[dll] = rd.add(dll.encode() + b'\0')
    for n, dll in enumerate(dlls):
        rd.patch(desc_rva + 20 * n, struct.pack('<IIIII', ilt[dll], 0, 0, names[dll], iat[dll]))
    return dict(dir=(desc_rva, 20 * (len(dlls) + 1)), iat=(iat_rva, iat_size), slots=slots)


def add_exports(rd: Blob, module: str, funcs: dict[str, int]) -> tuple[int, int]:
    """Emit an export directory for ``funcs`` (name -> RVA; names must be sorted). Returns (rva, size)."""
    names = list(funcs)
    assert names == sorted(names), 'export names must be sorted for binary search'
    ed = rd.add(b'\0' * 40, align=4)
    eat = rd.add(struct.pack('<%dI' % len(names), *funcs.values()), align=4)
    ent = rd.add(b'\0' * 4 * len(names), align=4)
    eot = rd.add(struct.pack('<%dH' % len(names), *range(len(names))), align=2)
    mod = rd.add(module.encode() + b'\0')
    for k, n in enumerate(names):
        rd.patch(ent + 4 * k, struct.pack('<I', rd.add(n.encode() + b'\0')))
    rd.patch(ed, struct.pack('<IIHHIIIIIII', 0, int(time.time()), 0, 0, mod, 1, len(names), len(names), eat, ent, eot))
    return ed, rd.rva + len(rd.buf) - ed


# ---- headers ----------------------------------------------------------------------
def build_pe(sections: list[tuple[bytes, Blob, int]], base: int, is64: bool = True,
             dirs: dict[int, tuple[int, int]] | None = None, entry: int = 0) -> bytes:
    """Assemble headers + sections into PE bytes. ``dirs`` maps data-directory index -> (rva, size)."""
    dirs = dirs or {}
    nsec = len(sections)
    opt_size = 0xF0 if is64 else 0xE0
    hdr_size = _align(0x40 + 4 + 20 + opt_size + 40 * nsec, FILE_ALIGN)
    raw_ptr, sec_hdrs, body, size_code, size_data = hdr_size, b'', b'', 0, 0
    for name, blob, chars in sections:
        raw = bytes(blob.buf).ljust(_align(len(blob.buf), FILE_ALIGN), b'\0')
        sec_hdrs += struct.pack('<8sIIIIIIHHI', name, len(blob.buf), blob.rva, len(raw), raw_ptr, 0, 0, 0, 0, chars)
        body += raw; raw_ptr += len(raw)
        if chars & 0x20: size_code += len(raw)
        else: size_data += len(raw)
    size_image = _align(sections[-1][1].rva + len(sections[-1][1].buf), SECT_ALIGN)
    dd = b''.join(struct.pack('<II', *dirs.get(i, (0, 0))) for i in range(16))
    if is64:
        opt = struct.pack('<HBBIIIII', 0x20B, 14, 0, size_code, size_data, 0, entry, TEXT_RVA)
        opt += struct.pack('<QIIHHHHHHIIIIHHQQQQII', base, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
                           size_image, hdr_size, 0, 2, 0x160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt = struct.pack('<HBBIIIIII', 0x10B, 14, 0, size_code, size_data, 0, entry, TEXT_RVA, RDATA_RVA)
        opt += struct.pack('<IIIHHHHHHIIIIHHIIIIII', base, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
                           size_image, hdr_size, 0, 2, 0x140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += dd
    assert len(opt) == opt_size
    coff = struct.pack('<HHIIIHH', 0x8664 if is64 else 0x14c, nsec, int(time.time()), 0, 0, opt_size,
                       0x2002 | (0x20 if is64 else 0x100))          # EXECUTABLE | DLL | (LARGE_ADDRESS_AWARE | 32BIT)
    dos = b'MZ' + b'\0' * 0x3a + struct.pack('<I', 0x40)
    hdr = (dos + b'PE\0\0' + coff + opt + sec_hdrs).ljust(hdr_size, b'\0')
    return hdr + body


# ---- hand-assembled x64 functions -------------------------------------------------
XOR_PLAIN = b'http://fixture.example/c2'
XOR_KEY = 0x5A
FNV_SEED, FNV_TARGET = 0x811c9dc5, 0x4dbc712f      # fnv1a_lower('LoadLibraryA')

CODE_FNV = bytes.fromhex(              # fnv1a(rcx) == TARGET ? 1 : 0      (apihash seed/cmp pair)
    '41B8C59D1C81'   # mov r8d, 0x811c9dc5
    '0FB601'         # loop: movzx eax, byte ptr [rcx]
    '84C0'           # test al, al
    '740F'           # je done
    '4131C0'         # xor r8d, eax
    '4569C093010001' # imul r8d, r8d, 0x1000193
    '48FFC1'         # inc rcx
    'EBEA'           # jmp loop
    '4181F82F71BC4D' # done: cmp r8d, 0x4dbc712f   (imm32 little-endian)
    '0F94C0'         # sete al
    '0FB6C0'         # movzx eax, al
    'C3')            # ret
MN_FNV = ['mov', 'movzx', 'test', 'je', 'xor', 'imul', 'inc', 'jmp', 'cmp', 'sete', 'movzx', 'ret']

CODE_ROT = bytes.fromhex(              # mixing with ChaCha-VARIANT rotations 16/21/24/27 (crypto_id hint)
    '89C8'           # mov eax, ecx
    'C1C810'         # ror eax, 0x10
    '01D0'           # add eax, edx
    'C1C815'         # ror eax, 0x15
    '31D0'           # xor eax, edx
    'C1C818'         # ror eax, 0x18
    '01D0'           # add eax, edx
    'C1C81B'         # ror eax, 0x1b
    'C1C007'         # rol eax, 7
    'C3')            # ret
MN_ROT = ['mov', 'ror', 'add', 'ror', 'xor', 'ror', 'add', 'ror', 'rol', 'ret']

# xor33(rcx=buf, rdx=len): tmp = HeapAlloc(GetProcessHeap(), 0, len); memcpy(tmp, buf, len);
#                           tmp[i] ^= 0x33; memcpy(buf, tmp, len); return len
# ('call', name) items become 'call qword ptr [rip+disp32]' through the IAT slot of that name.
XOR33_ITEMS: list = [
    bytes.fromhex('53'),             # push rbx
    bytes.fromhex('56'),             # push rsi
    bytes.fromhex('57'),             # push rdi
    bytes.fromhex('4883EC20'),       # sub rsp, 0x20        (shadow space; rsp 16-aligned at calls)
    bytes.fromhex('4889CB'),         # mov rbx, rcx
    bytes.fromhex('4889D6'),         # mov rsi, rdx
    ('call', 'kernel32.dll!GetProcessHeap'),
    bytes.fromhex('4889C1'),         # mov rcx, rax
    bytes.fromhex('31D2'),           # xor edx, edx
    bytes.fromhex('4989F0'),         # mov r8, rsi
    ('call', 'kernel32.dll!HeapAlloc'),
    bytes.fromhex('4889C7'),         # mov rdi, rax
    bytes.fromhex('4889F9'),         # mov rcx, rdi
    bytes.fromhex('4889DA'),         # mov rdx, rbx
    bytes.fromhex('4989F0'),         # mov r8, rsi
    ('call', 'msvcrt.dll!memcpy'),
    bytes.fromhex('31C9'),           # xor ecx, ecx
    bytes.fromhex('4839F1'),         # loop: cmp rcx, rsi
    bytes.fromhex('7309'),           # jae done
    bytes.fromhex('80340F33'),       # xor byte ptr [rdi + rcx], 0x33
    bytes.fromhex('48FFC1'),         # inc rcx
    bytes.fromhex('EBF2'),           # jmp loop
    bytes.fromhex('4889D9'),         # done: mov rcx, rbx
    bytes.fromhex('4889FA'),         # mov rdx, rdi
    bytes.fromhex('4989F0'),         # mov r8, rsi
    ('call', 'msvcrt.dll!memcpy'),
    bytes.fromhex('4889F0'),         # mov rax, rsi
    bytes.fromhex('4883C420'),       # add rsp, 0x20
    bytes.fromhex('5F'),             # pop rdi
    bytes.fromhex('5E'),             # pop rsi
    bytes.fromhex('5B'),             # pop rbx
    bytes.fromhex('C3'),             # ret
]
MN_XOR33 = ['push', 'push', 'push', 'sub', 'mov', 'mov', 'call', 'mov', 'xor', 'mov', 'call', 'mov', 'mov', 'mov',
            'mov', 'call', 'xor', 'cmp', 'jae', 'xor', 'inc', 'jmp', 'mov', 'mov', 'mov', 'call', 'mov', 'add',
            'pop', 'pop', 'pop', 'ret']
EXPECTED_MNEMONICS = {'fnv': MN_FNV, 'xor33': MN_XOR33, 'rot': MN_ROT}


def assemble_calls(items: list, fn_rva: int, slots: dict[str, int], is64: bool = True, base: int = 0) -> bytes:
    """Resolve ('call', name) items into ``FF 15`` IAT calls for a function placed at ``fn_rva``:
    rip-relative disp32 on x64, absolute 32-bit address (ImageBase + slot RVA) on x86."""
    out = bytearray()
    for it in items:
        if isinstance(it, tuple):
            if is64:
                out += b'\xff\x15' + struct.pack('<i', slots[it[1]] - (fn_rva + len(out) + 6))
            else:
                out += b'\xff\x15' + struct.pack('<I', base + slots[it[1]])
        else:
            out += it
    return bytes(out)


def assemble_xor33(fn_rva: int, slots: dict[str, int]) -> bytes:
    """x64 xor33 with rip-relative IAT calls (see assemble_calls)."""
    return assemble_calls(XOR33_ITEMS, fn_rva, slots, True)


def build_x64_fixture() -> Fixture:
    """Build the x64 test DLL. ``rvas`` holds: fnv, xor33, rot (functions), xor_string, data,
    plus one 'iat:dll!name' entry per IAT slot."""
    rd = Blob(RDATA_RVA)
    rvas = {}
    rvas['xor_string'] = rd.add(bytes(c ^ XOR_KEY for c in XOR_PLAIN) + b'\0')
    imp = add_imports(rd, {'kernel32.dll': ['HeapAlloc', 'GetProcessHeap'], 'msvcrt.dll': ['memcpy']}, True)
    for k, v in imp['slots'].items(): rvas['iat:' + k] = v
    tx = Blob(TEXT_RVA)
    pad = lambda: tx.add(b'', align=16) if len(tx.buf) % 16 == 0 else tx.add(b'\xcc' * (16 - len(tx.buf) % 16))
    rvas['fnv'] = tx.add(CODE_FNV); pad()
    rvas['xor33'] = tx.rva + len(tx.buf); tx.add(assemble_xor33(rvas['xor33'], imp['slots'])); pad()
    rvas['rot'] = tx.add(CODE_ROT); pad()
    exp = add_exports(rd, 'fixture.dll', {'Run': rvas['xor33'], 'Stop': rvas['rot']})
    da = Blob(DATA_RVA)
    rvas['data'] = da.add(bytes(range(16)) + b'\0' * 16)
    dirs = {0: exp, 1: imp['dir'], 12: imp['iat']}
    data = build_pe([(b'.text', tx, 0x60000020), (b'.rdata', rd, 0x40000040), (b'.data', da, 0xC0000040)],
                    IMAGE_BASE_X64, True, dirs)
    return Fixture(data, rvas, IMAGE_BASE_X64)


# ---- hand-assembled x86 functions (stdcall/cdecl, args on the stack) ------------------
CODE_X86_XOR55 = bytes.fromhex(        # xor55(x): return x ^ 0x55          (P1 acceptance test)
    '8B442404'       # mov eax, [esp+4]
    '3555000000'     # xor eax, 0x55
    'C3')            # ret
MN_X86_XOR55 = ['mov', 'xor', 'ret']

CODE_X86_FNV = bytes.fromhex(          # fnv1a([esp+4]) == TARGET ? 1 : 0   (apihash seed/cmp pair, 32-bit regs)
    'BEC59D1C81'     # mov esi, 0x811c9dc5
    '8B4C2404'       # mov ecx, [esp+4]
    '0FB601'         # loop: movzx eax, byte ptr [ecx]
    '84C0'           # test al, al
    '740B'           # je done
    '31C6'           # xor esi, eax
    '69F693010001'   # imul esi, esi, 0x1000193
    '41'             # inc ecx
    'EBEE'           # jmp loop
    '81FE2F71BC4D'   # done: cmp esi, 0x4dbc712f
    '0F94C0'         # sete al
    '0FB6C0'         # movzx eax, al
    'C3')            # ret
MN_X86_FNV = ['mov', 'mov', 'movzx', 'test', 'je', 'xor', 'imul', 'inc', 'jmp', 'cmp', 'sete', 'movzx', 'ret']

# xor33(buf, len) stdcall: tmp = HeapAlloc(GetProcessHeap(), 0, len); memcpy(tmp, buf, len);
#                           tmp[i] ^= 0x33; memcpy(buf, tmp, len); return len   (ret 8 pops its 2 args)
# HeapAlloc/GetProcessHeap are stdcall (callee pops), memcpy is cdecl (caller does add esp, 0xc).
X86_XOR33_ITEMS: list = [
    bytes.fromhex('53'),             # push ebx
    bytes.fromhex('56'),             # push esi
    bytes.fromhex('57'),             # push edi
    bytes.fromhex('8B5C2410'),       # mov ebx, [esp+0x10]   (buf: 3 pushes + return address)
    bytes.fromhex('8B742414'),       # mov esi, [esp+0x14]   (len)
    ('call', 'kernel32.dll!GetProcessHeap'),
    bytes.fromhex('56'),             # push esi              (dwBytes)
    bytes.fromhex('6A00'),           # push 0                (dwFlags)
    bytes.fromhex('50'),             # push eax              (hHeap)
    ('call', 'kernel32.dll!HeapAlloc'),
    bytes.fromhex('89C7'),           # mov edi, eax
    bytes.fromhex('56'),             # push esi
    bytes.fromhex('53'),             # push ebx
    bytes.fromhex('57'),             # push edi
    ('call', 'msvcrt.dll!memcpy'),
    bytes.fromhex('83C40C'),         # add esp, 0xc
    bytes.fromhex('31C9'),           # xor ecx, ecx
    bytes.fromhex('39F1'),           # loop: cmp ecx, esi
    bytes.fromhex('7307'),           # jae done
    bytes.fromhex('80340F33'),       # xor byte ptr [edi + ecx], 0x33
    bytes.fromhex('41'),             # inc ecx
    bytes.fromhex('EBF5'),           # jmp loop
    bytes.fromhex('56'),             # done: push esi
    bytes.fromhex('57'),             # push edi
    bytes.fromhex('53'),             # push ebx
    ('call', 'msvcrt.dll!memcpy'),
    bytes.fromhex('83C40C'),         # add esp, 0xc
    bytes.fromhex('89F0'),           # mov eax, esi
    bytes.fromhex('5F'),             # pop edi
    bytes.fromhex('5E'),             # pop esi
    bytes.fromhex('5B'),             # pop ebx
    bytes.fromhex('C20800'),         # ret 8
]
MN_X86_XOR33 = ['push', 'push', 'push', 'mov', 'mov', 'call', 'push', 'push', 'push', 'call', 'mov', 'push', 'push',
                'push', 'call', 'add', 'xor', 'cmp', 'jae', 'xor', 'inc', 'jmp', 'push', 'push', 'push', 'call',
                'add', 'mov', 'pop', 'pop', 'pop', 'ret']
EXPECTED_MNEMONICS_X86 = {'xor55': MN_X86_XOR55, 'fnv': MN_X86_FNV, 'xor33': MN_X86_XOR33}


def build_x86_fixture() -> Fixture:
    """Build the x86 (PE32) test DLL at ImageBase 0x10000000. ``rvas`` holds: xor55, fnv, xor33
    (functions), xor_string, data, plus one 'iat:dll!name' entry per 4-byte IAT slot."""
    rd = Blob(RDATA_RVA)
    rvas = {}
    rvas['xor_string'] = rd.add(bytes(c ^ XOR_KEY for c in XOR_PLAIN) + b'\0')
    imp = add_imports(rd, {'kernel32.dll': ['HeapAlloc', 'GetProcessHeap'], 'msvcrt.dll': ['memcpy']}, False)
    for k, v in imp['slots'].items(): rvas['iat:' + k] = v
    tx = Blob(TEXT_RVA)
    pad = lambda: tx.add(b'', align=16) if len(tx.buf) % 16 == 0 else tx.add(b'\xcc' * (16 - len(tx.buf) % 16))
    rvas['xor55'] = tx.add(CODE_X86_XOR55); pad()
    rvas['fnv'] = tx.add(CODE_X86_FNV); pad()
    rvas['xor33'] = tx.rva + len(tx.buf)
    tx.add(assemble_calls(X86_XOR33_ITEMS, rvas['xor33'], imp['slots'], False, IMAGE_BASE_X86)); pad()
    exp = add_exports(rd, 'fixture32.dll', {'Run': rvas['xor33'], 'Xor55': rvas['xor55']})
    da = Blob(DATA_RVA)
    rvas['data'] = da.add(bytes(range(16)) + b'\0' * 16)
    dirs = {0: exp, 1: imp['dir'], 12: imp['iat']}
    data = build_pe([(b'.text', tx, 0x60000020), (b'.rdata', rd, 0x40000040), (b'.data', da, 0xC0000040)],
                    IMAGE_BASE_X86, False, dirs)
    return Fixture(data, rvas, IMAGE_BASE_X86)


if __name__ == '__main__':
    import sys
    f = build_x64_fixture(); f.write(sys.argv[1] if len(sys.argv) > 1 else 'fixture.dll')
    print({k: hex(v) for k, v in f.rvas.items()})
