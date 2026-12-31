"""Module 0b: capstone wrappers used everywhere."""
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32

def engine(is64=True, detail=False, skipdata=True):
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    md.skipdata = skipdata; md.detail = detail
    return md

def disasm(img, start_rva, end_rva, base, is64=True, detail=False):
    md = engine(is64, detail)
    return [i for i in md.disasm(bytes(img[start_rva:end_rva]), base + start_rva) if i.id != 0 or not detail]

def text_instructions(pe, detail=False):
    """All instructions of .text, or of the first executable section when there is none (packed files)."""
    s = pe.section('.text') or next((x for x in pe.pe.sections if x.Characteristics & 0x20000000), None)
    if s is None: return []             # no executable section (resource-only DLL)
    return disasm(pe.img, s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize, pe.base, pe.is64, detail)

def split_functions(ins):
    """Split an instruction list into functions at int3 padding runs."""
    funcs, cur = [], []
    for i in ins:
        if i.mnemonic == 'int3':
            if cur: funcs.append(cur); cur = []
        else: cur.append(i)
    if cur: funcs.append(cur)
    return funcs

_RIP = re.compile(r'\[rip \+ (0x[0-9a-f]+)\]')
_RIPM = re.compile(r'\[rip - (0x[0-9a-f]+)\]')
def rip_target(i):
    m = _RIP.search(i.op_str)
    if m: return i.address + i.size + int(m.group(1), 16)
    m = _RIPM.search(i.op_str)
    if m: return i.address + i.size - int(m.group(1), 16)
    return None

def xrefs_to(ins, target_va):
    """Instructions that name target_va: rip-relative operands, and direct calls and jumps to it.
    Indirect calls and pointers stored in data are not found."""
    branch = lambda i: (i.mnemonic == 'call' or i.mnemonic[0] == 'j') and i.op_str == hex(target_va)
    return [i for i in ins if rip_target(i) == target_va or branch(i)]

def fmt(i): return "%x: %s %s" % (i.address, i.mnemonic, i.op_str)
