"""C2 port recovery: the number a function stores next to the host it builds on its stack.

Emulated stack strings give a host but not its port, which is an integer kept beside it. This reads the
port from the machine code (no emulation, no decompiler) and reports it only when three things hold:
the constant is stored in a global right next to a buffer that the host-building function fills, it is the only such
constant, and code using that global reaches htons / connect. All addresses are VAs.
"""
from __future__ import annotations
import re
from . import disasm

NEAR = 0x110            # a {port, host[256]} or {host[256], port} structure
MIN_PORT = 20           # smaller constants beside a buffer are flags and counters
_IMM = re.compile(r'^(?:dword|word) ptr \[[^\]]+\], (0x[0-9a-f]+|\d+)$')
_ABS = re.compile(r'\[(0x[0-9a-f]+)\]')
_NET = {'htons', 'connect', 'wsaconnect', 'wsahtons', 'ord9', 'ord4'}


def _target(i) -> int | None:
    """Global named by a memory operand: rip-relative (x64) or absolute (x86)."""
    t = disasm.rip_target(i)
    if t is None and (m := _ABS.search(i.op_str)): t = int(m.group(1), 16)
    return t


def _functions(pe, ins) -> list[tuple[int, int]]:
    """(start, end) VAs, from .pdata when present, else from int3 padding."""
    if pe.is64 and (fs := [(pe.base + b, pe.base + e) for b, e in pe.pdata_functions()]): return sorted(fs)
    return [(f[0].address, f[-1].address + f[-1].size) for f in disasm.split_functions(ins)]


def find_port(pe, host_fn: int, ins=None) -> dict | None:
    """Port stored by the function at host_fn (the VA of a 'stack string in fn' finding), or None.
    {port, va (the store), global_va, net_fn, net_api, writable (other code can replace it)}."""
    ins = ins if ins is not None else disasm.text_instructions(pe)
    funcs = _functions(pe, ins)
    owner = lambda va: next((f for f in funcs if f[0] <= va < f[1]), None)
    home = owner(host_fn)
    if not home: return None
    body = [i for i in ins if home[0] <= i.address < home[1]]
    buffers = {_target(i) for i in body if i.mnemonic == 'lea'} - {None}
    if not pe.is64: buffers |= {int(i.op_str, 16) for i in body if i.mnemonic == 'push' and i.op_str.startswith('0x')}
    found = {}
    for i in body:
        m, g = _IMM.match(i.op_str) if i.mnemonic == 'mov' else None, _target(i)
        if not m or g is None: continue
        v = int(m.group(1), 0)
        if MIN_PORT <= v <= 0xffff and any(b != g and abs(b - g) <= NEAR for b in buffers): found[g] = (v, i.address)
    if len(found) != 1: return None                                   # nothing, or a guess between several
    (g, (port, va)), = found.items()
    lo, hi = funcs[0][0], funcs[-1][1]
    uses = [i for i in ins if _target(i) == g and not home[0] <= i.address < home[1]]
    net = _reaches_network(pe, ins, owner, {f for i in uses if (f := owner(i.address))}, lo, hi)
    if not net: return None
    writable = any(i.mnemonic.startswith('mov') and i.op_str.split(',')[0].endswith(']') for i in uses)
    return dict(port=port, va=va, global_va=g, net_fn=net[0], net_api=net[1], writable=writable)


def _reaches_network(pe, ins, owner, start: set, lo: int, hi: int, depth: int = 3) -> tuple[int, str] | None:
    """Follow direct calls and function pointers (CreateThread arguments) from the functions in start;
    (function VA, API) of the first one that calls htons or connect."""
    iat, todo, seen = pe.iat_map(), sorted(start), set(start)
    for _ in range(depth + 1):
        nxt = []
        for f in todo:
            body = [i for i in ins if f[0] <= i.address < f[1]]
            for i in body:
                dll, _, api = iat.get(_target(i), '').rpartition('!')
                if i.mnemonic == 'call' and dll.lower().startswith(('ws2_32', 'wsock32')) and api.lower() in _NET: return f[0], api
            for i in body:
                t = int(i.op_str, 16) if i.mnemonic == 'call' and i.op_str.startswith('0x') else _target(i) if i.mnemonic == 'lea' else None
                if t is None or not lo <= t < hi: continue
                o = owner(t)
                if o and o[0] == t and o not in seen: seen.add(o); nxt.append(o)
        todo = nxt
    return None
