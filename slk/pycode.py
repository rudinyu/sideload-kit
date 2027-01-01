"""Module 7 helper: compiled Python (marshal data, Python 2.7 and 3.3 to 3.15). Only the names and constants are read, in the order in which the code holds them;
nothing is loaded or run, and Python's own marshal module, which is not safe for hostile data, is not used."""
from __future__ import annotations
import struct

class Code:
    def __init__(self): self.name, self.file, self.names, self.consts = '', '', (), ()

def load(b: bytes, version: tuple[int, int]):
    """The object that marshal data describes; code objects become Code. Raises ValueError."""
    p, refs, room = 0, [], 2_000_000
    def take(n):
        nonlocal p
        if n < 0 or p + n > len(b): raise ValueError('compiled Python is cut short')
        p += n; return b[p - n:p]
    u4 = lambda: struct.unpack('<i', take(4))[0]
    def many(n, d):
        nonlocal room
        room -= n
        if n < 0 or room < 0: raise ValueError('compiled Python is damaged')
        return [obj(d + 1) for _ in range(n)]
    def obj(d=0):
        nonlocal room
        if d > 200: raise ValueError('compiled Python is nested too deeply')
        t = take(1)[0]; keep = t & 0x80; t = chr(t & 0x7F); k = len(refs)
        if keep: refs.append(None)
        if t in 'NFT.S0': v = {'N': None, 'F': False, 'T': True, '.': ..., 'S': StopIteration, '0': _END}[t]
        elif t == 'i': v = u4()
        elif t == 'I': v = struct.unpack('<q', take(8))[0]
        elif t == 'l': n = u4(); v = sum(x << 15 * i for i, x in enumerate(struct.unpack(f'<{abs(n)}H', take(2 * abs(n))))) * (1 if n >= 0 else -1) if abs(n) < 100_000 else _bad()
        elif t == 'f': v = take(take(1)[0]).decode('latin-1')
        elif t == 'g': v = struct.unpack('<d', take(8))[0]
        elif t == 'x': v = (take(take(1)[0]), take(take(1)[0]))
        elif t == 'y': v = struct.unpack('<dd', take(16))
        elif t == 's': v = take(u4())
        elif t == 't':
            v = take(u4()).decode('utf-8', 'surrogatepass' if version[0] > 2 else 'replace')
            if version[0] == 2: interned.append(v)
        elif t == 'u': v = take(u4()).decode('utf-8', 'replace')
        elif t in 'aA': v = take(u4()).decode('latin-1')
        elif t in 'zZ': v = take(take(1)[0]).decode('latin-1')
        elif t == 'R': v = interned[u4()]
        elif t == 'r': i = u4(); v = refs[i] if 0 <= i < len(refs) else _bad()
        elif t == ')': v = tuple(many(take(1)[0], d))
        elif t in '([': v = tuple(many(u4(), d))
        elif t in '<>': v = tuple(many(u4(), d))
        elif t == '{':
            v = {}
            while (q := obj(d + 1)) is not _END:
                room -= 1; w = obj(d + 1)
                if room < 0: _bad()
                try: v[q] = w
                except TypeError: pass
        elif t == ':': v = tuple(many(3, d))                     # a slice, since 3.14
        elif t == 'c': v = code(d)
        else: raise ValueError('compiled Python of an unknown kind')
        if keep: refs[k] = v
        return v
    def code(d):
        v = version; c = Code(); nums = 4 if v[0] == 2 else 6 if (3, 8) <= v < (3, 11) else 5 if v < (3, 8) or v >= (3, 11) else 4
        take(4 * nums); obj(d + 1); consts = obj(d + 1); names = obj(d + 1); obj(d + 1)                                                            # code, constants, names, variables
        if v >= (3, 11): obj(d + 1)                                                                                                                  # kinds of the variables
        else: obj(d + 1); obj(d + 1)                                                                                                                 # free and cell variables
        c.file, c.name = obj(d + 1), obj(d + 1)
        if v >= (3, 11): obj(d + 1)                                                                                                                  # full name
        take(4); obj(d + 1)                                                                                                                          # first line, line table
        if v >= (3, 11): obj(d + 1)                                                                                                                  # exception table
        c.consts, c.names = consts if isinstance(consts, tuple) else (), names if isinstance(names, tuple) else (); return c
    interned: list = []
    try: return obj()
    except (struct.error, IndexError, RecursionError, OverflowError, UnicodeDecodeError) as ex: raise ValueError(f'compiled Python is damaged ({type(ex).__name__})') from None

_END = object()
def _bad(): raise ValueError('compiled Python is damaged')

def listing(c, depth: int = 0) -> list[str]:
    """Readable lines: each function with the names that it uses and its constants."""
    if not isinstance(c, Code) or depth > 60: return []
    show = lambda v: v.decode('latin-1') if isinstance(v, bytes) else v; out = [f'{"  " * depth}# {show(c.name)}: {", ".join(str(show(n)) for n in c.names)}'[:4000]]
    def const(v, lvl=0):
        if isinstance(v, Code): out.extend(listing(v, depth + 1))
        elif isinstance(v, tuple) and lvl < 20:
            for x in v: const(x, lvl + 1)
        elif isinstance(v, (str, bytes)) and len(v) > 1: out.append('  ' * (depth + 1) + repr(show(v))[:100_000])
    for v in c.consts: const(v)
    return out
