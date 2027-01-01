"""Module 4 helper: works out texts that a .NET program decrypts with its own code.

This is an interpreter in Python for a small, closed part of .NET. Nothing of the sample runs natively. Two parts:
  * Machine.run() executes one method of the program strictly: every call outside the program must have a handler in ilapi.API (pure data functions: texts, arrays,
    hashes, ciphers, streams in memory; no files, network, processes or reflection). Anything else raises Stop, and the result of that call stays unknown.
  * Machine.scan() reads a method from top to bottom without following branches. Values that are not constant are 'unknown' and poison whatever uses them. When all
    arguments of a call are known and the method called belongs to the program and returns a text or bytes, run() works it out.
The entry point, Main, and the initializer of the module are never executed; the static constructor of a type only when a field of it is read."""
from __future__ import annotations
import struct
from bisect import bisect_right
from .dotnet import Meta, body, walk

STEPS_ALL, STEPS_ONE, MAX_ARRAY = 4_000_000, 400_000, 20_000_000

class Stop(Exception): """The interpreter cannot or must not go on; the text says why."""
class Long(int): """64-bit integer on the stack; plain int is 32-bit."""
class Ch(int): """A boxed character."""
class Unknown:
    bad = True
U = Unknown()

class Arr:
    """Array. kind: element type as in types(); v: bytearray for bytes, else list."""
    bad = False
    def __init__(self, kind: str, v): self.kind, self.v = kind, v
class Obj:
    """Instance of a class of the program; type is its TypeDef row."""
    bad = False
    def __init__(self, t: int): self.t, self.f = t, {}
class Ref:
    """Managed pointer."""
    bad = False
    def __init__(self, get, put): self.get, self.put = get, put
class Tok:
    """Runtime handle of a field, type or method."""
    bad = False
    def __init__(self, token: int): self.token = token

_PRIM = {1: 'void', 2: 'bool', 3: 'char', 4: 'i1', 5: 'u1', 6: 'i2', 7: 'u2', 8: 'i4', 9: 'u4', 10: 'i8', 11: 'u8', 12: 'r4', 13: 'r8', 14: 'string', 24: 'i', 25: 'u', 28: 'object'}
_NAMED = {'System.Byte': 'u1', 'System.SByte': 'i1', 'System.Char': 'char', 'System.Int16': 'i2', 'System.UInt16': 'u2', 'System.Int32': 'i4', 'System.UInt32': 'u4', 'System.Int64': 'i8', 'System.UInt64': 'u8', 'System.Boolean': 'bool', 'System.String': 'string', 'System.Object': 'object',
          'System.Single': 'r4', 'System.Double': 'r8'}
_RANGE = {'bool': (0, 255), 'u1': (0, 255), 'i1': (-128, 127), 'char': (0, 65535), 'u2': (0, 65535), 'i2': (-32768, 32767)}
SIZE = {'bool': 1, 'u1': 1, 'i1': 1, 'char': 2, 'u2': 2, 'i2': 2, 'i4': 4, 'u4': 4, 'r4': 4, 'i8': 8, 'u8': 8, 'r8': 8}

def w32(x: int) -> int: return (x + 0x80000000 & 0xFFFFFFFF) - 0x80000000
def w64(x: int) -> Long: return Long((x + (1 << 63) & (1 << 64) - 1) - (1 << 63))
def fit(x, kind: str):
    """x as a stored element or field of that kind, in the form that the stack uses."""
    if kind in _RANGE: lo, hi = _RANGE[kind]; x &= hi if not lo else 2 * hi + 1; return x - 2 * hi - 2 if x > hi else x
    return w64(x) if kind in ('i8', 'u8') else w32(x) if kind in ('i4', 'u4') else x
def zero(kind: str): return 0 if kind in _RANGE or kind in ('i4', 'u4', 'i', 'u') else Long(0) if kind in ('i8', 'u8') else 0.0 if kind in ('r4', 'r8') else None

def types(m: Meta, b: bytes, i: int) -> tuple[str, int]:
    """One type of a signature as text, and where the next one starts."""
    def num(i):
        c = b[i]; return (c, i + 1) if c < 128 else ((c & 63) << 8 | b[i + 1], i + 2) if c < 192 else (int.from_bytes(b[i:i + 4], 'big') & 0x1FFFFFFF, i + 4)
    c = b[i]; i += 1
    if c in _PRIM: return _PRIM[c], i
    if c in (0x0F, 0x10, 0x1D): t, i = types(m, b, i); return t + {0x0F: '*', 0x10: '&', 0x1D: '[]'}[c], i
    if c in (0x11, 0x12): v, i = num(i); return m.type_name(*m.coded('TypeDefOrRef', v)) or 'class', i
    if c == 0x15:
        t, i = types(m, b, i); n, i = num(i)
        for _ in range(n): _, i = types(m, b, i)
        return t, i
    if c in (0x13, 0x1E): n, i = num(i); return 'object', i
    if c in (0x1F, 0x20): _, i = num(i); return types(m, b, i)
    if c == 0x45: return types(m, b, i)
    raise Stop(f'type {c:#x} in a signature')

def call_shape(m: Meta, sig: bytes) -> tuple[bool, list[str], str]:
    """(has 'this', parameter types, return type)."""
    if not sig: raise Stop('no signature')
    i = 2 if sig[0] & 0x10 else 1; n = sig[i]; i += 1; r, i = types(m, sig, i); ps = []
    if n > 127: raise Stop('too many parameters')
    for _ in range(n): t, i = types(m, sig, i); ps.append(t)
    return bool(sig[0] & 0x20), ps, r

_BR = {0x2C: 1, 0x2D: 1, **dict.fromkeys(range(0x2E, 0x38), 2)}
def _target(at: int, op: int, arg: int) -> int:
    if op in (0xDD, 0xDE): short = op == 0xDE
    else: short = op < 0x38
    return at + (2 if short else 5) + (arg - (256 if arg > 127 else 0) if short else w32(arg))


class Machine:
    def __init__(self, m: Meta):
        self.m, self.left, self.room, self.depth, self.mixed, self.entry = m, STEPS_ALL, 4 * MAX_ARRAY, 0, False, m.entry & 0xFFFFFF if m.entry >> 24 == 6 else 0
        self.statics, self.over, self.started, self.code, self.shapes, self.memo = {}, None, {}, {}, {}, {}
        ts = m.tables.get(2, ()); self.first_field, self.first_method = [r[4] for r in ts], [r[5] for r in ts]; self.field_data = {f: rva for rva, f in m.tables.get(29, ())}; self.limit = 0

    # --- lookups ---
    def charge(self, n: int) -> None:
        self.left -= n
        if self.left < self.limit: raise Stop('took too many steps')
    def real(self, tok: int) -> int:
        if tok >> 24 == 43: r = self.m.row(43, tok & 0xFFFFFF); k, j = self.m.coded('MethodDefOrRef', r[0]); return (k or 0) << 24 | j
        if tok >> 24 == 10:                                         # a member of an own type, named by reference
            k, j = self.m.coded('MemberRefParent', self.m.row(10, tok & 0xFFFFFF)[0])
            if k == 6: return 6 << 24 | j
        return tok
    def shape(self, tok: int):
        if tok not in self.shapes: self.shapes[tok] = call_shape(self.m, self.m.signature(tok))
        return self.shapes[tok]
    def type_of_method(self, i: int) -> int: return bisect_right(self.first_method, i)
    def members(self, t: int) -> range:
        a = self.first_method; return range(a[t - 1], a[t] if t < len(a) else len(self.m.tables.get(6, ())) + 1)
    def kind(self, tok: int) -> str:
        """Element type named by a type token."""
        t, i = tok >> 24, tok & 0xFFFFFF
        if t == 27: return types(self.m, self.m.blob(self.m.row(27, i)[0])[0], 0)[0]
        n = self.m.type_name(t, i)
        if t == 2 and self.m.type_name(*self.m.coded('TypeDefOrRef', self.m.row(2, i)[3])) == 'System.Enum': return 'i4'
        return _NAMED.get(n, n or 'object')
    def loaded(self, i: int):
        """(instructions, index of each offset, local types, exception clauses) of MethodDef row i."""
        if i not in self.code:
            r = self.m.row(6, i)
            if not r or not r[0] or r[1] & 3: raise Stop('method without .NET code')
            try: at, c = body(self.m.pe, r[0]); ins = list(walk(c))
            except ValueError as ex: raise Stop(f'method is protected or damaged ({ex})') from None
            h = self.m.pe.read(r[0], 12); loc, eh = [], []
            if h[0] & 3 == 3:
                tok, = struct.unpack_from('<I', h, 8)
                if tok and (s := self.m.row(17, tok & 0xFFFFFF)):
                    b = self.m.blob(s[0])[0]; n, k = (b[1], 2) if b[1] < 128 else ((b[1] & 63) << 8 | b[2], 3)
                    for _ in range(n): t, k = types(self.m, b, k); loc.append(t)
                if h[0] & 8: eh = self._clauses(-(-(at + len(c)) // 4) * 4)
            self.code[i] = ins, {x[0]: k for k, x in enumerate(ins)}, loc, eh, at
        return self.code[i]
    def _clauses(self, p: int) -> list[tuple]:
        """[(kind, try start, try end, handler start)]; kind 2 is finally, 4 fault."""
        out = []
        while True:
            h = self.m.pe.read(p, 4)
            if len(h) < 4 or not h[0] & 1: raise Stop('damaged exception table')
            if h[0] & 0x40: n = int.from_bytes(h[1:4], 'little'); d = self.m.pe.read(p + 4, n - 4); out += [struct.unpack_from('<6I', d, k) for k in range(0, len(d) - 23, 24)]
            else: n = h[1]; d = self.m.pe.read(p + 4, n - 4); out += [struct.unpack_from('<HHBHBI', d, k) for k in range(0, len(d) - 11, 12)]
            if not h[0] & 0x80: return [(k, a, a + n, b) for k, a, n, b, _, _ in out]
            p += -(-n // 4) * 4

    # --- static fields ---
    def static(self, tok: int) -> tuple:
        """(field row, its value). Runs the type's static constructor first, once."""
        if tok >> 24 == 10:
            if self.m.member(tok) == 'System.String::Empty': return 0, ''
            raise Stop('field of another program')
        f = tok & 0xFFFFFF
        if self.over is not None and not self.depth and f in self.over:
            if self.over[f] is U: raise Stop('unknown value')
            return f, self.over[f]
        t = bisect_right(self.first_field, f); self.start_type(t)
        if f not in self.statics:
            if self.started.get(t) == 'stopped': raise Stop('static field is not known')
            self.statics[f] = zero(types(self.m, self.m.blob(self.m.row(4, f)[2])[0], 1)[0])
        return f, self.statics[f]
    def start_type(self, t: int) -> None:
        if t in self.started: return
        self.started[t] = 'ok'
        for i in self.members(t):
            if self.m.s(self.m.row(6, i)[3]) == '.cctor':
                if t == 1: self.started[t] = 'stopped'; return              # <Module>: runs before everything else, like DllMain
                over, self.over = self.over, None
                try: self.run(i, [])
                except Stop: self.started[t] = 'stopped'
                finally: self.over = over

    # --- calls ---
    def invoke(self, tok: int, args: list, virtual: bool = False):
        """Call a method of the program or of .NET with args (with 'this' first)."""
        tok = self.real(tok)
        if tok >> 24 == 6:
            i = tok & 0xFFFFFF; r = self.m.row(6, i)
            if virtual and r[2] & 0x40 and isinstance(args[0], Obj): i = self.override(args[0].t, i)
            return self.run(i, args)
        from .ilapi import API
        n = self.m.member(tok); h = API.get(n)
        if not h: raise Stop(f'no handler for {n}')
        this, ps, ret = self.shape(tok); k = int(this)
        args = [a.get() if isinstance(a, Ref) and (j < k or not ps[j - k].endswith('&')) else a for j, a in enumerate(args)]
        if this and args[0] is None: raise Stop('null reference')
        return h(self, args, (['this'] if this else []) + ps)
    def override(self, t: int, i: int) -> int:
        r = self.m.row(6, i); stop = self.type_of_method(i)
        for _ in range(20):
            for k in self.members(t):
                q = self.m.row(6, k)
                if self.m.s(q[3]) == self.m.s(r[3]) and self.m.blob(q[4])[0] == self.m.blob(r[4])[0]: return k
            k, j = self.m.coded('TypeDefOrRef', self.m.row(2, t)[3])
            if t == stop or k != 2: break
            t = j
        raise Stop('method not found')
    def create(self, tok: int, args: list):
        tok = self.real(tok)
        if tok >> 24 == 6: o = Obj(self.type_of_method(tok & 0xFFFFFF)); self.run(tok & 0xFFFFFF, [o, *args]); return o
        from .ilapi import API
        n = self.m.member(tok); h = API.get(n)
        if not h: raise Stop(f'no handler for {n}')
        return h(self, args, self.shape(tok)[1])
    def array(self, kind: str, n: int) -> Arr:
        self.room -= n
        if n < 0 or n > MAX_ARRAY or self.room < 0: raise Stop('array is too large')
        return Arr(kind, bytearray(n) if kind == 'u1' else [zero(kind)] * n)

    def run(self, i: int, args: list):
        """Execute MethodDef row i and give its return value. Raises Stop."""
        name = self.m.s(self.m.row(6, i)[3])
        if i == self.entry or name == 'Main': raise Stop('the entry point is never executed')
        t = self.type_of_method(i)
        if name != '.cctor': self.start_type(t)
        elif t == 1: raise Stop('the initializer of the module is never executed')
        if self.depth > 50: raise Stop('calls are nested too deeply')
        ins, where, loc, eh, _ = self.loaded(i); st: list = []; lv = [zero(t) for t in loc]; self.depth += 1; k = 0; todo: list = []
        try:
            while True:
                at, op, arg = ins[k]; k += 1; self.charge(1)
                if op == 0x2A: return st.pop() if st else None
                if op in _BR or op - 13 in _BR and 0x39 <= op <= 0x44:
                    c = op if op in _BR else op - 13
                    if self.taken(c, st): k = where[_target(at, op, arg)]
                elif op in (0x2B, 0x38): k = where[_target(at, op, arg)]
                elif op == 0x45:
                    v = st.pop(); raw = self.m.pe.read(self.loaded(i)[4] + at + 1, 4); n, = struct.unpack('<I', raw)
                    if 0 <= v < n: k = where[at + 5 + 4 * n + w32(struct.unpack('<I', self.m.pe.read(self.loaded(i)[4] + at + 5 + 4 * v, 4))[0])]
                elif op in (0xDD, 0xDE):
                    to = _target(at, op, arg); st.clear(); todo = [c[3] for c in eh if c[0] == 2 and c[1] <= at < c[2] and not c[1] <= to < c[2]] + [to]; k = where[todo.pop(0)]
                elif op == 0xDC:
                    if not todo: raise Stop('leaves a handler that it did not enter')
                    st.clear(); k = where[todo.pop(0)]
                else: self.step(op, arg, st, args, lv, st.pop)
        except (IndexError, KeyError, TypeError, ValueError, AttributeError, ArithmeticError, struct.error, RecursionError, MemoryError) as ex: raise Stop(f'{type(ex).__name__}: {ex}') from None
        finally: self.depth -= 1

    @staticmethod
    def taken(op: int, st: list) -> bool:
        b = st.pop()
        if op in (0x2C, 0x2D): return bool(b is not None and (b != 0 if isinstance(b, (int, float)) else True)) == (op == 0x2D)
        a = st.pop()
        if op in (0x2E, 0x33): return (a == b if isinstance(a, (int, float)) and isinstance(b, (int, float)) else a is b) == (op == 0x2E)
        if op > 0x33: a, b = _un(a), _un(b)
        return (a >= b, a > b, a <= b, a < b)[(op - 0x2F) % 5]

    # --- one instruction without a jump ---
    def step(self, op: int, arg: int | None, st: list, args: list, lv: list, pop) -> None:
        """Changes st, args and lv. pop: st.pop, or a stricter one for scan()."""
        push = st.append
        if 0x06 <= op <= 0x09: push(lv[op - 6])
        elif 0x0A <= op <= 0x0D: lv[op - 10] = pop()
        elif 0x02 <= op <= 0x05: push(args[op - 2])
        elif 0x15 <= op <= 0x1E: push(op - 0x16)
        elif op == 0x1F: push(arg - 256 if arg > 127 else arg)
        elif op == 0x20: push(w32(arg))
        elif op in (0x11, 0xFE0C): push(lv[arg])
        elif op in (0x13, 0xFE0E): lv[arg] = pop()
        elif op in (0x0E, 0xFE09): push(args[arg])
        elif op in (0x10, 0xFE0B): args[arg] = pop()
        elif op == 0x25: v = pop(); push(v); push(v)
        elif op == 0x26: pop()
        elif op in (0x00, 0xFE13, 0xFE16, 0xFE12, 0xFE1E, 0xFE14): pass
        elif 0x58 <= op <= 0x64 or 0xD6 <= op <= 0xDB: push(self.math(op, pop(), pop()))
        elif 0x90 <= op <= 0x9A or op == 0xA3:
            i, a = pop(), pop()
            if i < 0: raise Stop('outside an array')
            v = a.v[i]; push(fit(v, {0x90: 'i1', 0x91: 'u1', 0x92: 'i2', 0x93: 'u2'}.get(op, a.kind)) if isinstance(v, int) and op != 0x9A else v)
        elif 0x9B <= op <= 0xA2 or op == 0xA4:
            v, i, a = pop(), pop(), pop()
            if i < 0: raise Stop('outside an array')
            a.v[i] = fit(v, a.kind) if isinstance(v, int) else v
        elif op == 0x72: push(units(self.m.blob(arg & 0xFFFFFF, self.m.us)[0]))
        elif op in (0x28, 0x6F):
            this, ps, ret = self.shape(self.real(arg)); n = len(ps) + this; a = [pop() for _ in range(n)][::-1]
            if this and a[0] is None: raise Stop('null reference')
            v = self.invoke(arg, a, op == 0x6F)
            if ret != 'void': push(v)
        elif op == 0x73: n = len(self.shape(self.real(arg))[1]); push(self.create(arg, [pop() for _ in range(n)][::-1]))
        elif op in _CONV:
            v = pop(); kind, over = _CONV[op]; self.mixed |= op in (0xD1, 0xD2)               # a number made into a character or byte
            if isinstance(v, float): v = int(v) if kind[0] in 'iu' else v
            if kind[0] == 'r': push(float(v)); return
            if op in (0x6E, 0xE0) or 0x82 <= op <= 0x8B: v = _un(v)
            r = fit(v, kind)
            if over and _un(r) != _un(v) and r != v: raise Stop('overflow')
            push(w32(r) if kind in ('i', 'u') else r)
        elif op == 0x8E: push(len(pop().v))
        elif op == 0x8D: push(self.array(self.kind(arg), pop()))
        elif op == 0x7B:
            o = pop(); o = o.get() if isinstance(o, Ref) else o
            if not isinstance(o, Obj): raise Stop('field of a foreign object')
            f = arg & 0xFFFFFF
            if arg >> 24 != 4: raise Stop('field of another program')
            push(o.f[f] if f in o.f else zero(types(self.m, self.m.blob(self.m.row(4, f)[2])[0], 1)[0]))
        elif op == 0x7D:
            v, o = pop(), pop()
            if not isinstance(o, Obj) or arg >> 24 != 4: raise Stop('field of a foreign object')
            o.f[arg & 0xFFFFFF] = v
        elif op == 0x7E: push(self.static(arg)[1])
        elif op == 0x80:
            v = pop()
            if arg >> 24 != 4: raise Stop('field of another program')
            if self.over is not None and not self.depth: self.over[arg & 0xFFFFFF] = v
            else: self.start_type(bisect_right(self.first_field, arg & 0xFFFFFF)); self.statics[arg & 0xFFFFFF] = v
        elif op == 0x14: push(None)
        elif op == 0x21: push(w64(arg))
        elif op == 0x22: push(struct.unpack('<f', arg.to_bytes(4, 'little'))[0])
        elif op == 0x23: push(struct.unpack('<d', arg.to_bytes(8, 'little'))[0])
        elif op == 0x65: v = pop(); push(w64(-v) if isinstance(v, Long) else -v if isinstance(v, float) else w32(-v))
        elif op == 0x66: v = pop(); push(w64(~v) if isinstance(v, Long) else w32(~v))
        elif 0xFE01 <= op <= 0xFE05:
            b, a = pop(), pop()
            if op == 0xFE01: push(int(a == b if isinstance(a, (int, float)) and isinstance(b, (int, float)) else a is b)); return
            if op == 0xFE03 and b is None: push(int(a is not None)); return                       # 'x != null'
            if op in (0xFE03, 0xFE05): a, b = _un(a), _un(b)
            push(int(a > b if op < 0xFE04 else a < b))
        elif op in (0x12, 0xFE0D): push(Ref(lambda: lv[arg], lambda v: lv.__setitem__(arg, v)))
        elif op in (0x0F, 0xFE0A): push(Ref(lambda: args[arg], lambda v: args.__setitem__(arg, v)))
        elif op == 0x8F:
            i, a = pop(), pop()
            if not 0 <= i < len(a.v): raise Stop('outside an array')
            push(Ref(lambda: a.v[i], lambda v: a.v.__setitem__(i, fit(v, a.kind) if isinstance(v, int) else v)))
        elif op == 0x7C:
            o, f = pop(), arg & 0xFFFFFF
            if not isinstance(o, Obj) or arg >> 24 != 4: raise Stop('field of a foreign object')
            o.f.setdefault(f, zero(types(self.m, self.m.blob(self.m.row(4, f)[2])[0], 1)[0])); push(Ref(lambda: o.f[f], lambda v: o.f.__setitem__(f, v)))
        elif op == 0x7F: f, _ = self.static(arg); push(Ref(lambda: self.statics[f], lambda v: self.statics.__setitem__(f, v)))
        elif 0x46 <= op <= 0x50: v = pop().get(); push(fit(v, ('i1', 'u1', 'i2', 'u2', 'i4', 'u4', 'i8')[op - 0x46]) if op < 0x4D else v)
        elif 0x51 <= op <= 0x57 or op == 0xDF: v, r = pop(), pop(); r.put(fit(v, {0x52: 'u1', 0x53: 'u2', 0x54: 'i4', 0x55: 'i8'}[op]) if op in (0x52, 0x53, 0x54, 0x55) else v)
        elif op == 0x8C: v = pop(); k = self.kind(arg); push(Ch(v) if k == 'char' else v)
        elif op in (0xA5, 0x74): v = pop(); push(int(v) if isinstance(v, Ch) else v)
        elif op == 0x75:
            v, k = pop(), self.kind(arg); own = 'string' if isinstance(v, str) else v.kind + '[]' if isinstance(v, Arr) else None
            if v is None: push(None)
            elif own and k in (own, 'string', 'u1[]', 'char[]'): push(v if k == own else None)
            else: raise Stop('type test')
        elif op == 0xD0: push(Tok(arg))
        elif op == 0xFE15: r = pop(); r.put(zero(self.kind(arg)))
        elif op == 0xFE1C: push(SIZE[self.kind(arg)])
        elif op == 0x7A: raise Stop('throws an exception')
        else: raise Stop(f'instruction {op:#x}')

    def math(self, op: int, b, a):
        if isinstance(a, float) or isinstance(b, float):
            if op > 0x5D or op == 0x5C: raise Stop('instruction on real numbers')
            return (a + b, a - b, a * b, a / b, 0, __import__('math').fmod(a, b))[op - 0x58]
        big = isinstance(a, Long) or isinstance(b, Long) and not 0x62 <= op <= 0x64; w = w64 if big else w32; un = lambda v: v & ((1 << 64) - 1 if big else 0xFFFFFFFF)
        if op == 0x61: self.mixed = True; return w(a ^ b)
        if op == 0x58: return w(a + b)
        if op == 0x59: return w(a - b)
        if op == 0x5A: return w(a * b)
        if op == 0x5F: return w(a & b)
        if op == 0x60: return w(a | b)
        if op == 0x62: return w(a << (b & (63 if big else 31)))
        if op == 0x63: return w(a >> (b & (63 if big else 31)))
        if op == 0x64: return w(un(a) >> (b & (63 if big else 31)))
        if op in (0x5B, 0x5D): q = abs(a) // abs(b); q = -q if (a < 0) != (b < 0) else q; return w(q if op == 0x5B else a - q * b)
        if op in (0x5C, 0x5E): return w(un(a) // un(b) if op == 0x5C else un(a) % un(b))
        x, y = (un(a), un(b)) if op & 1 else (a, b); r = x + y if op < 0xD8 else x * y if op < 0xDA else x - y; v = w(r)
        if (un(v) if op & 1 else v) != r: raise Stop('overflow')
        return v

    # --- reading a method without running it ---
    def scan(self, i: int, found) -> None:
        """Work out constant calls in MethodDef row i. found(offset in the code, value, name of the method called, whether own code of the program made it)."""
        try: ins, _, loc, eh, _ = self.loaded(i)
        except (Stop, IndexError, struct.error, TypeError): return
        ends = {c[3] for c in eh} | {c[2] for c in eh}
        for at, op, arg in ins:
            if (op in _BR or 0x2B <= op <= 0x44 or op in (0xDD, 0xDE)) and arg is not None: ends.add(_target(at, op, arg))
        nargs = 64; st: list = []; args = [U] * nargs; lv = [U] * len(loc); self.over = {}; self.depth = 0
        def pop():
            v = st.pop() if st else U
            if getattr(v, 'bad', False): raise Stop('unknown value')
            return v
        for at, op, arg in ins:
            if at in ends: st.clear(); lv = [U] * len(loc); self.over = {}
            if 0x2B <= op <= 0x45 or op in (0x2A, 0x7A, 0xDC, 0xDD, 0xDE, 0xFE1A): st.clear(); lv = [U] * len(loc); self.over = {}; continue
            if op == 0x25: st.append(st[-1] if st else U); continue
            if op == 0x26: st and st.pop(); continue
            if 0x0A <= op <= 0x0D or op in (0x13, 0xFE0E): 
                v, k = st.pop() if st else U, op - 10 if op < 0x0E else arg
                if k < len(lv): lv[k] = v
                continue
            if op == 0x80: v = st.pop() if st else U; self.over[arg & 0xFFFFFF] = v; continue
            before = list(st); self.limit = max(0, self.left - STEPS_ONE)
            try:
                if op in (0x28, 0x6F, 0x73):
                    tok = self.real(arg); this, ps, ret = self.shape(tok); own = tok >> 24 == 6
                    if own and ret == 'void' and op != 0x73: raise Stop('changes something')
                    known = not any(getattr(v, 'bad', False) for v in st[len(st) - len(ps) - (this and op != 0x73):]) and len(st) >= len(ps) + (this and op != 0x73)
                    if not known: raise Stop('unknown value')
                    key = (tok, *before[len(before) - len(ps):]) if own and not this and all(isinstance(v, (int, str)) for v in before[len(before) - len(ps):]) else None
                    if key in self.memo and key:
                        del st[len(st) - len(ps):]; v, self.mixed = self.memo[key]
                        if v is U: st.append(U); continue
                        st.append(v)
                    else:
                        self.mixed = False
                        if key: self.memo[key] = U, False
                        self.step(op, arg, st, args, lv, pop)
                        if key and isinstance(st[-1], Arr): del self.memo[key]               # may be changed later
                        elif key: self.memo[key] = st[-1], self.mixed
                    v = st[-1] if st and ret != 'void' else None
                    if isinstance(v, str) or isinstance(v, Arr) and v.kind == 'u1': found(at, v, self.m.member(tok), own, self.mixed)
                else: self.step(op, arg, st, args, lv, pop)
            except (Stop, IndexError, KeyError, TypeError, ValueError, AttributeError, ArithmeticError, struct.error, MemoryError, RecursionError):
                self.depth = 0
                if op in (0x28, 0x6F, 0x73):
                    try: this, ps, ret = self.shape(self.real(arg))
                    except (Stop, IndexError, TypeError): st.clear(); continue
                    n = len(ps) + (this and op != 0x73); st[:] = before[:max(0, len(before) - n)]
                    for v in before[len(before) - n:]:                     # whatever an unknown method got may have been changed by it
                        if isinstance(v, (Arr, Obj)) or hasattr(v, 'state'): v.bad = True
                        elif isinstance(v, Ref): lv = [U] * len(loc)
                    if self.real(arg) >> 24 == 6 and ret == 'void': self.over = {}
                    if ret != 'void' or op == 0x73: st.append(U)
                else:
                    if op == 0x7D and len(before) > 1 and isinstance(before[-2], Obj): before[-2].bad = True
                    if 0x9B <= op <= 0xA4 and len(before) > 2 and isinstance(before[-3], Arr): before[-3].bad = True
                    st.clear()
            if self.left <= 0: break
        self.over = None; self.limit = 0

def _un(v): return v & ((1 << 64) - 1 if isinstance(v, Long) else 0xFFFFFFFF) if isinstance(v, int) else v
def units(b: bytes) -> str:
    """Text with one character per UTF-16 unit, as .NET counts."""
    return ''.join(map(chr, struct.unpack(f'<{len(b) // 2}H', b[:len(b) & ~1])))

_CONV = {0x67: ('i1', 0), 0x68: ('i2', 0), 0x69: ('i4', 0), 0x6A: ('i8', 0), 0x6B: ('r4', 0), 0x6C: ('r8', 0), 0x6D: ('u4', 0), 0x6E: ('u8', 0), 0x76: ('r8', 0), 0xD1: ('u2', 0), 0xD2: ('u1', 0), 0xD3: ('i', 0), 0xE0: ('u', 0), 0xD4: ('i', 1), 0xD5: ('u', 1),
         **{0x82 + k: (t, 1) for k, t in enumerate(('i1', 'i2', 'i4', 'i8', 'u1', 'u2', 'u4', 'u8', 'i', 'u'))}, **{0xB3 + k: (t, 1) for k, t in enumerate(('i1', 'u1', 'i2', 'u2', 'i4', 'u4', 'i8', 'u8'))}}
