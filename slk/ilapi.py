"""Module 4 helper: the only parts of .NET that slk.il knows, each written in Python. All of them are functions of their inputs; none touches files, the network,
processes, the clock or other code. A handler gets (machine, arguments with 'this' first, parameter types) and raises Stop for a use that it does not cover."""
from __future__ import annotations
import base64, hashlib, hmac, re, struct, zlib
from . import aes, des
from .il import Arr, Ch, Long, Ref, Stop, Tok, SIZE, fit, types, units, w32, w64, _un

API: dict = {}
def api(*names):
    def put(f):
        for n in names: API[n] = f
        return f
    return put

class Nat:
    """An object of .NET itself."""
    bad = False; state = True
    def __init__(self, what: str, **k): self.what = what; self.__dict__.update(k)

def raw(a) -> bytes:
    if not isinstance(a, Arr) or a.kind != 'u1': raise Stop('bytes expected')
    return bytes(a.v)
def arr(m, b: bytes) -> Arr: m.room -= len(b); m.charge(len(b) // 256); m.room < 0 and _stop('out of memory'); return Arr('u1', bytearray(b))
def _stop(why): raise Stop(why)
def utf16(s: str) -> bytes: return struct.pack(f'<{len(s)}H', *map(ord, s))
def text(v, t: str = 'object') -> str:
    """ToString() of a value with static type t."""
    if v is None: return ''
    if isinstance(v, str): return v
    if isinstance(v, Ch) or t == 'char': return chr(v)
    if t == 'bool': return 'True' if v else 'False'
    if isinstance(v, int): return str(int(_un(v) if t in ('u4', 'u8') else v))
    if isinstance(v, Nat) and v.what == 'sb': return v.s
    raise Stop('text of an object')
def _slice(v, a: list):
    """v[start:start + count] with the checks of .NET."""
    if not a: return v
    i = a[0]; n = a[1] if len(a) > 1 else len(v) - i
    if i < 0 or n < 0 or i + n > len(v): raise Stop('outside a text or array')
    return v[i:i + n]

# --- texts ----------------------------------------------------------------------------------
S = 'System.String::'
@api(S + 'get_Length')
def _(m, a, p): return len(a[0])
@api(S + 'get_Chars')
def _(m, a, p): return ord(a[0][a[1]]) if 0 <= a[1] else _stop('outside a text')
@api(S + 'ToCharArray')
def _(m, a, p): s = _slice(a[0], a[1:]); m.room -= len(s); return Arr('char', list(map(ord, s)))
@api(S + '.ctor')
def _(m, a, p):
    if p[0] == 'char': m.charge(a[1] // 64); return chr(a[0]) * min(a[1], 1_000_000)
    return ''.join(map(chr, _slice(a[0].v, a[1:]))) if isinstance(a[0], Arr) and a[0].kind == 'char' else _stop('text from a pointer')
@api(S + 'Concat')
def _(m, a, p):
    if len(a) == 1 and isinstance(a[0], Arr): a, p = a[0].v, ['object'] * len(a[0].v)
    s = ''.join(text(v, t) for v, t in zip(a, p)); m.charge(len(s) // 64); return s
@api(S + 'Join')
def _(m, a, p): return text(a[0], p[0]).join(text(v, a[1].kind) for v in _items(a[1])) if len(a) == 2 else _stop('this kind of Join')
@api(S + 'Substring')
def _(m, a, p): return _slice(a[0], a[1:])
@api(S + 'Remove')
def _(m, a, p): cut = _slice(a[0], a[1:]); return a[0][:a[1]] + a[0][a[1] + len(cut):]
@api(S + 'Insert')
def _(m, a, p): return a[0][:a[1]] + a[2] + a[0][a[1]:]
@api(S + 'Replace')
def _(m, a, p): x, y = text(a[1], p[1]), text(a[2], p[2]); return a[0].replace(x, y) if x and len(a) == 3 else _stop('this kind of Replace')
@api(S + 'Split')
def _(m, a, p):
    seps = a[1].v if isinstance(a[1], Arr) else [a[1]]; k = a[1].kind if isinstance(a[1], Arr) else p[1]; seps = [text(x, k) for x in seps] or [' ']
    if len(a) > 2 and (p[2] != 'System.StringSplitOptions' or a[2] > 1) or not all(seps): raise Stop('this kind of Split')
    r = re.split('|'.join(map(re.escape, seps)), a[0]); return Arr('string', [x for x in r if x or len(a) < 3 or not a[2]])
def _strip(f):
    def g(m, a, p): cs = None if len(a) < 2 or isinstance(a[1], Arr) and not a[1].v else ''.join(chr(c) for c in (a[1].v if isinstance(a[1], Arr) else [a[1]])); return f(a[0], cs)
    return g
API.update({S + 'Trim': _strip(str.strip), S + 'TrimStart': _strip(str.lstrip), S + 'TrimEnd': _strip(str.rstrip)})
@api(S + 'ToLower', S + 'ToLowerInvariant')
def _(m, a, p): return ''.join(c.lower() if len(c.lower()) == 1 else c for c in a[0])
@api(S + 'ToUpper', S + 'ToUpperInvariant')
def _(m, a, p): return ''.join(c.upper() if len(c.upper()) == 1 else c for c in a[0])
@api(S + 'IndexOf')
def _(m, a, p): return a[0].find(text(a[1], p[1]), *a[2:3]) if len(a) < 4 and (len(a) < 3 or p[2] == 'i4') else _stop('this kind of IndexOf')
@api(S + 'LastIndexOf')
def _(m, a, p): return a[0].rfind(text(a[1], p[1])) if len(a) == 2 else _stop('this kind of LastIndexOf')
@api(S + 'Contains')
def _(m, a, p): return int(text(a[1], p[1]) in a[0]) if len(a) == 2 else _stop('this kind of Contains')
@api(S + 'StartsWith')
def _(m, a, p): return int(a[0].startswith(text(a[1], p[1]))) if len(a) == 2 else _stop('this kind of StartsWith')
@api(S + 'EndsWith')
def _(m, a, p): return int(a[0].endswith(text(a[1], p[1]))) if len(a) == 2 else _stop('this kind of EndsWith')
@api(S + 'PadLeft')
def _(m, a, p): return a[0].rjust(min(a[1], 1_000_000), chr(a[2]) if len(a) > 2 else ' ')
@api(S + 'PadRight')
def _(m, a, p): return a[0].ljust(min(a[1], 1_000_000), chr(a[2]) if len(a) > 2 else ' ')
@api(S + 'IsNullOrEmpty')
def _(m, a, p): return int(not a[0])
@api(S + 'IsNullOrWhiteSpace')
def _(m, a, p): return int(not (a[0] or '').strip())
@api(S + 'op_Equality', S + 'Equals')
def _(m, a, p): return int(a[0] == a[1]) if len(a) == 2 else _stop('this kind of Equals')
@api(S + 'op_Inequality')
def _(m, a, p): return int(a[0] != a[1])
@api(S + 'Intern', S + 'IsInterned', S + 'ToString', S + 'Clone', S + 'Copy')
def _(m, a, p): return a[0]
@api(S + 'op_Implicit')                                           # text as ReadOnlySpan<char>, which newer compilers use to join
def _(m, a, p): return a[0]
@api('System.ReadOnlySpan`1::.ctor')
def _(m, a, p): return chr(a[0].get() if isinstance(a[0], Ref) else a[0]) if len(a) == 1 and isinstance(a[0], (Ref, int)) else _stop('this kind of span')
@api(S + 'Format')
def _(m, a, p):
    if p[0] != 'string': raise Stop('this kind of Format')
    vs = a[1].v if isinstance(a[1], Arr) else a[1:]
    if re.search(r'\{\{|\}\}|\{\d+[^}\d]', a[0]): raise Stop('this kind of Format')
    return re.sub(r'\{(\d+)\}', lambda k: text(vs[int(k[1])]), a[0])
@api('System.Object::ToString', 'System.Char::ToString', 'System.Int32::ToString', 'System.Byte::ToString', 'System.UInt32::ToString', 'System.Int64::ToString', 'System.Int16::ToString', 'System.UInt16::ToString')
def _(m, a, p):
    if len(a) == 1: return text(a[0])
    f = re.fullmatch('([XxDd])(\\d?)', a[1] or '') if len(a) == 2 and p[1] == 'string' else None
    return f'{_un(a[0]) if f[1] in "Xx" else a[0]:0{f[2] or 1}{f[1].replace("D", "d")}}' if f else _stop('this number format')
@api('System.Char::ToString')
def _(m, a, p): return chr(a[-1])
@api('System.Char::IsDigit', 'System.Char::IsNumber')
def _(m, a, p): return int(chr(a[0]).isdigit()) if len(a) == 1 else _stop('this kind of test')
@api('System.Char::IsLetter')
def _(m, a, p): return int(chr(a[0]).isalpha()) if len(a) == 1 else _stop('this kind of test')
@api('System.Char::IsLetterOrDigit')
def _(m, a, p): return int(chr(a[0]).isalnum()) if len(a) == 1 else _stop('this kind of test')
@api('System.Char::IsUpper')
def _(m, a, p): return int(chr(a[0]).isupper()) if len(a) == 1 else _stop('this kind of test')
@api('System.Char::IsLower')
def _(m, a, p): return int(chr(a[0]).islower()) if len(a) == 1 else _stop('this kind of test')
@api('System.Char::ToUpper', 'System.Char::ToUpperInvariant')
def _(m, a, p): return ord(chr(a[0]).upper()[0])
@api('System.Char::ToLower', 'System.Char::ToLowerInvariant')
def _(m, a, p): return ord(chr(a[0]).lower()[0])

B = 'System.Text.StringBuilder::'
@api(B + '.ctor')
def _(m, a, p): return Nat('sb', s=a[0] or '' if p and p[0] == 'string' else '')
@api(B + 'Append')
def _(m, a, p):
    s = chr(a[1]) * min(a[2], 1_000_000) if p[1:] == ['char', 'i4'] else ''.join(map(chr, a[1].v)) if isinstance(a[1], Arr) and a[1].kind == 'char' and len(a) == 2 else _slice(a[1], a[2:]) if isinstance(a[1], str) else text(a[1], p[1]) if len(a) == 2 else _stop('this kind of Append')
    a[0].s += s; m.charge(len(a[0].s) // 2048); return a[0]
@api(B + 'AppendLine')
def _(m, a, p): a[0].s += (a[1] or '' if len(a) > 1 else '') + '\r\n'; return a[0]
@api(B + 'Insert')
def _(m, a, p): a[0].s = a[0].s[:a[1]] + text(a[2], p[2]) + a[0].s[a[1]:]; return a[0] if len(a) == 3 else _stop('this kind of Insert')
@api(B + 'Remove')
def _(m, a, p): a[0].s = a[0].s[:a[1]] + a[0].s[a[1] + a[2]:]; return a[0]
@api(B + 'Replace')
def _(m, a, p): x = text(a[1], p[1]); a[0].s = a[0].s.replace(x, text(a[2], p[2])) if x and len(a) == 3 else _stop('this kind of Replace'); return a[0]
@api(B + 'ToString')
def _(m, a, p): return _slice(a[0].s, a[1:])
@api(B + 'get_Length')
def _(m, a, p): return len(a[0].s)
@api(B + 'set_Length')
def _(m, a, p): a[0].s = a[0].s[:a[1]].ljust(min(a[1], 1_000_000), '\0')
@api(B + 'get_Chars')
def _(m, a, p): return ord(a[0].s[a[1]])
@api(B + 'set_Chars')
def _(m, a, p): a[0].s = a[0].s[:a[1]] + chr(a[2]) + a[0].s[a[1] + 1:]
@api(B + 'Clear')
def _(m, a, p): a[0].s = ''; return a[0]

# Visual Basic's own functions
V = 'Microsoft.VisualBasic.'
@api(V + 'Strings::StrReverse')
def _(m, a, p): m.mixed = True; return (a[0] or '')[::-1]
@api(V + 'Strings::Asc', V + 'Strings::AscW')
def _(m, a, p): c = a[0] if p[0] == 'char' else ord(a[0][0]); return c if c < 128 or p[0] == 'x' else _stop('local code page') if c > 255 else c
@api(V + 'Strings::Chr', V + 'Strings::ChrW')
def _(m, a, p): return a[0] & 0xFFFF if 0 <= a[0] < 128 or a[0] > 159 else _stop('local code page')
@api(V + 'Strings::Len')
def _(m, a, p): return len(a[0] or '')
@api(V + 'Strings::Mid')
def _(m, a, p): return a[0][a[1] - 1:][:a[2] if len(a) > 2 else None] if a[1] > 0 else _stop('outside a text')
@api(V + 'Strings::Left')
def _(m, a, p): return a[0][:a[1]]
@api(V + 'Strings::Right')
def _(m, a, p): return a[0][-a[1]:] if a[1] else ''
@api(V + 'Strings::Replace')
def _(m, a, p): return a[0].replace(a[1], a[2] or '') if a[1] and a[3:] == [1, -1, 0] else _stop('this kind of Replace')
@api(V + 'CompilerServices.Conversions::ToString')
def _(m, a, p): return text(a[0], p[0])
@api(V + 'CompilerServices.Conversions::ToInteger', V + 'CompilerServices.Conversions::ToByte', V + 'CompilerServices.Conversions::ToLong')
def _(m, a, p):
    if p[0] != 'string': return int(a[0]) if isinstance(a[0], int) else _stop('this conversion')
    s = a[0].strip().lower(); return w32(int(s[2:], 16)) if s[:2] == '&h' else w32(int(s))
@api(V + 'CompilerServices.Operators::CompareString')
def _(m, a, p): x, y = a[0] or '', a[1] or ''; return 0 if x == y else -1 if x < y else 1
@api(V + 'CompilerServices.Operators::ConcatenateObject')
def _(m, a, p): return text(a[0]) + text(a[1])

# --- numbers and bytes ----------------------------------------------------------------------
C = 'System.Convert::'
@api(C + 'FromBase64String')
def _(m, a, p):
    s = re.sub(r'[ \t\r\n]', '', a[0]); m.mixed = True
    if len(s) % 4 or not re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', s): raise Stop('not base64')
    return arr(m, base64.b64decode(s))
@api(C + 'ToBase64String')
def _(m, a, p): return base64.b64encode(_slice(raw(a[0]), a[1:])).decode() if all(t == 'i4' for t in p[1:]) else _stop('this kind of ToBase64String')
@api(C + 'FromHexString')
def _(m, a, p): m.mixed = True; return arr(m, bytes.fromhex(a[0]))
def _number(kind):
    def f(m, a, p):
        if isinstance(a[0], str):
            b = a[1] if len(a) > 1 and p[1] == 'i4' else 10; s = a[0].strip(); m.mixed = True
            if not re.fullmatch(r'[+-]?[0-9a-fA-F]+' if b == 16 else r'[+-]?\d+', re.sub('^0[xX]', '', s) if b == 16 else s) and b in (10, 16) or b not in (2, 8, 10, 16): raise Stop('not a number')
            v = int(s, b); r = fit(v, kind); return r if _un(r) == v or r == v else _stop('number is too large')
        if isinstance(a[0], float) or a[0] is None: raise Stop('this conversion')
        r = fit(a[0], kind); return r if r == (_un(a[0]) if p[0] in ('u4', 'u8') else a[0]) or _un(r) == a[0] else _stop('number is too large')
    return f
API.update({C + 'To' + n: _number(k) for n, k in (('Byte', 'u1'), ('SByte', 'i1'), ('Int16', 'i2'), ('UInt16', 'u2'), ('Int32', 'i4'), ('UInt32', 'u4'), ('Int64', 'i8'), ('UInt64', 'u8'))})
@api(C + 'ToChar')
def _(m, a, p): return a[0] if isinstance(a[0], int) and 0 <= a[0] < 65536 else _stop('this conversion')
@api(C + 'ToString')
def _(m, a, p):
    if len(a) == 1: return text(a[0], p[0])
    return {16: f'{_un(a[0]):x}', 2: f'{_un(a[0]):b}', 8: f'{_un(a[0]):o}', 10: str(a[0])}[a[1]] if p[1] == 'i4' else text(a[0], p[0]) if p[1] == 'System.IFormatProvider' else _stop('this conversion')
@api(C + 'ToBoolean')
def _(m, a, p): return int(a[0].strip().lower() == 'true') if isinstance(a[0], str) else int(a[0] != 0)
def _parse(kind):
    def f(m, a, p):
        style = a[1] if len(a) > 1 and p[1] == 'System.Globalization.NumberStyles' else 7
        if len(a) > 2 and p[2] != 'System.IFormatProvider' or style not in (7, 515, 512): raise Stop('this kind of Parse')
        return _number(kind)(m, [a[0], 10 if style == 7 else 16], ['string', 'i4'])
    return f
API.update({f'System.{n}::Parse': _parse(k) for n, k in (('Byte', 'u1'), ('Int32', 'i4'), ('UInt32', 'u4'), ('Int16', 'i2'), ('UInt16', 'u2'), ('Int64', 'i8'))})

BC = 'System.BitConverter::'
@api(BC + 'GetBytes')
def _(m, a, p): n = SIZE[p[0]]; return arr(m, (int(a[0]) & (1 << 8 * n) - 1).to_bytes(n, 'little')) if p[0] not in ('r4', 'r8') else _stop('real numbers')
def _bits(kind): return lambda m, a, p: fit(int.from_bytes(_slice(raw(a[0]), [a[1], SIZE[kind]]), 'little'), kind)
API.update({BC + 'To' + n: _bits(k) for n, k in (('Int16', 'i2'), ('UInt16', 'u2'), ('Int32', 'i4'), ('UInt32', 'u4'), ('Int64', 'i8'), ('UInt64', 'u8'), ('Char', 'u2'))})
@api(BC + 'ToString')
def _(m, a, p): return _slice(raw(a[0]), a[1:]).hex('-').upper()

E = 'System.Text.Encoding::'
API.update({E + 'get_' + n: (lambda c: lambda m, a, p: Nat('enc', code=c))(c) for n, c in (('UTF8', 'utf-8'), ('Unicode', 'utf-16le'), ('ASCII', 'ascii'), ('BigEndianUnicode', 'utf-16be'), ('Default', 'local'), ('Latin1', 'latin-1'))})
API.update({f'System.Text.{n}::.ctor': (lambda c: lambda m, a, p: Nat('enc', code=c) if not a else _stop('encoding with options'))(c) for n, c in (('UTF8Encoding', 'utf-8'), ('UnicodeEncoding', 'utf-16le'), ('ASCIIEncoding', 'ascii'))})
@api(E + 'GetEncoding')
def _(m, a, p):
    c = {65001: 'utf-8', 'utf-8': 'utf-8', 1200: 'utf-16le', 'utf-16': 'utf-16le', 20127: 'ascii', 'us-ascii': 'ascii', 28591: 'latin-1', 'iso-8859-1': 'latin-1', 1252: 'cp1252', 'windows-1252': 'cp1252', 0: 'local'}.get(a[0].lower() if isinstance(a[0], str) else a[0])
    return Nat('enc', code=c) if c and len(a) == 1 else _stop('this encoding')
@api(E + 'GetString')
def _(m, a, p):
    b = _slice(raw(a[1]), a[2:]); c = a[0].code; m.charge(len(b) // 64)
    if c == 'local': c = 'cp1252' if max(b, default=0) > 127 else 'ascii'           # the usual western code page
    return units(b) if c == 'utf-16le' else b.decode(c, 'replace').replace('\ufffd', '?' if c == 'ascii' else '\ufffd') if c not in ('utf-8', 'utf-16be') else units(b.decode(c, 'replace').encode('utf-16le', 'surrogatepass'))
@api(E + 'GetBytes')
def _(m, a, p):
    if len(a) != 2: raise Stop('this kind of GetBytes')
    s = a[1] if isinstance(a[1], str) else ''.join(map(chr, a[1].v)); c = 'cp1252' if a[0].code == 'local' else a[0].code
    return arr(m, utf16(s) if c == 'utf-16le' else utf16(s).decode('utf-16le', 'replace').encode(c, 'replace'))
@api(E + 'GetChars')
def _(m, a, p): return Arr('char', list(map(ord, API[E + 'GetString'](m, a, p))))
for _n in ('GetString', 'GetBytes', 'GetChars'):
    for _c in ('UTF8Encoding', 'UnicodeEncoding', 'ASCIIEncoding'): API[f'System.Text.{_c}::{_n}'] = API[E + _n]

# --- arrays and collections -----------------------------------------------------------------
@api('System.Runtime.CompilerServices.RuntimeHelpers::InitializeArray')
def _(m, a, p):
    f = a[1].token & 0xFFFFFF; n = SIZE[a[0].kind]; b = m.m.pe.read(m.field_data[f], n * len(a[0].v)); k = a[0].kind
    if len(b) != n * len(a[0].v): raise Stop('array data is cut short')
    a[0].v[:] = b if k == 'u1' else list(struct.unpack(f'<{len(a[0].v)}{"f" if k == "r4" else "d"}', b)) if k[0] == 'r' else [fit(int.from_bytes(b[i:i + n], 'little'), k) for i in range(0, len(b), n)]
@api('System.Array::Reverse')
def _(m, a, p):
    i, n = a[1:] or (0, len(a[0].v)); v = _slice(a[0].v, [i, n]); m.mixed = True; m.charge(n // 64); a[0].v[i:i + n] = v[::-1]
@api('System.Array::Copy', 'System.Array::ConstrainedCopy')
def _(m, a, p): s, i, d, j, n = a if len(a) == 5 else (a[0], 0, a[1], 0, a[2]); _move(m, s, i, d, j, n)
def _move(m, s, i, d, j, n):
    if s.kind != d.kind: raise Stop('arrays of different kinds')
    v = _slice(s.v, [i, n])[:]; _slice(d.v, [j, n]); m.charge(n // 64); d.v[j:j + n] = v
@api('System.Buffer::BlockCopy')
def _(m, a, p):
    s, i, d, j, n = a
    if s.kind == d.kind == 'u1': _move(m, s, i, d, j, n); return
    b = _slice(_bytes(s), [i, n]); x = bytearray(_bytes(d)); _slice(x, [j, n]); x[j:j + n] = b; k = SIZE[d.kind]; m.charge(len(x) // 16); d.v[:] = x if d.kind == 'u1' else [fit(int.from_bytes(x[q:q + k], 'little'), d.kind) for q in range(0, len(x), k)]
def _bytes(a): k = SIZE[a.kind]; return bytes(a.v) if k == 1 and a.kind == 'u1' else b''.join((v & (1 << 8 * k) - 1).to_bytes(k, 'little') for v in a.v)
@api('System.Array::Clear')
def _(m, a, p):
    i, n = a[1:] or (0, len(a[0].v)); _slice(a[0].v, [i, n])
    for k in range(i, i + n): a[0].v[k] = None if a[0].v[k] is None or isinstance(a[0].v[k], str) else 0
@api('System.Array::Clone')
def _(m, a, p): m.room -= len(a[0].v); return Arr(a[0].kind, a[0].v[:])
@api('System.Array::get_Length', 'System.Array::GetLength', 'System.Array::GetUpperBound', 'System.Array::get_LongLength')
def _(m, a, p): return len(a[0].v)
API['System.Array::GetUpperBound'] = lambda m, a, p: len(a[0].v) - 1
@api('System.Array::CopyTo')
def _(m, a, p): _move(m, a[0], 0, a[1], a[2], len(a[0].v))
@api('System.Array::Resize')
def _(m, a, p):
    o = a[0].get(); n = m.array(o.kind, a[1]) if o else _stop('null array'); k = min(len(o.v), a[1]); n.v[:k] = o.v[:k]; a[0].put(n)
@api('System.Array::IndexOf')
def _(m, a, p): return next((i for i, v in enumerate(a[0].v) if v == a[1]), -1) if len(a) == 2 else _stop('this kind of IndexOf')
def _items(x):
    if isinstance(x, (Arr, Nat)) and hasattr(x, 'v'): return x.v
    return [Ch(ord(c)) for c in x] if isinstance(x, str) else _stop('this collection')
G = 'System.Collections.Generic.'
@api(G + 'List`1::.ctor', G + 'Stack`1::.ctor', G + 'Queue`1::.ctor')
def _(m, a, p): return Nat('list', v=list(_items(a[0])) if a and not isinstance(a[0], int) else [], kind=getattr(a[0], 'kind', 'object') if a else 'object')
@api(G + 'List`1::Add')
def _(m, a, p): a[0].v.append(a[1])
@api(G + 'List`1::AddRange')
def _(m, a, p): a[0].v += _items(a[1])
@api(G + 'List`1::get_Item')
def _(m, a, p): return a[0].v[a[1]] if a[1] >= 0 else _stop('outside a list')
@api(G + 'List`1::set_Item')
def _(m, a, p): a[0].v[a[1]] = a[2]
@api(G + 'List`1::get_Count', G + 'Dictionary`2::get_Count')
def _(m, a, p): return len(a[0].v)
@api(G + 'List`1::Reverse')
def _(m, a, p): m.mixed = True; a[0].v.reverse() if len(a) == 1 else _stop('this kind of Reverse')
@api(G + 'Dictionary`2::.ctor')
def _(m, a, p): return Nat('dict', v={})
@api(G + 'Dictionary`2::ContainsKey')
def _(m, a, p): return int(a[1] in a[0].v)
@api(G + 'Dictionary`2::Add', G + 'Dictionary`2::set_Item')
def _(m, a, p): a[0].v[a[1]] = a[2]
@api(G + 'Dictionary`2::get_Item')
def _(m, a, p): return a[0].v[a[1]]
@api(G + 'Dictionary`2::TryGetValue')
def _(m, a, p):
    if a[1] in a[0].v: a[2].put(a[0].v[a[1]]); return 1
    return 0
L = 'System.Linq.Enumerable::'
def _elem(x):
    """Element kind of a sequence; lists do not know theirs, so it is taken from the content."""
    return x.kind if isinstance(x, Arr) else 'char' if isinstance(x, str) else getattr(x, 'kind', 'object')
def _seq(x, v): return Nat('list', v=list(v), kind=_elem(x))
@api(L + 'Reverse')
def _(m, a, p): m.mixed = True; return _seq(a[0], list(_items(a[0]))[::-1])
@api(L + 'Skip')
def _(m, a, p): return _seq(a[0], _items(a[0])[max(a[1], 0):])
@api(L + 'Take')
def _(m, a, p): return _seq(a[0], _items(a[0])[:max(a[1], 0)])
@api(L + 'Concat')
def _(m, a, p): return _seq(a[0], [*_items(a[0]), *_items(a[1])])
@api(L + 'Count')
def _(m, a, p): return len(_items(a[0])) if len(a) == 1 else _stop('this kind of Count')
@api(L + 'ToList')
def _(m, a, p): return _seq(a[0], _items(a[0]))
@api(L + 'ToArray')
def _(m, a, p): return _array(a[0])
@api(G + 'List`1::ToArray')
def _(m, a, p): return _array(a[0])
def _array(x):
    v, k = list(_items(x)), _elem(x)
    if k == 'object' and v and all(isinstance(i, int) for i in v): raise Stop('a list of unknown numbers')           # the element type was erased
    return Arr('string' if k == 'object' and v and all(isinstance(i, str) for i in v) else k, bytearray(v) if k == 'u1' else v)

# --- streams in memory ----------------------------------------------------------------------
def _in(m, s) -> bytes:
    """All that is left to read in a stream."""
    if s.what == 'ms': b = bytes(s.b[s.at:]); s.at = len(s.b); return b
    if s.what in ('zip', 'crypt') and not s.write:
        if s.b is None:
            d = _in(m, s.base)
            if s.what == 'crypt': s.b = s.by(m, d)
            else:
                try: s.b = zlib.decompressobj(s.bits).decompress(d, 50_000_000)
                except zlib.error: raise Stop('damaged compressed data') from None
            m.room -= len(s.b); m.room < 0 and _stop('out of memory'); m.charge(len(s.b) // 256); m.mixed = True
        b = s.b[s.at:]; s.at = len(s.b); return b
    raise Stop('reading this stream')
def _out(m, s, b: bytes) -> None:
    m.charge(len(b) // 64)
    if s.what == 'ms': s.b[s.at:s.at + len(b)] = b; s.at += len(b); m.room -= len(b); m.room < 0 and _stop('out of memory')
    elif s.what == 'crypt' and s.write: s.held += b
    else: raise Stop('writing this stream')
def _close(m, s) -> None:
    if s.what == 'crypt' and s.write and not s.done: s.done = True; m.mixed = True; _out(m, s.base, s.by(m, bytes(s.held)))
ST = ('System.IO.Stream::', 'System.IO.MemoryStream::', 'System.Security.Cryptography.CryptoStream::', 'System.IO.Compression.GZipStream::', 'System.IO.Compression.DeflateStream::')
on_streams = lambda *ns: api(*[s + n for s in ST for n in ns])
@api('System.IO.MemoryStream::.ctor')
def _(m, a, p): return Nat('ms', b=bytearray(_slice(raw(a[0]), a[1:3] if len(p) > 2 else [])) if a and isinstance(a[0], Arr) else bytearray(), at=0)
@api('System.IO.Compression.GZipStream::.ctor')
def _(m, a, p): return Nat('zip', base=a[0], bits=31, b=None, at=0, write=False) if p[1] == 'System.IO.Compression.CompressionMode' and a[1] == 0 else _stop('compressing')
@api('System.IO.Compression.DeflateStream::.ctor')
def _(m, a, p): return Nat('zip', base=a[0], bits=-15, b=None, at=0, write=False) if p[1] == 'System.IO.Compression.CompressionMode' and a[1] == 0 else _stop('compressing')
@api('System.Security.Cryptography.CryptoStream::.ctor')
def _(m, a, p): return Nat('crypt', base=a[0], by=a[1].by, write=a[2] == 1, b=None, at=0, held=bytearray(), done=False)
@on_streams('Read')
def _(m, a, p):
    s, d, i, n = a; old = s.at; b = _in(m, s)[:n]; s.at = (len(s.b) if s.what == 'ms' and not b else old) + len(b); _slice(d.v, [i, n]); d.v[i:i + len(b)] = b; return len(b)
@on_streams('ReadByte')
def _(m, a, p): s = a[0]; old = s.at; b = _in(m, s)[:1]; s.at = old + len(b); return b[0] if b else -1
@on_streams('Write')
def _(m, a, p): _out(m, a[0], _slice(raw(a[1]), a[2:]))
@on_streams('WriteByte')
def _(m, a, p): _out(m, a[0], bytes([a[1] & 255]))
@on_streams('CopyTo')
def _(m, a, p): _out(m, a[1], _in(m, a[0]))
@on_streams('Flush', 'Seek', 'get_CanRead')
def _(m, a, p): return None if len(a) == 1 else _stop('seeking')
@on_streams('Close', 'Dispose', 'FlushFinalBlock')
def _(m, a, p): _close(m, a[0])
@on_streams('get_Length')
def _(m, a, p): return Long(len(a[0].b)) if a[0].what == 'ms' else _stop('length of this stream')
@on_streams('get_Position')
def _(m, a, p): return Long(a[0].at)
@on_streams('set_Position')
def _(m, a, p): a[0].at = int(a[1]) if a[0].what == 'ms' and 0 <= a[1] <= len(a[0].b) else _stop('seeking')
@api('System.IO.MemoryStream::ToArray')
def _(m, a, p): return arr(m, bytes(a[0].b))
@api('System.IDisposable::Dispose')
def _(m, a, p): isinstance(a[0], Nat) and _close(m, a[0].base if a[0].what == 'reader' else a[0]) if isinstance(a[0], Nat) and a[0].what in ('crypt', 'reader') else None
@api('System.IO.StreamReader::.ctor')
def _(m, a, p): return Nat('reader', base=a[0], code=a[1].code if len(a) > 1 and p[1] == 'System.Text.Encoding' else 'utf-8') if p[0] == 'System.IO.Stream' else _stop('reading a file')
@api('System.IO.TextReader::ReadToEnd', 'System.IO.StreamReader::ReadToEnd')
def _(m, a, p): b = _in(m, a[0].base).removeprefix(b'\xef\xbb\xbf'); return API[E + 'GetString'](m, [Nat('enc', code=a[0].code), Arr('u1', bytearray(b))], p)
@api('System.IO.BinaryReader::.ctor')
def _(m, a, p): return Nat('reader', base=a[0], code='utf-8') if len(a) == 1 and a[0].what == 'ms' else _stop('this reader')
def _take(a, n): s = a[0].base; b = bytes(s.b[s.at:s.at + n]); s.at += len(b); return b if len(b) == n else _stop('end of the data')
R = 'System.IO.BinaryReader::'
API.update({R + 'Read' + n: (lambda k: lambda m, a, p: fit(int.from_bytes(_take(a, SIZE[k]), 'little'), k))(k) for n, k in (('Byte', 'u1'), ('SByte', 'i1'), ('Int16', 'i2'), ('UInt16', 'u2'), ('Int32', 'i4'), ('UInt32', 'u4'), ('Int64', 'i8'), ('UInt64', 'u8'), ('Boolean', 'bool'))})
@api(R + 'ReadBytes')
def _(m, a, p): s = a[0].base; b = bytes(s.b[s.at:s.at + max(a[1], 0)]); s.at += len(b); return arr(m, b)
@api(R + 'ReadString')
def _(m, a, p):
    n = k = 0
    while True:
        c = _take(a, 1)[0]; n |= (c & 127) << k; k += 7
        if c < 128: break
    return units(_take(a, n).decode('utf-8', 'replace').encode('utf-16le', 'surrogatepass'))
@api(R + 'get_BaseStream')
def _(m, a, p): return a[0].base
@api(R + 'Close', 'System.IO.TextReader::Close', 'System.IO.StreamReader::Close', 'System.IO.TextReader::Dispose')
def _(m, a, p): return None

# --- hashes and ciphers ---------------------------------------------------------------------
Y = 'System.Security.Cryptography.'
_HASH = {'MD5': 'md5', 'SHA1': 'sha1', 'SHA256': 'sha256', 'SHA384': 'sha384', 'SHA512': 'sha512'}
def _hash_new(h): return lambda m, a, p: Nat('hash', h=h, key=None) if not a else _stop('hash by name')
def _hash_all(h): return lambda m, a, p: arr(m, hashlib.new(h, raw(a[0]), usedforsecurity=False).digest())
for _n, _h in _HASH.items():
    API[f'{Y}{_n}::Create'] = _hash_new(_h); API[f'{Y}{_n}::HashData'] = _hash_all(_h)
    for _c in ('CryptoServiceProvider', 'Managed', 'Cng'): API[f'{Y}{_n}{_c}::.ctor'] = _hash_new(_h)
    API[f'{Y}HMAC{_n}::.ctor'] = (lambda h: lambda m, a, p: Nat('hash', h=h, key=raw(a[0])) if a else _stop('a random key'))(_h)
@api(Y + 'HashAlgorithm::ComputeHash')
def _(m, a, p):
    if p[1] != 'u1[]': raise Stop('hash of a stream')
    b = _slice(raw(a[1]), a[2:]); m.charge(len(b) // 64); m.mixed = True; return arr(m, hashlib.new(a[0].h, b, usedforsecurity=False).digest() if a[0].key is None else hmac.new(a[0].key, b, a[0].h).digest())
@api(Y + 'HashAlgorithm::Clear', Y + 'HashAlgorithm::Dispose', Y + 'SymmetricAlgorithm::Clear', Y + 'SymmetricAlgorithm::Dispose', Y + 'DeriveBytes::Dispose', Y + 'HashAlgorithm::Initialize', 'System.GC::SuppressFinalize', 'System.Threading.Monitor::Exit', 'System.GC::KeepAlive')
def _(m, a, p): return None
@api('System.Threading.Monitor::Enter')
def _(m, a, p): len(a) > 1 and a[1].put(1)
@api(Y + 'HashAlgorithmName::get_SHA1', Y + 'HashAlgorithmName::get_SHA256', Y + 'HashAlgorithmName::get_SHA384', Y + 'HashAlgorithmName::get_SHA512', Y + 'HashAlgorithmName::get_MD5')
def _(m, a, p): raise Stop('hash name')
for _n, _h in _HASH.items(): API[f'{Y}HashAlgorithmName::get_{_n}'] = (lambda h: lambda m, a, p: Nat('name', h=h))(_h)
@api(Y + 'Rfc2898DeriveBytes::.ctor')
def _(m, a, p):
    if p[1] != 'u1[]': raise Stop('a random salt')
    n = a[2] if len(a) > 2 else 1000; h = a[3].h if len(a) > 3 else 'sha1'; m.charge(n); return Nat('derive', at=0, out=lambda k: hashlib.pbkdf2_hmac(h, _pw(a[0]), raw(a[1]), n, k), cost=n // 20)
def _pw(x): return utf16(x).decode('utf-16le', 'replace').encode() if isinstance(x, str) else raw(x)
@api(Y + 'Rfc2898DeriveBytes::GetBytes')
def _(m, a, p):
    s = a[0]; n = a[1]
    if not 0 < n <= 4096: raise Stop('this amount of key')
    m.charge(s.cost * (1 + n // 20)); b = s.out(s.at + n)[s.at:]; s.at += n; return arr(m, b)
@api(Y + 'PasswordDeriveBytes::.ctor')
def _(m, a, p):
    """Microsoft's extension of PBKDF1, with its known fault in how leftovers are used."""
    h = {'sha1': 'sha1', 'md5': 'md5', 'sha256': 'sha256', 'sha512': 'sha512', 'sha384': 'sha384'}.get(a[2].lower().replace('-', '')) if len(a) > 2 and p[2] == 'string' else 'sha1' if len(a) == 2 else None; n = a[3] if len(a) > 3 else 100
    if not h or p[1] != 'u1[]': raise Stop('this way to make a key')
    m.charge(n); b = _pw(a[0]) + (raw(a[1]) if a[1] else b'')
    for _ in range(max(n - 1, 1)): b = hashlib.new(h, b, usedforsecurity=False).digest()
    return Nat('pbkdf1', base=b, h=h, n=0, extra=b'', used=0)
@api(Y + 'PasswordDeriveBytes::GetBytes', Y + 'DeriveBytes::GetBytes')
def _(m, a, p):
    s, n = a
    if s.what == 'derive': return API[Y + 'Rfc2898DeriveBytes::GetBytes'](m, a, p)
    if not 0 < n <= 4096: raise Stop('this amount of key')
    left = len(s.extra) - s.used; out = b''
    if s.extra:
        if left >= n: b = s.extra[s.used:s.used + n]; s.used += n; s.extra = s.extra if left > n else b''; return arr(m, b)
        if 2 * left > len(s.extra): raise Stop('.NET fails here')
        out = s.extra[left:left + left]; s.extra = b''
    b = b''
    while len(b) < n - len(out):
        if s.n > 999: raise Stop('this amount of key')
        b += hashlib.new(s.h, (str(s.n).encode() if s.n else b'') + s.base, usedforsecurity=False).digest(); s.n += 1
    if len(b) + len(out) > n: s.extra, s.used = b, n - len(out)
    return arr(m, out + b[:n - len(out)])

def _cipher(alg): return lambda m, a, p: Nat('cipher', alg=alg, key=None, iv=None, mode=1, pad=2, size=0) if not a else _stop('cipher by name')
API.update({Y + n + '::' + k: _cipher(c) for c, ns in (('aes', ('Aes', 'AesManaged', 'AesCryptoServiceProvider', 'AesCng', 'Rijndael', 'RijndaelManaged')), ('3des', ('TripleDES', 'TripleDESCryptoServiceProvider')), ('des', ('DES', 'DESCryptoServiceProvider'))) for n in ns for k in ('.ctor', 'Create')})
def on_ciphers(*ns): return api(*[Y + c + '::' + n for c in ('SymmetricAlgorithm', 'AesManaged', 'RijndaelManaged', 'AesCryptoServiceProvider', 'TripleDESCryptoServiceProvider', 'DESCryptoServiceProvider', 'Aes', 'TripleDES', 'DES') for n in ns])
@on_ciphers('set_Key')
def _(m, a, p): a[0].key = raw(a[1])
@on_ciphers('set_IV')
def _(m, a, p): a[0].iv = raw(a[1])
@on_ciphers('get_Key')
def _(m, a, p): return arr(m, a[0].key) if a[0].key else _stop('a random key')
@on_ciphers('get_IV')
def _(m, a, p): return arr(m, a[0].iv) if a[0].iv else _stop('a random start value')
@on_ciphers('set_Mode')
def _(m, a, p): a[0].mode = a[1]
@on_ciphers('set_Padding')
def _(m, a, p): a[0].pad = a[1]
@on_ciphers('set_KeySize')
def _(m, a, p): a[0].size = a[1]
@on_ciphers('set_BlockSize')
def _(m, a, p): None if a[1] == (128 if a[0].alg == 'aes' else 64) else _stop(f'cipher with blocks of {a[1]} bits')
@on_ciphers('set_FeedbackSize')
def _(m, a, p): return None
@on_ciphers('get_KeySize')
def _(m, a, p): return len(a[0].key) * 8 if a[0].key else a[0].size or {'aes': 256, '3des': 192, 'des': 64}[a[0].alg]
@on_ciphers('get_BlockSize')
def _(m, a, p): return 128 if a[0].alg == 'aes' else 64
@on_ciphers('CreateDecryptor')
def _(m, a, p):
    c = a[0]; key, iv = (raw(a[1]), raw(a[2]) if a[2] else None) if len(a) == 3 else (c.key, c.iv); n = 16 if c.alg == 'aes' else 8; mode, pad, alg = c.mode, c.pad, c.alg
    if key is None or len(key) not in {'aes': (16, 24, 32), '3des': (16, 24), 'des': (8,)}[alg] or mode not in (1, 2) or mode == 1 and (iv is None or len(iv) < n): raise Stop('this cipher setting')
    def by(m, d):
        if len(d) % n or len(d) > 4_000_000: raise Stop('encrypted data of this length')
        m.charge(len(d) // (4 if alg == 'aes' else 1))
        if alg == 'aes': o = aes.cbc_decrypt(key, iv[:16] if mode == 1 else bytes(16), d); o = o if mode == 1 else bytes(x ^ y for x, y in zip(o, bytes(16) + d))
        else: o = des.decrypt(key, iv[:8] if mode == 1 else None, d)
        if pad in (2, 4, 5) and o:
            k = o[-1]
            if not 1 <= k <= n or pad == 2 and o[-k:] != bytes([k]) * k: raise Stop('wrong key: bad padding')
            o = o[:-k]
        return o
    return Nat('transform', by=by, n=n)
@api(Y + 'ICryptoTransform::TransformFinalBlock')
def _(m, a, p): m.mixed = True; return arr(m, a[0].by(m, _slice(raw(a[1]), a[2:])))
@api(Y + 'ICryptoTransform::get_OutputBlockSize', Y + 'ICryptoTransform::get_InputBlockSize')
def _(m, a, p): return a[0].n

# --- the program's own data, and harmless rest ------------------------------------------------
@api('System.Object::.ctor')
def _(m, a, p): return None if p and p[0] == 'this' else Nat('object')
@api('System.Object::Equals', 'System.Object::ReferenceEquals')
def _(m, a, p): return int(a[0] == a[1] if isinstance(a[0], (str, int)) else a[0] is a[1])
@api('System.Math::Min')
def _(m, a, p): return min(a)
@api('System.Math::Max')
def _(m, a, p): return max(a)
@api('System.Math::Abs')
def _(m, a, p): return fit(abs(a[0]), p[0])
@api('System.Type::GetTypeFromHandle')
def _(m, a, p): return Nat('type', token=a[0].token)
@api('System.Reflection.Assembly::GetExecutingAssembly', 'System.Reflection.Assembly::GetCallingAssembly', 'System.Type::get_Assembly')
def _(m, a, p):
    """The program itself: it is the only one there is here."""
    if a and a[0].token >> 24 != 2: raise Stop('another program')
    if not hasattr(m, 'self'): m.self = Nat('assembly')
    return m.self
@api('System.Reflection.Assembly::GetManifestResourceStream')
def _(m, a, p):
    if len(a) != 2: raise Stop('resource of a type')
    base, size = m.m.res
    for off, _, name, impl in m.m.tables.get(40, ()):
        if not impl and m.m.s(name) == a[1]:
            n, = struct.unpack('<I', m.m.pe.read(base + off, 4)); d = m.m.pe.read(base + off + 4, n); return Nat('ms', b=bytearray(d), at=0) if len(d) == n else _stop('resource is cut short')
    return None
