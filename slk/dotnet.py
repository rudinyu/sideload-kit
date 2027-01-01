"""Module 3 helper: .NET programs. Reads the metadata tables and walks the instructions of every method; nothing is run and nothing is decompiled to C#.

Gives what the code calls, which texts it uses where, texts it joins or hides in ordinary ways (base64, reversed, joined constants), and the files it
carries as resources. Places are RVAs of instructions, or file offsets for data. Texts that the program decrypts with its own code are worked out by slk.il."""
from __future__ import annotations
import base64, re, struct, zlib
from collections import Counter
from .pe_load import PEImage
from . import filetype as ft

# --- metadata -------------------------------------------------------------------------------
# one letter per column: 2/4 bytes; s, g, b: heap index; upper-case or number in []: index into a table or a coded index
_CODED = {'TypeDefOrRef': (2, (2, 1, 27)), 'HasConstant': (2, (4, 8, 23)), 'HasCustomAttribute': (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)), 'HasFieldMarshal': (1, (4, 8)),
          'HasDeclSecurity': (2, (2, 6, 32)), 'MemberRefParent': (3, (2, 1, 26, 6, 27)), 'HasSemantics': (1, (20, 23)), 'MethodDefOrRef': (1, (6, 10)), 'MemberForwarded': (1, (4, 6)),
          'Implementation': (2, (38, 35, 39)), 'CustomAttributeType': (3, (None, None, 6, 10)), 'ResolutionScope': (2, (0, 26, 35, 1)), 'TypeOrMethodDef': (1, (2, 6))}
_SCHEMA = {0: '2 s g g g', 1: 'ResolutionScope s s', 2: '4 s s TypeDefOrRef 4t 6t', 3: '4t', 4: '2 s b', 5: '6t', 6: '4 2 2 s b 8t', 7: '8t', 8: '2 2 s', 9: '2t TypeDefOrRef', 10: 'MemberRefParent s b', 11: '2 HasConstant b',
           12: 'HasCustomAttribute CustomAttributeType b', 13: 'HasFieldMarshal b', 14: '2 HasDeclSecurity b', 15: '2 4 2t', 16: '4 4t', 17: 'b', 18: '2t 20t', 19: '20t', 20: '2 s TypeDefOrRef', 21: '2t 23t', 22: '23t', 23: '2 s b',
           24: '2 6t HasSemantics', 25: '2t MethodDefOrRef MethodDefOrRef', 26: 's', 27: 'b', 28: '2 MemberForwarded s 26t', 29: '4 4t', 30: '4 4', 31: '4', 32: '4 2 2 2 2 4 b s s', 33: '4', 34: '4 4 4', 35: '2 2 2 2 4 b s s b',
           36: '4 35t', 37: '4 4 4 35t', 38: '4 s b', 39: '4 4 s s Implementation', 40: '4 4 s Implementation', 41: '2t 2t', 42: '2 2 TypeOrMethodDef s', 43: 'MethodDefOrRef b', 44: '42t TypeDefOrRef'}


class Meta:
    """Metadata of one image. tables: {number: [tuple of columns]}; strings are resolved, other indexes stay numbers (1-based, 0 = none)."""
    def __init__(self, pe: PEImage):
        d = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY; h = pe.read(d[14].VirtualAddress, 72); self.pe = pe
        root, size = struct.unpack_from('<II', h, 8); self.entry, = struct.unpack_from('<I', h, 20); self.res = struct.unpack_from('<II', h, 24); m = self.raw = pe.read(root, size); self.root = root
        if m[:4] != b'BSJB': raise ValueError('no metadata')
        n, = struct.unpack_from('<I', m, 12); o = 16 + (n + 3 & ~3); self.version = m[16:16 + min(n, 255)].split(b'\0')[0].decode('latin-1'); count, = struct.unpack_from('<H', m, o + 2); o += 4; st = {}
        for _ in range(min(count, 64)):
            a, z = struct.unpack_from('<II', m, o); e = m.index(0, o + 8); st.setdefault(m[o + 8:e].decode('latin-1'), (a, z)); o = o + 8 + (e - o - 8 + 4 & ~3)
        cut = lambda k: m[st[k][0]:st[k][0] + st[k][1]] if k in st else b''
        self.strings, self.blobs, self.us, self.us_at = cut('#Strings'), cut('#Blob'), cut('#US'), root + st.get('#US', (0, 0))[0]
        t = cut('#~') or cut('#-')
        if len(t) < 24: raise ValueError('no tables')
        wide, valid = t[6], struct.unpack_from('<Q', t, 8)[0]; o = 24; rows = [0] * 64
        for i in range(64):
            if valid >> i & 1: rows[i], = struct.unpack_from('<I', t, o); o += 4
        if wide & 0x40: o += 4
        if any(rows[i] for i in range(45, 64)) or sum(rows) > 5_000_000: raise ValueError('unknown tables')
        def width(c):
            if c in '24': return int(c)
            if c in 'sgb': return 4 if wide >> 'sgb'.index(c) & 1 else 2
            if c[0].isdigit(): return 4 if rows[int(c[:-1])] > 0xFFFF else 2
            bits, ts = _CODED[c]; return 4 if max(rows[x] for x in ts if x is not None) >= 1 << 16 - bits else 2
        self.rows, self.tables = rows, {}
        for i in range(45):
            if not rows[i]: continue
            cols = _SCHEMA[i].split(); ws = [width(c) for c in cols]; f = struct.Struct('<' + ''.join('H' if w == 2 else 'I' for w in ws))
            if o + f.size * rows[i] > len(t): raise ValueError('tables are cut short')
            if i in _NEEDED: self.tables[i] = [f.unpack_from(t, o + k * f.size) for k in range(rows[i])]
            o += f.size * rows[i]
        self._memo: dict[int, str] = {}
    def s(self, i: int) -> str:
        e = self.strings.find(0, i); return self.strings[i:e if e >= 0 else len(self.strings)].decode('utf-8', 'replace') if i < len(self.strings) else ''
    def blob(self, i: int, heap: bytes | None = None) -> tuple[bytes, int]:
        """(content, its offset in the heap)."""
        h = self.blobs if heap is None else heap
        if not 0 < i < len(h): return b'', i
        c = h[i]; n, k = (c, 1) if c < 0x80 else ((c & 0x3F) << 8 | h[i + 1], 2) if c < 0xC0 else (int.from_bytes(h[i:i + 4], 'big') & 0x1FFFFFFF, 4)
        return h[i + k:i + k + n], i + k
    def text(self, token: int) -> tuple[str, int]:
        """(string literal, RVA)."""
        b, at = self.blob(token & 0xFFFFFF, self.us); return b[:len(b) & ~1].decode('utf-16le', 'replace'), self.us_at + at
    def row(self, t: int, i: int) -> tuple | None: r = self.tables.get(t, ()); return r[i - 1] if 0 < i <= len(r) else None
    def coded(self, kind: str, v: int) -> tuple[int | None, int]: bits, ts = _CODED[kind]; k = v & (1 << bits) - 1; return ts[k] if k < len(ts) else None, v >> bits
    def type_name(self, t: int | None, i: int) -> str:
        r = self.row(t, i) if t in (1, 2) else None
        if r: return '.'.join(x for x in (self.s(r[2]), self.s(r[1])) if x)
        if t == 27 and (r := self.row(27, i)):                                  # List<T>: the generic type behind it
            b = self.blob(r[0])[0]
            if len(b) > 2 and b[0] == 0x15: v = b[2] if b[2] < 0x80 else (b[2] & 0x3F) << 8 | b[3] if b[2] < 0xC0 and len(b) > 3 else 0; return self.type_name(*self.coded('TypeDefOrRef', v))
        return ''
    def member(self, token: int) -> str:
        """Type::Method for a method or field token."""
        if token in self._memo: return self._memo[token]
        t, i = token >> 24, token & 0xFFFFFF; out = ''
        if t == 43 and (r := self.row(43, i)): k, j = self.coded('MethodDefOrRef', r[0]); out = self.member((k or 0) << 24 | j)
        elif t == 10 and (r := self.row(10, i)):
            k, j = self.coded('MemberRefParent', r[0]); out = f'{self.owner(j) if k == 6 else self.type_name(k, j)}::{self.s(r[1])}'
        elif t == 6 and (r := self.row(6, i)): out = f'{self.owner(i)}::{self.s(r[3])}'
        self._memo[token] = out; return out
    def owner(self, method: int) -> str:
        """Type that declares MethodDef row `method`."""
        if not hasattr(self, '_first'): self._first = [r[5] for r in self.tables.get(2, ())]
        from bisect import bisect_right
        k = bisect_right(self._first, method); return self.type_name(2, k) if k else ''
    def signature(self, token: int) -> bytes:
        t, r = token >> 24, self.row(token >> 24, token & 0xFFFFFF) if token >> 24 in (6, 10) else None; return self.blob(r[4 if t == 6 else 2])[0] if r else b''

_NEEDED = {1, 2, 4, 6, 10, 12, 17, 27, 28, 29, 32, 35, 40, 43, 26}

# --- instructions ---------------------------------------------------------------------------
_SIZE = {**dict.fromkeys([*range(0x0E, 0x14), 0x1F, *range(0x2B, 0x38), 0xDE], 1), **dict.fromkeys([0x20, 0x22, 0x27, 0x28, 0x29, *range(0x38, 0x45), *range(0x6F, 0x76), 0x79, *range(0x7B, 0x82), 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2, 0xC6, 0xD0, 0xDD], 4), 0x21: 8, 0x23: 8}
_SIZE2 = {**dict.fromkeys((0x06, 0x07, 0x15, 0x16, 0x1C), 4), **dict.fromkeys(range(0x09, 0x0F), 2), 0x12: 1, 0x19: 1}
_BAD = {0x24, 0x77, 0x78, *range(0xA6, 0xB3), *range(0xBB, 0xC2), 0xC4, 0xC5, *range(0xC7, 0xD0), *range(0xE1, 0xFE), 0xFF}

def body(pe: PEImage, rva: int) -> tuple[int, bytes]:
    """(RVA of the first instruction, code). Raises ValueError for a damaged header."""
    h = pe.read(rva, 12)
    if len(h) < 1: raise ValueError('outside the file')
    if h[0] & 3 == 2: at, n = rva + 1, h[0] >> 2
    elif h[0] & 3 == 3 and len(h) == 12 and h[1] >> 4 == 3: at, n = rva + 12, struct.unpack_from('<I', h, 4)[0]
    else: raise ValueError('bad method header')
    c = pe.read(at, n)
    if len(c) != n: raise ValueError('cut short')
    return at, c

def walk(code: bytes):
    """Yield (offset, opcode, operand or None); two-byte opcodes are 0xFE00 + x. Raises ValueError at an impossible instruction."""
    i, n = 0, len(code)
    while i < n:
        at, op = i, code[i]; i += 1
        if op == 0xFE:
            if i >= n or code[i] > 0x1E or code[i] in (0x08, 0x10, 0x1B): raise ValueError('bad instruction')
            op = 0xFE00 | code[i]; i += 1; k = _SIZE2.get(op & 255, 0)
        elif op in _BAD: raise ValueError('bad instruction')
        elif op == 0x45:
            if i + 4 > n: raise ValueError('cut short')
            k = 4 + 4 * struct.unpack_from('<I', code, i)[0]
        else: k = _SIZE.get(op, 0)
        if i + k > n: raise ValueError('cut short')
        yield at, op, int.from_bytes(code[i:i + k], 'little') if 0 < k <= 8 else None
        i += k

# --- what it means --------------------------------------------------------------------------
_CALL = (0x28, 0x6F, 0x73, 0xFE06, 0xFE07)
_r = lambda p: re.compile(p).search
_KINDS = {                                              # kind of call: test on 'Namespace.Type::Method'
    'download': _r(r'^System\.Net\.(?:WebClient::(?:Download|OpenRead)|Http\.HttpClient::Get(?!Hash|Type)|(?:Http)?WebRequest::(?:GetResponse|Create))|^Microsoft\.VisualBasic\.Devices\.Network::DownloadFile'),
    'start': _r(r'^System\.Diagnostics\.Process::Start$|^Microsoft\.VisualBasic\.Interaction::Shell$'), 'hide': _r(r'ProcessStartInfo::set_(?:WindowStyle|CreateNoWindow)$'),
    'decrypt': _r(r'::CreateDecryptor$|Rfc2898DeriveBytes::\.ctor$|^System\.Security\.Cryptography\.ProtectedData::Unprotect$'), 'unpack': _r(r'^System\.IO\.Compression\.(?:GZip|Deflate)Stream::\.ctor$'), 'base64': _r(r'^System\.Convert::FromBase64String$'),
    'resource': _r(r'::GetManifestResourceStream$|^System\.Resources\.ResourceManager::Get(?:Object|Stream)$'), 'compile': _r(r'CodeDomProvider::CompileAssemblyFrom|ICodeCompiler::CompileAssemblyFrom'),
    'screen': _r(r'^System\.Drawing\.Graphics::CopyFromScreen$'), 'mail': _r(r'^System\.Net\.Mail\.SmtpClient::Send'), 'ftp': _r(r'^System\.Net\.FtpWebRequest'), 'post': _r(r'^System\.Net\.(?:WebClient::Upload|Http\.HttpClient::Post)'),
    'registry': _r(r'^Microsoft\.Win32\.Registry(?:Key)?::SetValue$'), 'invoke': _r(r'^System\.Reflection\.Method(?:Base|Info)::Invoke$|^System\.Type::InvokeMember$|^System\.Activator::CreateInstance$|NewLateBinding::LateCall$|^System\.Reflection\.Assembly::get_EntryPoint$')}
_LOAD = _r(r'^System\.(?:Reflection\.Assembly|AppDomain)::Load$')
_STORES = [re.compile(p, re.I) for p in (r'\\?Login Data$', r'logins\.json$', r'key[34]\.db$', r'\\?Web Data$', r'\\?Cookies$', r'wallet\.dat$', r'recentservers\.xml$', r'\.purple\\accounts\.xml', r'\\Opera Software\\', r'Thunderbird\\?(?:\\Profiles)?', r'WinSCP 2\\Sessions', r'\\(?:Yandex|BraveSoftware|Vivaldi|CocCoc|Comodo)\\')]
_LABS = [re.compile(p, re.I) for p in (r'^SbieDll', r'virtualbox|vboxguest|^vbox', r'^vmware|^vmtools', r'^wireshark$|^procmon$|^dnspy$', r'^qemu')]
_PROTECT = (('Confuser', 'ConfuserEx'), ('SmartAssembly', 'SmartAssembly'), ('NETReactor', '.NET Reactor'), ('DotfuscatorAttribute', 'Dotfuscator'), ('EazfuscatorNET', 'Eazfuscator.NET'), ('BabelObfuscatorAttribute', 'Babel'), ('DotNetPatcher', 'DotNetPatcher'),
            ('CryptoObfuscator', 'Crypto Obfuscator'), ('YanoAttribute', 'Yano'), ('AgileDotNetRT', 'Agile.NET'), ('ObfuscatedByGoliath', 'Goliath'), ('ObfuscatedByCliSecureAttribute', 'CliSecure'), ('___.netz', 'netz'))
_B64 = re.compile(r'^[A-Za-z0-9+/\r\n]{16,}={0,2}$')
_HTTP_BACK = re.compile(r'//:s?ptth', re.I)

def _reveal(s: str) -> tuple[str, object] | None:
    """('text', readable) or ('file', bytes) for a literal that hides something in an ordinary way."""
    from .script_x import blob
    if _HTTP_BACK.search(s): return 'text', s[::-1]
    for t in (s, s[::-1]):
        if len(t) % 4 == 0 and _B64.match(t):
            try: k = blob(base64.b64decode(t))
            except ValueError: k = None
            if k and k[0] == 'file' or k and len(k[1]) >= 8: return k[0], k[1].decode('latin-1') if k[0] == 'text' else k[1]
    if len(s) > 1000 and len(s) % 2 == 0 and re.fullmatch(r'4D5A[0-9A-F]+', s, re.I): return 'file', bytes.fromhex(s)
    return None

def version(pe: PEImage) -> str | None:
    """Runtime version text of a .NET program, '' when unreadable, None for other programs."""
    d = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(d) < 15 or not d[14].VirtualAddress or d[14].Size < 72: return None
    h = pe.read(d[14].VirtualAddress, 16)
    if len(h) < 16: return ''
    root = pe.read(struct.unpack_from('<I', h, 8)[0], 280)
    return root[16:16 + min(struct.unpack_from('<I', root, 12)[0], 255)].split(b'\0')[0].decode('latin-1') if root[:4] == b'BSJB' and len(root) > 16 else ''

def analyze(pe: PEImage) -> dict | None:
    """None for other programs. Else {version, methods, unread, protector, findings, iocs, children, texts: [(RVA, decrypted text)]} with findings, iocs and children like
    script_x.analyze; iocs hold addresses that cannot be read plainly in the file (how: 'decrypted', 'revealed' or 'joined') and
    those in a method that downloads ('download'). Raises ValueError when the metadata is damaged."""
    if version(pe) is None: return None
    try: m = Meta(pe)
    except (struct.error, IndexError) as ex: raise ValueError(f'damaged metadata ({ex})') from None
    from .pipeline import iocs_in
    out = dict(version=m.version, methods=0, unread=0, protector='', findings=[], iocs=[], children=[], texts=[]); seen: dict[str, tuple[int, str]] = {}; per: list[tuple[dict, str]] = []; stores, labs, done, native = {}, {}, set(), 0
    say = lambda what, lvl, rva, text='', place='code at RVA': out['findings'].append(dict(what=what, strength=lvl, where=f'{place} {rva:#x}', seen=text[:100]))
    kinds: dict[int, list[str]] = {}
    def kind_of(tok):
        if tok not in kinds:
            n = m.member(tok); ks = [k for k, f in _KINDS.items() if f(n)]
            if _LOAD(n) and b'\x1d\x05' in m.signature(tok)[2:6]: ks.append('load')               # Load(byte[]), not Load(name)
            kinds[tok] = ks
        return kinds[tok]
    hidden: list[tuple[str, int, str]] = []; given: list[tuple[str, int]] = []
    def literal(s, rva, joined):
        for pats, got in ((_STORES, stores), (_LABS, labs)):
            for k, p in enumerate(pats):
                if p.search(s): got.setdefault(k, (rva, s))
        if (joined, s) in done: return
        done.add((joined, s)); r = _reveal(s) if len(s) >= 12 else None
        if r and r[0] == 'file': out['children'].append(dict(name=f'text_{rva:x}.bin', data=r[1], offset=rva, note='kept as text in the .NET code')); say('carries a program or archive as text', 'strong', rva, s[:40])
        elif r: hidden.append((r[1], rva, 'revealed'))
        elif joined: hidden.append((s, rva, 'joined'))
    for i, r in enumerate(m.tables.get(6, ()), 1):
        if not r[0]: continue
        if r[1] & 3: native += 1; continue                                                        # native code inside a mixed program
        out['methods'] += 1; here: dict[str, int] = {}; stack: list = []; urls: list[tuple[str, int]] = []
        try:
            at, code = body(pe, r[0])
            for o, op, arg in walk(code):
                if op == 0x72:
                    s, _ = m.text(arg); stack.append(s); literal(s, at + o, False)
                    if '://' in s: urls.append((s, at + o))
                    continue
                if op in _CALL:
                    for k in kind_of(arg): here.setdefault(k, at + o); seen.setdefault(k, (at + o, m.member(arg)))
                    n = m.member(arg); sig = m.signature(arg)
                    if n == 'System.String::Concat' and len(sig) > 1 and 2 <= sig[1] <= 4 and len(stack) >= sig[1] and all(stack[-sig[1]:]) : s = ''.join(stack[-sig[1]:]); del stack[-sig[1]:]; stack.append(s); literal(s, at + o, True); continue
                    if n == 'System.String::Replace' and len(stack) >= 3 and all(isinstance(x, str) for x in stack[-3:]) and stack[-2]: a, b, c = stack[-3:]; s = a.replace(b, c); del stack[-3:]; stack.append(s); literal(s, at + o, True); continue
                if op not in (0x00, 0x2B): stack.clear()
        except ValueError: out['unread'] += 1
        if 'download' in here: given += urls
        if here: per.append((here, m.member(6 << 24 | i)))
    for rva, v, own, mixed in _decrypt(m):
        if isinstance(v, bytes):
            if not any(c['data'] == v for c in out['children']): out['children'].append(dict(name=f'decrypted_{rva:x}.bin', data=v, offset=rva, note='decrypted by the code of the .NET program, without running it')); say('carries a program or archive that its own code decrypts', 'strong', rva)
            continue
        literal(v, rva, False); hidden.append((v, rva, ('decrypted' if own else 'revealed') if mixed else 'joined'))
        if mixed and (rva, v) not in out['texts']: out['texts'].append((rva, v))
    if out['texts']: say(f'hides {len(out["texts"])} texts with its own code; they were decrypted without running it', 'weak', out['texts'][0][0], ' | '.join(t for _, t in out['texts'][:6]))
    refs = [m.s(r[1]) for t in (1, 2) for r in m.tables.get(t, ())] + [m.s(r[1]) for r in m.tables.get(2, ())]; names = '\n'.join(refs + [m.s(r[6 + 1]) for r in m.tables.get(35, ())] + [m.s(r[2]) for r in m.tables.get(2, ())] + [m.s(r[2]) for r in m.tables.get(40, ())])
    out['protector'] = next((p for k, p in _PROTECT if k in names), '')
    if not out['protector'] and out['methods'] >= 5 and out['unread'] * 4 > out['methods']: out['protector'] = 'an unknown protector'
    same = lambda *ks: next(((h[ks[-1]], n) for h, n in per if all(k in h for k in ks)), None)
    where = lambda *ks: seen[ks[-1]] if all(k in seen for k in ks) else None
    if 'load' in seen:
        if x := same('download', 'load') or same('base64', 'load') and same('download', 'base64'): say('downloads a program and loads it straight into memory', 'strong', *x)
        elif x := next((y for k in ('decrypt', 'base64', 'unpack') if (y := same(k, 'load'))), None): say('unpacks a program and loads it straight into memory', 'medium', *x)
        else: say('loads a program straight into memory', 'medium' if 'invoke' in seen and ('decrypt' in seen or 'download' in seen) else 'weak', *seen['load'])
    if x := same('download', 'start'): say('downloads something and runs it', 'medium', *x)
    if x := same('hide', 'start'): say('runs programs with a hidden window', 'weak', *x)
    if x := where('compile'): say('compiles program code while it runs', 'weak', *x)
    if 'screen' in seen: say('takes pictures of the screen', 'medium' if {'mail', 'ftp', 'post'} & seen.keys() else 'weak', *seen['screen'])
    if x := where('mail'): say('sends mail', 'weak', *x)
    if len(stores) > 2: say('reads passwords saved by several programs', 'strong', *min(stores.values())[:1], ', '.join(v[1] for v in stores.values()))
    if len(labs) > 2: say('looks for analysis machines', 'medium', *min(labs.values())[:1], ', '.join(v[1] for v in labs.values()))
    plain = set()
    for s, rva, how in hidden:
        for k, v in iocs_in(s):
            if k not in ('url', 'domain', 'ipv4') or (k, v) in plain or v.encode('utf-16le') in pe.raw or v.encode() in pe.raw: continue
            host = v.split('://')[-1].split('/')[0].split(':')[0]
            if how == 'decrypted' and (host.encode('utf-16le') in pe.raw or host.encode() in pe.raw): how = 'joined'         # only put together, not hidden
            plain.add((k, v)); out['iocs'].append(dict(kind=k, value=v, rva=rva, how=how))
    for s, rva in given: out['iocs'] += [dict(kind=k, value=v, rva=rva, how='download') for k, v in iocs_in(s) if k == 'url']
    if (x := next((i for i in out['iocs'] if i['how'] in ('revealed', 'decrypted')), None)) and {'download', 'start', 'load'} & seen.keys(): say('hides an address and runs or downloads programs', 'strong', x['rva'], x['value'])
    _resources(m, out, say); return out

def _decrypt(m: Meta) -> list[tuple[int, object, bool, bool]]:
    """What slk.il works out: [(RVA of the call, text or bytes of a program or archive, made by a method of the program, really transformed)]."""
    from . import il
    from .script_x import blob
    got, x, seen = [], il.Machine(m), set(); ms = m.tables.get(6, ())
    for i, r in enumerate(ms, 1):
        if not r[0] or r[1] & 3: continue
        def found(at, v, name, own, mixed):
            rva = x.loaded(i)[4] + at
            if isinstance(v, str):
                s = v.encode('utf-16le', 'surrogatepass').decode('utf-16le', 'replace').rstrip('\0')
                if not (own or name.endswith(('::GetString', '::ReadToEnd', '::.ctor')) and mixed) or len(s) < 3 or sum(c.isprintable() or c in '\r\n\t' for c in s) < len(s) * .95 or '\ufffd' in s: return
                if (i, s) not in seen: seen.add((i, s)); got.append((rva, s[:20000], own, mixed))
            elif mixed and len(v.v) > 256 and (k := blob(bytes(v.v))) and k[0] == 'file' and k[1][:64] not in seen: seen.add(k[1][:64]); got.append((rva, k[1], own, mixed))
        x.scan(i, found)
        if x.left <= 0 or len(got) > 5000: break
    return got

# --- resources ------------------------------------------------------------------------------
def _resources(m: Meta, out: dict, say) -> None:
    """Files carried as resources: programs, archives, scripts. Pictures and texts are left alone; large random data is reported."""
    from .script_x import blob
    base, size = m.res; total = 0
    for off, _, name, impl in m.tables.get(40, ()):
        if impl: continue
        h = m.pe.read(base + off, 4)
        if len(h) < 4: continue
        n, = struct.unpack('<I', h); d = m.pe.read(base + off + 4, n); rva = base + off + 4; title = m.s(name)
        if len(d) != n: say('NOT OPENED: a resource is cut short', '', rva, title, 'RVA'); continue
        try: parts = list(entries(d)) if d[:4] == b'\xce\xca\xef\xbe' else [(title, d, 0)]
        except (ValueError, struct.error, IndexError): parts = [(title, d, 0)]
        for nm, b, o in parts:
            if nm is None:                                          # a text: only worth a look when it hides a file
                if (k := _reveal(b.decode('utf-8', 'replace'))) and k[0] == 'file': nm, b = 'text', k[1]
                else: continue
            if nm.endswith('.compressed') or title.endswith('.compressed'):
                try: b = zlib.decompressobj(-15).decompress(b, 100_000_000); nm = nm.removesuffix('.compressed')
                except zlib.error: pass
            k = blob(b) if len(b) > 64 else None
            if k and k[0] == 'file': b = k[1]
            fmt = ft.identify(b, nm)
            if fmt in (ft.PE, ft.ZIP, ft.LNK, ft.OLE, ft.OOXML, ft.PDF, ft.SEVENZIP, ft.RAR, ft.CAB, ft.MSI, *ft.SCRIPTS) and fmt != ft.HTML and nm.rsplit('.', 1)[-1].lower() not in ('js', 'css', 'html') and not nm.endswith('.resources'):
                total += len(b)
                if total > 300_000_000 or len(out['children']) >= 200: say('NOT OPENED: the rest of the resources', '', rva + o, '', 'RVA'); return
                out['children'].append(dict(name=re.sub(r'[\\/:\0]', '_', nm)[-100:] or 'resource', data=b, offset=rva + o, note='resource of the .NET program'))
            elif fmt == ft.DATA and len(b) >= 8192 and _noise(b): say('carries data that looks encrypted', 'weak', rva + o, f'{title} {nm if nm != title else ""} {len(b)} bytes', 'RVA')

def _noise(b: bytes) -> bool:
    import math
    b = b[:65536]; return -sum(c / len(b) * math.log2(c / len(b)) for c in Counter(b).values()) > 7.95

def entries(d: bytes):
    """(name or None for a text, content, offset) of the byte arrays, streams, texts and serialized objects of a .resources file."""
    o = 8 + 4 + struct.unpack_from('<I', d, 8)[0]; ver, n, types = struct.unpack_from('<3I', d, o); o += 12
    if ver not in (1, 2) or n > 100_000 or types > 10_000: raise ValueError('unknown resource file')
    def num(p):
        v = s = 0
        while True:
            c = d[p]; p += 1; v |= (c & 127) << s; s += 7
            if c < 128: return v, p
            if s > 35: raise ValueError('damaged')
    for _ in range(types): k, o = num(o); o += k
    o = -(-o // 8) * 8 + 4 * n; pos = struct.unpack_from(f'<{n}I', d, o); o += 4 * n; data, = struct.unpack_from('<I', d, o); o += 4; got = []
    for p in pos: k, p = num(o + p); got.append((d[p:p + k].decode('utf-16le', 'replace'), data + struct.unpack_from('<I', d, p + k)[0]))
    ends = sorted(a for _, a in got) + [len(d)]
    for nm, a in got:
        t, p = num(a); stop = next(e for e in ends if e > a)
        if t in (0x20, 0x21): k, = struct.unpack_from('<I', d, p); yield nm, d[p + 4:p + 4 + k], p + 4
        elif t == 1: k, p = num(p); yield None, d[p:p + k], p
        elif t >= 0x40: b = d[p:stop]; i = max(b.find(b'MZ\x90\0'), 0) if b'This program cannot' in b else 0; yield nm, b[i:], p + i
