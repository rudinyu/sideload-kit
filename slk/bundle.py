"""Module 7: programs that carry other files behind their own code: Python programs (PyInstaller), NSIS installers, self-extracting archives and .NET single-file
programs. The files are taken out by reading the tables of each format; the program is not run. Offsets are file offsets of the packed data."""
from __future__ import annotations
import os, re, struct, sys, zlib
from . import filetype, nsis, pycode
from .pe_load import PEImage

MAX_FILES, MAX_ALL = 150, 400_000_000
_MEI = b'MEI\x0c\x0b\x0a\x0b\x0e'
_NET = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')                      # marks the place of the bundle header
_OWN = re.compile(r'^(?:pyi(?:boot|mod|_rth|_pth)|_pyi|struct$|inspect$)')
_PARTS = re.compile(r'(?:^|[\\/])(?:api-ms-win|ucrtbase|vcruntime|msvc[pr]|mfc\d|python\d*\.dll|lib(?:crypto|ssl|ffi|eay|openblas|png|jpeg)|ssleay|sqlite3|tcl\d|tk\d|Qt\d|opengl|d3dcompiler|pywintypes|pythoncom)|\.(?:pyd|manifest|ttf|tcl|msg|qm|pem|enc|h|png|svg|gif)$|^(?:tcl|tk|_tcl_data|_tk_data|PyQt\d|numpy|pandas|scipy|matplotlib|certifi|Include|lib2to3)[\\/]|base_library\.zip$|^PyInstaller[\\/]bootloader|\.(?:dist|egg)-info[\\/]', re.I)
_LIBS = set('''Crypto Cryptodome OpenSSL PIL PyQt4 PyQt5 PyQt6 PySide2 PySide6 altgraph asn1crypto attr attrs bs4 cachetools certifi cffi chardet charset_normalizer colorama comtypes cryptography cv2 cycler dateutil defusedxml docutils gevent greenlet h11 h2 html5lib
idna importlib_metadata jinja2 jaraco kiwisolver lxml markupsafe matplotlib more_itertools mpl_toolkits multidict nacl numpy olefile openpyxl packaging pandas paramiko pkg_resources platformdirs psutil pyasn1 pyasn1_modules pycparser pygments pynput pyparsing
pyreadline pythoncom pytz pywin pywin32_bootstrap pywintypes requests rsa scapy scipy setuptools simplejson six socks soupsieve telegram toml tqdm typing_extensions urllib3 wcwidth websocket websockets win32com win32con wheel wx xlrd yaml yarl zipp zope'''.split())
_OLD = set('BaseHTTPServer ConfigParser Cookie HTMLParser Queue SocketServer StringIO UserDict __future__ _abcoll _strptime commands compiler cookielib copy_reg dummy_thread httplib imputil md5 mimetools mimetypes new ntpath popen2 posixpath repr rfc822 sets sha sre stringold thread urllib2 urlparse user xmllib distutils imp asyncore asynchat smtpd cgi optparse nturl2path opcode _LWPCookieJar _MozillaCookieJar dummy_threading os2emxpath sre_compile sre_constants sre_parse uu xmlrpclib bdb cgitb crypt pipes telnetlib nntplib imghdr sndhdr audioop chunk aifc sunau lib2to3 stringprep'.split())


def _python(raw: bytes, end: int, res: dict, say) -> None:
    i = raw.rfind(_MEI, end); new = i + 88 <= len(raw) and b'python' in raw[i + 24:i + 88].lower(); total, toc, n, ver = struct.unpack_from('>4i', raw, i + 8); base = i + (88 if new else 24) - total
    if base < 0 or not 0 <= toc <= total or not 0 <= n <= total: raise ValueError('table of the Python package is damaged')
    v = (ver // 100, ver % 100) if ver >= 100 else (ver // 10, ver % 10); o, stop, left, names, kinds = base + toc, base + toc + n, 0, [], []
    while o + 18 <= stop:
        size, at, packed, full, flag, kind = struct.unpack_from('>4iBc', raw, o)
        if size < 18: raise ValueError('table of the Python package is damaged')
        names.append((raw[o + 18:o + size].split(b'\0')[0].decode('utf-8', 'replace'), base + at, packed, full, flag, kind)); o += size
    def get(at, packed, full, flag):
        if packed < 0 or not base <= at <= len(raw) - packed or full > 200_000_000: raise ValueError('cut short or too large')
        d = raw[at:at + packed]
        if not flag: return d
        try: d = zlib.decompressobj().decompress(d, full)
        except zlib.error: raise ValueError('compressed data is damaged') from None
        if len(d) != full: raise ValueError('compressed data is damaged')
        return d
    say(f'Python {v[0]}.{v[1]} program made with PyInstaller', '', i)
    def script(title, at, lines):
        if lines: res['children'].append(dict(name=f'{title}.txt', data='\n'.join(lines).encode('utf-8', 'replace'), offset=at, note='names and texts of a Python script, read from its compiled form', listing=True))
    wanted: set[str] = set(); locked = False
    for name, at, packed, full, flag, kind in names:
        try:
            if kind == b's' and not _OWN.match(name) or kind == b'M' and name == '__main__':
                d = get(at, packed, full, flag)
                if name.endswith('.py') or d[:1] in b'#"\'' or d[:6] in (b'import', b'from _'): res['children'].append(dict(name=name if name.endswith('.py') else name + '.py', data=d, offset=at, note='Python script')); continue
                c = pycode.load(d, v)
                if not isinstance(c, pycode.Code): raise ValueError('compiled Python is damaged')
                script(name, at, pycode.listing(c)); todo = [c]
                while todo: c = todo.pop(); wanted |= {str(n).split('.')[0] for n in c.names}; todo += [k for k in c.consts if isinstance(k, pycode.Code)]
            elif kind in (b'z', b'Z'): _modules(get(at, packed, full, flag), at, v, res, script, say, any('crypto_key' in x[0] for x in names))
            elif kind in (b'b', b'x', b'Z', b'B') and not _PARTS.search(name):
                if len(res['children']) >= MAX_FILES: left += 1; continue
                res['children'].append(dict(name=name.replace('\\', '/'), data=get(at, packed, full, flag), offset=at, note='file in the Python program'))
            elif kind in (b'b', b'x'): left += 1
        except ValueError as ex: say(f'NOT OPENED: {name!r}: {ex}', '', at)
    if left: say(f'{left} library and resource files of Python were not analysed', '', i)

def _modules(d: bytes, at: int, v: tuple[int, int], res: dict, script, say, crypt: bool) -> None:
    """The program's own modules in the compressed library; well-known libraries are left out."""
    if d[:4] != b'PYZ\0': raise ValueError('library is damaged')
    table = pycode.load(d[struct.unpack_from('>i', d, 8)[0]:], v); table = dict(x for x in table if isinstance(x, tuple) and len(x) == 2) if isinstance(table, tuple) else table
    if not isinstance(table, dict): raise ValueError('table of the library is damaged')
    std = set(sys.stdlib_module_names) | _OLD | _LIBS; own: dict[str, list[str]] = {}; where = {}; bad = many = 0
    for name, entry in table.items():
        name = name.decode('latin-1') if isinstance(name, bytes) else str(name); top = name.split('.')[0]
        if top in std or _OWN.match(name) or not isinstance(entry, tuple) or len(entry) != 3: continue
        _, o, n = entry
        if many > 400: break
        many += 1; where.setdefault(top, at)
        try: c = pycode.load(zlib.decompressobj().decompress(d[o:o + n], 20_000_000), v); own.setdefault(top, []).extend([f'## module {name}', *pycode.listing(c)])
        except (zlib.error, ValueError, TypeError): bad += 1
    for top, lines in own.items(): script(top, at, lines)
    if bad: say(f'NOT OPENED: {bad} Python modules' + (' are encrypted' if crypt else ' are damaged or encrypted'), 'medium' if crypt else '', at)

def _dotnet(raw: bytes, res: dict, say) -> None:
    i = raw.index(_NET); o, = struct.unpack_from('<q', raw, i - 8)
    if not 0 < o < len(raw) - 12: return                                                                       # the plain starter of .NET has the mark, but no files
    major, _, n = struct.unpack_from('<IIi', raw, o); p = o + 12; left = 0
    def text(p):
        k = s = 0
        while True:
            c = raw[p]; p += 1; k |= (c & 127) << s; s += 7
            if c < 128: break
        return raw[p:p + k].decode('utf-8', 'replace'), p + k
    if major not in (1, 2, 6) or not 0 <= n < 10_000: raise ValueError(f'.NET single-file format {major} is not known')
    _, p = text(p); p += 40 if major >= 2 else 0; say(f'.NET program with {n} files in one', '', o)
    for _ in range(n):
        at, size = struct.unpack_from('<qq', raw, p); p += 16; packed = 0
        if major >= 6: packed, = struct.unpack_from('<q', raw, p); p += 8
        kind = raw[p]; name, p = text(p + 1); k = packed or size
        if kind not in (0, 1, 2) or re.match(r'(?:System|Microsoft|WindowsBase|mscorlib|netstandard|Presentation|api-ms|clr|coreclr|hostpolicy|hostfxr|mscor|ucrtbase|D3DCompiler|PenImc|wpfgfx|vcruntime)', name.rsplit('/', 1)[-1]): left += kind in (0, 1, 2); continue
        if not 0 <= at <= len(raw) - k or k < 0 or not 0 <= size <= 200_000_000 or len(res['children']) >= MAX_FILES: say(f'NOT OPENED: {name!r}: damaged or too many files', '', o); continue
        d = raw[at:at + k]
        if packed:
            try: d = zlib.decompressobj(-15).decompress(d, size)
            except zlib.error: d = b''
        if len(d) != size: say(f'NOT OPENED: {name!r}: compressed data is damaged', '', at); continue
        res['children'].append(dict(name=name, data=d, offset=at, note='file in the .NET program'))
    if left: say(f'{left} files of .NET itself were not analysed', '', o)

def _archive(raw: bytes, end: int, res: dict) -> None:
    """An archive that follows the program, as in self-extracting files."""
    for mark, ext in ((b"7z\xbc\xaf'\x1c", '7z'), (b'Rar!\x1a\x07', 'rar'), (b'MSCF\0\0\0\0', 'cab'), (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'msi')):
        i = raw.find(mark, end, end + 4_000_000)
        if i >= 0: res['children'].append(dict(name=f'attached.{ext}', data=raw[i:], offset=i, note='archive behind the program')); return
    e = raw.rfind(b'PK\5\6', max(end, len(raw) - 70_000)); i = raw.find(b'PK\3\4', end)
    if e > 0 and 0 <= i < e: res['children'].append(dict(name='attached.zip', data=raw[i:], offset=i, note='archive behind the program'))

def analyze(pe: PEImage) -> dict:
    """{findings, children}; empty for a program that carries nothing known."""
    res = dict(findings=[], children=[]); raw = pe.raw; say = lambda what, lvl, at, seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=seen[:100]))
    if pe.mapped: return res
    end = max((s.PointerToRawData + s.SizeOfRawData for s in pe.pe.sections if s.SizeOfRawData), default=0)
    try:
        if raw.find(_MEI, end) >= 0: _python(raw, end, res, say)
        elif (i := nsis.find(raw, end)) is not None: nsis.analyze(raw, i, res, say)
        elif _NET in raw: _dotnet(raw, res, say)
        else: _archive(raw, end, res)
    except (ValueError, struct.error, IndexError, KeyError, TypeError, OverflowError) as ex: say(f'NOT OPENED: {ex}' if isinstance(ex, ValueError) else f'NOT OPENED: damaged ({type(ex).__name__})', '', end)
    total = 0
    for k, c in enumerate(res['children']):
        total += len(c['data'])
        if total > MAX_ALL: del res['children'][k:]; say('NOT OPENED: the remaining files are larger than the limit together', '', end); break
    return res
