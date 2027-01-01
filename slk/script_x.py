"""Module 4: addresses and behaviour in script source, without running it.

analyze(raw, fmt) undoes common text tricks (joined strings, character codes, ^ and ` inside words, reversed and base64 text, the
-f operator, Replace) by rewriting the text, then looks for indicators and for calls that matter. Nothing is evaluated: a value that needs the
script's own arithmetic stays hidden. Every result has the file offset of the place it was read from.
"""
from __future__ import annotations
import base64, binascii, bisect, re, zlib
from . import encoded, filetype as ft

MAX_TEXT, MAX_DEPTH, MAX_BLOBS = 4_000_000, 3, 60
STRONG, MEDIUM, WEAK = 'strong', 'medium', 'weak'


class Layer:
    """Text plus, for every position, where it came from. segs: (position here, position in the source, 1 = runs along | 0 = all from one place)."""
    def __init__(self, text: str, segs=None):
        self.text, self.segs = text, segs or [(0, 0, 1)]
        self._keys = [s[0] for s in self.segs]

    def at(self, pos: int) -> int:
        o, s, step = self.segs[bisect.bisect_right(self._keys, pos) - 1]
        return s + (pos - o) * step

    def sub(self, pat: re.Pattern, fn) -> Layer:
        """Replace matches by fn(match); None keeps the match."""
        out, segs, last, n = [], [], 0, 0
        def keep(a, b):
            nonlocal n
            if a >= b: return
            i = bisect.bisect_right(self._keys, a) - 1
            segs.append((n, self.at(a), self.segs[i][2]))
            for o, s, st in self.segs[i + 1:bisect.bisect_left(self._keys, b)]: segs.append((n + o - a, s, st))
            out.append(self.text[a:b]); n += b - a
        for m in pat.finditer(self.text):
            r = fn(m)
            if r is None: continue
            keep(last, m.start()); last = m.end()
            if r: segs.append((n, self.at(m.start()), 0)); out.append(r); n += len(r)
        if not out and not last: return self
        keep(last, len(self.text))
        return Layer(''.join(out), segs or None)


_LIT = r'''(?:'[^'\r\n]{0,4000}'|"[^"\r\n]{0,4000}")'''
_JOIN = re.compile(rf'{_LIT}(?:\s*[+&]\s*(?:_\s*\r?\n\s*)?{_LIT})+')
_CHR = re.compile(r'(?:(?:chrw?\$?\(\s*(?:&h[0-9a-f]+|\d+)\s*\)|\[char\]\s*\(?\s*(?:0x[0-9a-f]+|\d+)\s*\)?)\s*[&+]?\s*)+', re.I)
_CODES = re.compile(r'(?:String\.)?fromCharCode\(\s*((?:(?:0x[0-9a-f]+|\d+)\s*,?\s*)+)\)', re.I)
_ESC = re.compile(r'(?:\\x[0-9a-fA-F]{2}|\\u00[0-9a-fA-F]{2}|%[2-7][0-9a-fA-F]){4,}')
_FORMAT = re.compile(rf'''\(?\s*["']((?:\{{\d+\}})+)["']\s*-f\s*((?:{_LIT}\s*,\s*)*{_LIT})\s*\)?''', re.I)
_REPLACE = re.compile(rf'''({_LIT})\)?\s*(?:\.replace\(\s*({_LIT})\s*,\s*({_LIT}|\[string\]::empty)\s*\)|-c?replace\s*\(?\s*({_LIT})\s*,\s*({_LIT})\)?)''', re.I)
_B64 = re.compile(r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])')
_num = lambda s: int(s[2:], 16) if s[:2].lower() in ('0x', '&h') else int(s)
_chars = lambda ns: ''.join(map(chr, ns)) if ns and all(9 <= n < 0x3000 for n in ns) else None

def _chr(m):
    s = _chars([_num(x) for x in re.findall(r'(?:&h|0x)[0-9a-f]+|\d+', m[0], re.I)])
    return None if s is None else '"' + s + '"' + ('+' if m[0].rstrip()[-1] in '+&' else '')

def _format(m):
    args = [a[1:-1] for a in re.findall(_LIT, m[2])]
    idx = [int(i) for i in re.findall(r'\d+', m[1])]
    return '"' + ''.join(args[i] for i in idx) + '"' if max(idx) < len(args) else None

def _replace(m):
    a, b = (m[2], m[3]) if m[2] else (m[4], m[5])
    b = '' if b[0] == '[' else b[1:-1]
    return m[1][0] + m[1][1:-1].replace(a[1:-1], b) + m[1][0] if len(a) > 2 else None

def _encoded(text: str) -> tuple[Layer, list]:
    """The text with blocks of the Script Encoder made readable, and those blocks."""
    bs = encoded.blocks(text) if '#@~^' in text else []; out, segs, n, last = [], [], 0, 0
    for a, b, s, at, _ in bs:
        if a > last: segs.append((n, last, 1)); out.append(text[last:a]); n += a - last
        segs += [(n + k, p, 1) for k, p in at if k < len(s)]; out.append(s); n += len(s); last = b
    if last < len(text): segs.append((n, last, 1)); out.append(text[last:])
    return (Layer(''.join(out), segs or None), bs) if bs else (Layer(text), [])

def unfold(layer: Layer, fmt: str) -> tuple[Layer, int, int]:
    """Undo text tricks until nothing changes (at most 6 rounds). Returns the result, how many places were rewritten, and how
    many of those ordinary code has no reason for (long strings joined over several lines and Chr(13) are ordinary)."""
    n = odd = 0
    def count(fn, strange=lambda m, r: True):
        def f(m):
            nonlocal n, odd
            r = fn(m)
            if r is not None: n += 1; odd += bool(strange(m, r))
            return r
        return f
    def cut_up(m, r): return len(parts := re.findall(_LIT, m[0])) >= 3 and len(r) - 2 < 7 * len(parts) and '\n' not in m[0]
    if fmt in (ft.PS, ft.BAT, ft.LNK):                     # p^o^w^e^r and p`o`w`e`r; `n `r `t `0 are real escapes in PowerShell
        layer = layer.sub(re.compile(r'(?<=\w)[\^`](?=[\w])' if fmt != ft.PS else r'(?<=[\w-])`(?=[A-Zac-eg-mo-qsuw-z])'), count(lambda m: ''))
    for _ in range(6):
        before = n
        layer = layer.sub(_CHR, count(_chr, lambda m, r: sum(c.isalnum() for c in r) >= 3)).sub(_CODES, count(lambda m: (s := _chars([_num(x) for x in re.findall(r'0x[0-9a-f]+|\d+', m[1], re.I)])) and '"' + s + '"'))
        layer = layer.sub(_ESC, count(lambda m: _chars([int(x, 16) for x in re.findall(r'(?:\\x|\\u00|%)([0-9a-fA-F]{2})', m[0])])))
        layer = layer.sub(_FORMAT, count(_format)).sub(_REPLACE, count(_replace))
        layer = layer.sub(_JOIN, count(lambda m: m[0][0] + ''.join(x[1:-1] for x in re.findall(_LIT, m[0])) + m[0][0], cut_up))
        if n == before: break
    return layer.sub(re.compile(_LIT), lambda m: m[0][0] + m[0][1:-1][::-1] + m[0][0] if re.search(r'(?://:s?ptth|exe\.|llehsrewop)', m[0], re.I) and 'http' not in m[0].lower() else None), n, odd

def blob(data: bytes) -> tuple[str, bytes] | None:
    """What decoded bytes are: ('text', bytes), ('file', bytes) for programs and archives, or None for noise."""
    if data[:2] == b'\x1f\x8b' or data[:1] in (b'\xed', b'\xec', b'\x78', b'\x7b', b'\x85', b'\x8d', b'\xa5', b'\xb5', b'\xbd', b'\xcd'):
        for wbits in (31, 15, -15):
            try: d = zlib.decompressobj(wbits).decompress(data, 20_000_000)
            except zlib.error: continue
            if len(d) > 16 and (r := blob(d)): return r
    if data[:2] == b'MZ' and len(data) > 512 or data[:4] in (b'PK\3\4', b'\xd0\xcf\x11\xe0', b'%PDF'): return 'file', data
    if len(data) >= 12 and len(data) % 2 == 0 and data[1::2].count(0) >= len(data) // 2 * .95: data = data.decode('utf-16le', errors='replace').encode('latin-1', errors='replace')
    good = sum(32 <= c < 127 or c in (9, 10, 13) for c in data)
    return ('text', data) if len(data) >= 12 and good >= len(data) * .97 else None


_ON = re.I | re.S
_near = lambda a, b, n=400: rf'(?:{a})[^\0]{{0,{n}}}?(?:{b})|(?:{b})[^\0]{{0,{n}}}?(?:{a})'
DOWNLOAD = (r'\.Download(?:String|File|Data)\w*|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(?:\.exe)?\s|\bwget\s|Start-BitsTransfer|bitsadmin\b|certutil\b[^\r\n]{0,80}-urlcache|URLDownloadToFile\w*|'
            r'''\.Open\s*\(?\s*["'](?:GET|POST)["']|\bmshta(?:\.exe)?["']?\s+["']?https?:|/i:https?:|msiexec[^\r\n]{0,60}https?:|DownloadManager|Net\.WebRequest''')
RUN = r'\bIEX\b|Invoke-Expression|Start-Process|Invoke-Item|\.ShellExecute|\.Run\s*[("]|\.Exec\s*\(|\bShell\s*[( ]|\beval\s*\(|ExecuteGlobal|\bExecute\s*\(|\bstart\s+(?:""|/)|cmd(?:\.exe)?\s*/c|&\s*\$\w+'
_CALLS = [(what, lvl, re.compile(p, _ON)) for what, lvl, p in (
    ('downloads something and runs it', STRONG, _near(DOWNLOAD, RUN)),
    ('switches off or avoids malware protection', STRONG, r'AmsiUtils|amsiInitFailed|AmsiScanBuffer|Set-MpPreference[^\r\n]{0,80}-Disable|Add-MpPreference[^\r\n]{0,80}-Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|netsh\s+(?:adv)?firewall[^\r\n]{0,40}\boff\b'),
    ('loads a program straight into memory', STRONG, r'Reflection\.Assembly\]?(?:::|\.)\s*["\']?Load["\']?\s*\(\s*[$(\[]|\[AppDomain\]::CurrentDomain\.Load\(|VirtualAlloc[^\0]{0,3000}(?:CreateThread|CallWindowProc|EnumSystemLocales)|GetDelegateForFunctionPointer'),
    ('writes into another process', STRONG, r'WriteProcessMemory|CreateRemoteThread|NtMapViewOfSection|QueueUserAPC'),
    ('deletes backup copies', STRONG, r'vssadmin(?:\.exe)?\s+delete|wmic\s+shadowcopy\s+delete|Win32_ShadowCopy[^\0]{0,200}Delete|wbadmin\s+delete|bcdedit[^\r\n]{0,60}recoveryenabled\s+no'),
    ('runs hidden, encoded PowerShell', STRONG, r'powershell(?:\.exe)?["\']?\s[^\r\n]{0,4000}?-e(?:c|nc|nco\w*)?\s+["\']?[A-Za-z0-9+/]{40,}'),
    ('uses a Windows tool to run remote code', STRONG, r'\bmshta(?:\.exe)?["\']?\s+["\']?(?:https?|javascript|vbscript):|regsvr32[^\r\n]{0,60}/i:https?:|rundll32[^\r\n]{0,40}javascript:|msiexec[^\r\n]{0,60}https?:'),
    ('downloads something', MEDIUM, DOWNLOAD),
    ('starts with Windows', MEDIUM, r'schtasks(?:\.exe)?\s[^\r\n]{0,20}/create|Register-ScheduledTask|CurrentVersion\\+Run(?:Once)?\b|\\Start Menu\\Programs\\Startup|GetSpecialFolder\(\s*7|New-Service\b|\bsc(?:\.exe)?\s+create\b|__EventFilter'),
    ('runs programs with a hidden window', MEDIUM, r'-w(?:indowstyle)?\s+(?:hidden|1\b|h\b)|WindowStyle\s*=\s*["\']?Hidden|\.Run\s*\(?[^\r\n]{1,300},\s*(?:0|vbHide)\b|\bShell\s*\(?[^\r\n]{1,300},\s*(?:0|vbHide)\b'),
    ('decodes a file with a Windows tool', MEDIUM, r'certutil\b[^\r\n]{0,40}-decode'),
    ('records keystrokes or the screen', MEDIUM, r'GetAsyncKeyState|CopyFromScreen|SetWindowsHookEx'),
    ('runs other programs', WEAK, r'WScript\.Shell|Shell\.Application|\.ShellExecute|Start-Process|Win32_Process\b[^\0]{0,120}Create|\bShell\s*\('),
    ('ignores the script policy', WEAK, r'-e(?:x|p|xec\w*)\s+(?:bypass|unrestricted)|Set-ExecutionPolicy\s+(?:bypass|unrestricted)'))]
ACTS = {'downloads something and runs it', 'downloads something', 'runs programs with a hidden window', 'runs other programs', 'loads a program straight into memory', 'writes into another process', 'runs hidden, encoded PowerShell',
        'uses a Windows tool to run remote code'}
SCHEMA = re.compile(r'^https?://(?:schemas?\.|www\.w3\.org|purl\.org|ns\.adobe\.com|iptc\.org|www\.iec\.ch|relaxng\.org|java\.sun\.com/xml|docs\.oasis-open\.org)', re.I)      # names of XML vocabularies, not places
# web pages and JavaScript programs use these words for other things
_WEB_ONLY = {ft.JS, ft.HTML}
_WSH = re.compile(r'new ActiveXObject\s*\(|\bWScript\.\w|\bCreateObject\s*\(')
_SMUGGLE = re.compile(r'msSaveOrOpenBlob|msSaveBlob|createObjectURL[^\0]{0,2000}\.download\s*=|\.download\s*=[^\0]{0,2000}createObjectURL')
_DL = re.compile(DOWNLOAD, re.I)
_ASSIGN = re.compile(r'''(\$?[A-Za-z_]\w{0,40})\s*=\s*\(?\s*["']$''')

def _how(layer: Layer, pos: int, end: int, value: str, plain: str, used: set[str]) -> str:
    """'decoded' when the value is not readable in the source, 'download' when a download call uses it, else 'plain'."""
    t = layer.text
    if value not in plain: return 'decoded'
    a, b = max(t.rfind('\n', 0, pos) + 1, pos - 300), t.find('\n', end)
    if _DL.search(t[a:min(b if b >= 0 else len(t), end + 300)]): return 'download'
    m = _ASSIGN.search(t[max(0, pos - 60):pos])
    return 'download' if m and m[1].lower() in used else 'plain'

def analyze(raw: bytes, fmt: str, base: int = 0, depth: int = 0, where: str = 'file offset') -> dict:
    """{iocs: [{kind, value, offset, how}], findings: [{what, strength, where, seen}], children: [{name, data, offset, note}], text: readable
    version or None when nothing was hidden}. base is added to offsets; where names what they count from."""
    from .pipeline import iocs_in
    res = dict(iocs=[], findings=[], children=[], text=None)
    d = ft.decode(raw)
    if not d: return res
    text, width, start = d
    if len(text) > MAX_TEXT: res['findings'].append(dict(what=f'only the first {MAX_TEXT} characters were examined', strength='', where=f'{where} {base + MAX_TEXT * width:#x}', seen='')); text = text[:MAX_TEXT]
    src, coded = _encoded(text); web = fmt in _WEB_ONLY and not _WSH.search(src.text)
    layer, folds, odd = (src, 0, 0) if web and len(text) > 200_000 else unfold(src, fmt)
    web = web and not _WSH.search(layer.text)
    off = lambda p: base + (start + layer.at(p) * width if depth == 0 or width > 1 or start else layer.at(p))
    seen = set()
    for what, lvl, pat in _CALLS:
        if web: continue                             # browser or server code: eval, exec and curl are ordinary words there
        m = pat.search(layer.text)
        if m and what not in seen: seen.add(what); res['findings'].append(dict(what=what, strength=lvl, where=f'{where} {off(m.start()):#x}', seen=_short(m[0])))
    if 'downloads something and runs it' in seen: res['findings'] = [f for f in res['findings'] if f['what'] != 'downloads something']
    if coded: folds += 1; res['findings'].append(dict(what='stored with the Script Encoder, which hides the source', strength=MEDIUM, where=f'{where} {off(0) if coded[0][0] == 0 else base + start + coded[0][0] * width:#x}', seen='' if all(b[4] for b in coded) else 'checksum is wrong: damaged or cut short'))
    smuggle = _SMUGGLE.search(layer.text) if fmt in _WEB_ONLY else None
    res['iocs'] = [dict(i, offset=off(i['pos'])) for i in _indicators(layer, text, fmt, iocs_in)]
    for i in res['iocs']: del i['pos']
    blobs = 0
    if depth < MAX_DEPTH:
        for m in _B64.finditer(layer.text):
            if blobs >= MAX_BLOBS: break
            s = m[0].rstrip('=')
            try: b = blob(base64.b64decode(s + '=' * (-len(s) % 4)))
            except (binascii.Error, ValueError): continue
            if not b: continue
            blobs += 1; at = off(m.start())
            if b[0] == 'file': res['children'].append(dict(name=f'decoded_{at:x}.bin', data=b[1], offset=at, note='base64 text in the script')); res['findings'].append(dict(what='carries a program or archive as text', strength=STRONG if b[1][:2] == b'MZ' else MEDIUM, where=f'{where} {at:#x}', seen=_short(m[0]))); continue
            sub = analyze(b[1], ft.PS if fmt in (ft.BAT, ft.LNK) else fmt, 0, depth + 1, where)
            for f in sub['findings']: res['findings'].append(dict(f, where=f'{where} {at:#x} (base64)'))
            res['iocs'] += [dict(i, offset=at, how='decoded') for i in sub['iocs']]
            res['children'] += [dict(c, offset=at) for c in sub['children']]
            if sub['findings'] or sub['iocs']: res['text'] = (res['text'] or '') + f'\n\n--- base64 at {at:#x} ---\n' + (sub['text'] or b[1].decode('latin-1'))
    if smuggle and res['children']: res['findings'].append(dict(what='builds a hidden file in the browser (HTML smuggling)', strength=STRONG, where=f'{where} {off(smuggle.start()):#x}', seen=_short(smuggle[0])))
    if odd >= 10 and not web: res['findings'].append(dict(what='text is broken up to hide its meaning', strength=MEDIUM, where=where + f' {base + start:#x}', seen=f'{odd} places'))
    if folds or res['text']: res['text'] = layer.text + (res['text'] or '')
    uniq = {}
    for i in res['iocs']: uniq.setdefault((i['kind'], i['value']), i)
    res['iocs'] = list(uniq.values())
    if depth == 0 and not web:                               # the host itself is not readable: joining a path to a visible host is ordinary
        readable = re.sub('%([2-7][0-9a-fA-F])', lambda m: chr(int(m[1], 16)), text)                             # %3A and the like are ordinary in addresses
        hid = next((i for i in res['iocs'] if i['kind'] == 'url' and i['how'] == 'decoded' and not SCHEMA.match(i['value']) and re.split('[/:?]', i['value'].split('//', 1)[1])[0] not in readable), None)
        act = next((f for f in res['findings'] if f['what'] in ACTS), None)
        if hid: res['findings'].append(dict(what='hides an address and runs or downloads programs' if act else 'hides an address from plain reading', strength=STRONG, where=f'{where} {hid["offset"]:#x}', seen=_short(hid['value'])))
    best = {}
    for f in res['findings']: best.setdefault(f['what'], f)
    res['findings'] = list(best.values())
    return res

_short = lambda s, n=100: (t := re.sub(r'\s+', ' ', ''.join(c if c.isprintable() else ' ' for c in s)).strip())[:n] + ('...' if len(t) > n else '')
_WORD = re.compile(r'''[^\s"'`<>()\[\]{},;|]{4,2000}''')
_QUOTED = re.compile(r'''["']((?:[a-z0-9-]+\.)+[a-z]{2,10})(?::\d+)?(?:/[^"']*)?["']''', re.I)

def _indicators(layer: Layer, plain: str, fmt: str, iocs_in) -> list[dict]:
    """Indicators with their position. In program code a bare domain counts only as a whole quoted string: window.top is not one."""
    out = []
    used = set() if fmt in _WEB_ONLY and not _WSH.search(layer.text) else {w.lower() for m in _DL.finditer(layer.text) for w in re.findall(r'\$?[A-Za-z_]\w*', layer.text[m.end():m.end() + 120].split('\n')[0])}      # variables given to download calls
    for m in _WORD.finditer(layer.text):
        if '.' not in m[0] and '\\' not in m[0]: continue
        for k, v in iocs_in(m[0]):
            if k == 'domain' and (fmt not in (ft.BAT, ft.TEXT, ft.LNK, ft.URLFILE) or m[0].lower() != v.lower()): continue
            if k == 'url': v = v.rstrip('.,)')
            p = m.start() + m[0].find(v)
            out.append(dict(kind=k, value=v, pos=p, how=_how(layer, p, p + len(v), v, plain, used)))
    if fmt not in (ft.BAT, ft.TEXT, ft.LNK, ft.URLFILE):
        for m in _QUOTED.finditer(layer.text):
            for k, v in iocs_in(m[1]):
                if k == 'domain' and v == m[1]: out.append(dict(kind=k, value=v, pos=m.start(1), how=_how(layer, m.start(1), m.end(1), v, plain, used)))
    return out
