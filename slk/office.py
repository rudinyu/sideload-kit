"""Module 7: Office documents, old (OLE), new (OOXML) and RTF: macros, things loaded from elsewhere, commands in fields, carried files."""
from __future__ import annotations
import html, io, re, struct, zipfile
from . import archive, filetype as ft, ole, script_x

_AUTO = re.compile(r'^[ \t]*(?:(?:Private|Public|Static)\s+)*(?:Sub|Function)\s+(Auto_?(?:Open|Exec|Close|New|Exit)|Document_?(?:Open|Close|New|BeforeClose)|Workbook_(?:Open|Activate|BeforeClose|Deactivate)|\w+_(?:Painted|Painting|Layout|onLoad|BeforeNavigate2|GotFocus|MouseMove|MouseHover))\b', re.I | re.M)
_DECLARE = re.compile(r'''^[^'\r\n]*\bDeclare\s+(?:PtrSafe\s+)?(?:Sub|Function)\s+\w+\s+Lib\s+"[^"]+"(?:\s+Alias\s+"(\w+)")?''', re.I | re.M)
_API = re.compile(r'URLDownloadToFile|ShellExecute|CreateProcess|WinExec|VirtualAlloc|VirtualProtect|RtlMoveMemory|CreateThread|WriteProcessMemory|CallWindowProc|EnumSystemLocales', re.I)
_ACTS = {'downloads something and runs it', 'downloads something', 'runs programs with a hidden window', 'runs other programs', 'loads a program straight into memory', 'writes into another process', 'runs hidden, encoded PowerShell', 'uses a Windows tool to run remote code'}
_RUNS = re.compile(r'\.(?:exe|scr|com|pif|cpl|dll|lnk|jse?|vb[se]|wsf|hta|bat|cmd|ps1|msi|jar|url)$', re.I)
_SCHEMA = re.compile(r'^https?://(?:schemas?\.|www\.w3\.org|purl\.org|ns\.adobe\.com|iptc\.org|www\.iec\.ch|relaxng\.org|java\.sun\.com/xml|docs\.oasis-open\.org)', re.I)
_short = script_x._short

def _new() -> dict: return dict(iocs=[], findings=[], children=[], text=None)
def _say(res, what, lvl, where, seen=''): res['findings'].append(dict(what=what, strength=lvl, where=where, seen=_short(seen)))

def links(raw: bytes) -> list[dict]:
    """Web addresses that can be read in the file as they are, without XML schema names."""
    from .pipeline import _PRINT, _WIDE, iocs_in
    out = {}
    for pat, enc in ((_PRINT, 'latin-1'), (_WIDE, 'utf-16le')):
        for m in pat.finditer(raw):
            for k, v in iocs_in(m[0].decode(enc)) if b'/\0/' in m[0] or b'//' in m[0] else ():
                if k == 'url' and not _SCHEMA.match(v): out.setdefault(v, dict(kind='url', value=v, offset=m.start(), how='plain'))
    return list(out.values())

def _vba(res: dict, mods: list[dict], member: str = '') -> None:
    """Macro source: what it does, and whether opening the document is enough to start it."""
    if not mods: return
    texts, auto, acts = [], None, None
    for m in mods:
        src = m['source']; where = f'macro {m["name"]} ({member or "stream"} at file offset {m["offset"]:#x}), source offset'
        a = script_x.analyze(src, ft.VBS, where=where); t = src.decode('latin-1')
        for f in a['findings']: res['findings'].append(f)
        res['iocs'] += [dict(i, where=where) for i in a['iocs']]; res['children'] += [dict(c, offset=m['offset']) for c in a['children']]
        if (x := _AUTO.search(t)) and not auto: auto = (x[1], f'{where} {x.start():#x}')
        api = next((x for x in _DECLARE.finditer(t) if _API.search(x[0])), None)
        if api: _say(res, 'macro calls Windows functions that run or load code', 'medium', f'{where} {api.start():#x}', api[0])
        act = next((f for f in a['findings'] if f['what'] in _ACTS), None) or (api and dict(what='macro calls Windows functions', where=f'{where} {api.start():#x}', seen=api[0]))
        if act and not acts: acts = act
        texts.append(f"' === {m['name']} ({m['path']}) ===\n{a['text'] or t}")
    _say(res, 'contains macros', 'medium', f'{member or mods[0]["path"]} at file offset {mods[0]["offset"]:#x}', ', '.join(m['name'] for m in mods))
    if auto: _say(res, 'macro starts by itself', 'medium', auto[1], auto[0])
    if auto and acts: _say(res, 'opening the document starts a macro that runs or downloads programs', 'strong', acts['where'], f'{auto[0]}; {acts["seen"]}')
    res['text'] = '\n\n'.join(texts)

def _sheets(res: dict, s: dict) -> None:
    """Excel 4.0 macro sheets in a BIFF workbook (BOUNDSHEET records)."""
    d, o = s['data'], 0
    while o + 4 <= len(d):
        rid, n = struct.unpack_from('<HH', d, o)
        if rid == 0x85 and n >= 8 and d[o + 9] == 1:
            hidden = d[o + 8] & 3; _say(res, 'has a hidden Excel 4.0 macro sheet' if hidden else 'has an Excel 4.0 macro sheet', 'strong' if hidden else 'medium', f'stream {s["path"]} offset {o:#x}', d[o + 12:o + 4 + n].decode('latin-1').replace('\0', ''))
        if rid == 0x2F and o < 200: _say(res, 'NOT OPENED: workbook is encrypted', '', f'stream {s["path"]} offset {o:#x}'); return
        if rid == 0x0A and o > 0: return                      # end of the workbook globals
        o += 4 + n

def package(d: bytes) -> tuple[str, bytes] | None:
    """(file name, content) of an Ole10Native stream."""
    try:
        o = 6; a = d.index(b'\0', o); name = d[o:a]; b = d.index(b'\0', a + 1); o = b + 1 + 4
        n, = struct.unpack_from('<I', d, o); o += 4 + n; size, = struct.unpack_from('<I', d, o)
        for enc in ('utf-8', 'cp950', 'latin-1'):
            try: nm = name.decode(enc); break
            except UnicodeDecodeError: pass
        return (nm or 'object.bin', d[o + 4:o + 4 + size]) if size and o + 4 < len(d) else None
    except (ValueError, struct.error): return None

def analyze_ole(raw: bytes) -> dict:
    """Office 97-2003 files, and the OLE parts of newer ones."""
    res = _new()
    try: ss = ole.streams(raw)
    except ValueError as ex: _say(res, f'NOT OPENED: {ex}', '', 'file offset 0x0'); return res
    _vba(res, ole.macros(ss))
    if any(re.search(r'(?:^|/)VBA/dir$', s['path'], re.I) for s in ss) and not res['text']: _say(res, 'NOT OPENED: has a macro project whose source cannot be read', '', 'file offset 0x0')
    for s in ss:
        name = s['path'].rsplit('/', 1)[-1]; at = f'stream {name.strip(chr(1))} at file offset {s["offset"]:#x}'
        if name in ('Workbook', 'Book'): _sheets(res, s)
        elif name == '\x01Ole10Native' and (p := package(s['data'])): _carried(res, p[0], p[1], s['offset'], at)
        elif name.lower() == 'equation native': _say(res, 'has an Equation Editor object, which old exploits use', 'medium', at)
        elif name == 'EncryptedPackage': _say(res, 'NOT OPENED: document needs a password', '', at); _say(res, 'password-protected, so mail scanners cannot look inside', 'medium', at)
        if s.get('cut'): _say(res, f'NOT OPENED: part of stream {name!r} is missing', '', at)
    res['iocs'] += links(raw)
    return _done(res)

def _carried(res, name, data, offset, at):
    _say(res, 'carries a program or script' if _RUNS.search(name) or data[:2] == b'MZ' else 'carries a file', 'strong' if _RUNS.search(name) or data[:2] == b'MZ' else 'weak', at, name)
    res['children'].append(dict(name=name, data=data, offset=offset, note='embedded in the document'))

def _done(res: dict) -> dict:
    """One row per finding and per indicator, the first place each was seen."""
    f, i = {}, {}
    for x in res['findings']: f.setdefault((x['what'], x['seen'] if x['what'].startswith(('carries', 'loads')) else ''), x)
    for x in sorted(res['iocs'], key=lambda x: x['how'] == 'plain'): i.setdefault((x['kind'], x['value']), x)
    res['findings'], res['iocs'] = list(f.values()), list(i.values()); return res

_REL = re.compile(r'<(?:\w+:)?Relationship\b([^>]*)>')
_ATTR = re.compile(r'(\w+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')

def analyze_ooxml(raw: bytes) -> dict:
    """docx, xlsx, pptx and their macro and template forms. XML is searched, not parsed, so entity tricks do nothing."""
    res = _new()
    try: z = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, ValueError, OSError) as ex: _say(res, f'NOT OPENED: damaged document ({ex})', '', 'file offset 0x0'); return res
    left = archive.MAX_ALL // 2
    for i in z.infolist()[:5000]:
        n, low, at = i.filename, i.filename.lower(), f'{i.filename} at file offset {i.header_offset:#x}'
        want = low.endswith(('.rels', 'vbaproject.bin')) or '/embeddings/' in low or low.startswith('word/') and low.count('/') == 1 and low.endswith('.xml') or '/externallinks/' in low and low.endswith('.xml') or low == 'xl/workbook.xml'
        if low.startswith('xl/macrosheets/') and low.endswith(('.xml', '.bin')): _say(res, 'has an Excel 4.0 macro sheet', 'medium', at)
        if not want: continue
        try: d = archive.read(z, i, min(left, archive.MAX_ONE)); left -= len(d)
        except (ValueError, RuntimeError) as ex: _say(res, f'NOT OPENED: {n!r}: {ex}', '', at); continue
        if low.endswith('vbaproject.bin'):
            try: mods = ole.macros(ole.streams(d))
            except ValueError: mods = []
            for m in mods: m['offset'] = i.header_offset
            _vba(res, mods, n)
            if not mods: _say(res, 'NOT OPENED: has a macro project whose source cannot be read', '', at)
        elif '/embeddings/' in low and not low.endswith('.rels'): res['children'].append(dict(name=n, data=d, offset=i.header_offset, note='embedded in the document'))
        elif low.endswith('.rels'): _rels(res, d.decode('utf-8', 'replace'), i.header_offset, n, at)
        elif low.startswith('word/'):
            f = ' '.join(html.unescape(x) for x in re.findall(r'<w:instrText[^>]*>([^<]*)<|w:instr="([^"]*)"', d.decode('utf-8', 'replace')) for x in x)
            if m := re.search(r'\bDDE(?:AUTO)?\s+["\w].{0,200}', re.sub(r'\s+', ' ', f)) or re.search(r'D\s?D\s?E\s?A\s?U\s?T\s?O.{0,200}', f): _say(res, 'has a field that runs a command (DDE)', 'strong', at, m[0])
        elif low == 'xl/workbook.xml': pass
        elif m := re.search(r'<(?:\w+:)?ddeLink\b[^>]*ddeService="([^"]*)"[^>]*', d.decode('utf-8', 'replace')): _say(res, 'has a link that runs a command (DDE)', 'strong' if re.search(r'cmd|powershell|mshta|rundll|wscript|certutil', m[0], re.I) else 'medium', at, m[0])
    return _done(res)

def _rels(res, xml, offset, member, at):
    for m in _REL.finditer(xml):
        a = {k: html.unescape(v or w) for k, v, w in _ATTR.findall(m[1])}
        kind, t = a.get('Type', '').rsplit('/', 1)[-1], a.get('Target', '')
        if a.get('TargetMode') != 'External': continue
        remote = re.match(r'(?:https?|ftp|file)://+[^/\\]|\\\\|mhtml:|ms-msdt:', t, re.I) and not re.match(r'file:///+[A-Za-z]:|file:///+[^/\\]+$', t, re.I)
        auto = remote and kind in ('attachedTemplate', 'oleObject', 'frame', 'subDocument', 'externalLinkPath', 'image', 'settings', 'package', 'control')
        if kind in ('attachedTemplate', 'oleObject', 'frame', 'subDocument', 'control', 'package') and remote: _say(res, f'loads {kind} from another computer when opened', 'strong', at, t)
        elif auto: _say(res, f'loads {kind} from another computer when opened', 'weak', at, t)
        if u := re.search(r'(?:https?|ftp)://[^\s"<>!]+', t): res['iocs'].append(dict(kind='url', value=u[0], offset=offset, where=f'{member} at file offset', how='download' if auto and kind != 'image' else 'plain'))

def analyze_rtf(raw: bytes) -> dict:
    """RTF: objects stored as hex text."""
    res = _new()
    for m in re.finditer(rb'\\objdata\b', raw):
        end = re.compile(rb'\\objdata|\}\s*\{\\result').search(raw, m.end()); body = raw[m.end():end.start() if end else len(raw)]
        h = re.sub(rb'\{\\\*?[^{}]*\}|\\[a-z]+-?\d* ?|[^0-9a-fA-F]', b'', body[:40_000_000]); d = bytes.fromhex(h[:len(h) // 2 * 2].decode()); at = f'file offset {m.start():#x}'
        cls = re.search(rb'\x02\0\0\0.\0\0\0([\x20-\x7e]{3,40})\0', d[:200], re.S)
        _say(res, 'has an embedded object', 'weak', at, cls[1].decode() if cls else '')
        if re.search(rb'equation\.[23]|\x02\xce\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F', d, re.I): _say(res, 'has an Equation Editor object, which old exploits use', 'strong', at)
        k = d.find(ole.MAGIC)
        if k >= 0: res['children'].append(dict(name='object.ole', data=d[k:], offset=m.start(), note='object in the RTF file'))
        elif (k := d.find(b'Package\0')) >= 0 and (p := package(d[k + 20:])): _carried(res, p[0], p[1], m.start(), at)
    if m := re.search(rb'\\objupdate\b', raw): _say(res, 'starts its object as soon as it is opened', 'strong', f'file offset {m.start():#x}')
    if m := re.search(rb'\\\*\\template\s*(\{?[^}]{4,300})', raw):
        if re.search(rb'https?:|\\\\\\\\', m[1]): _say(res, 'loads template from another computer when opened', 'strong', f'file offset {m.start():#x}', m[1].decode('latin-1'))
    res['iocs'] = links(raw)
    return _done(res)
