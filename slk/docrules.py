"""Module 8: scan rules for scripts and documents, made to survive a new address or payload.

A rule is a set of pieces the author wrote: lines with names of their own, the identity of a macro project, the computer that made a shortcut. Addresses,
encoded data and words every script uses are left out, and most of the pieces must be present together. Two kinds: pieces readable in the file as it is, for
any scanner; and pieces that appear only after opening it (packed macros, unfolded text), for `slk scan --inside`.

No rule is made when a script has too little of its own, or only names that look random, since those change with every copy."""
from __future__ import annotations
import os, re
from typing import Iterator
from . import filetype as ft
from .scan import Str

HOLDERS = (ft.ZIP, ft.SEVENZIP, ft.RAR, ft.CAB, ft.TAR, ft.GZIP, ft.XZ, ft.BZIP2, ft.JAR, ft.APK)
MIN_PIECES, MOST, MIN_OWN, NEAR = 4, 12, 40, 5000
_COMMON = frozenset('''powershell windowstyle hidden executionpolicy bypass noprofile noninteractive encodedcommand command invoke expression webrequest restmethod object system text encoding unicode ascii utf8 getstring getbytes convert frombase64string
 tobase64string webclient downloadstring downloadfile downloaddata uploadstring start process sleep write host output error warning verbose debug param function return foreach while else elseif switch break continue begin finally catch throw true false null string char byte array
 wscript shell createobject activexobject scripting filesystemobject run exec close open send responsebody responsetext savetofile adodb stream msxml2 xmlhttp serverxmlhttp winhttp winhttprequest expandenvironmentstrings environment temp appdata userprofile public programdata windows
 system32 document autoopen autoexec documentopen workbook workbook_open document_open auto_open thisdocument thisworkbook sheet worksheet private sub end dim set call const integer long variant boolean double byval byref optional next loop until with then exit resume option explicit
 attribute vb_name vb_base vb_globalnamespace vb_creatable vb_predeclaredid vb_exposed vb_templatederived vb_customizable script language javascript vbscript html head body title style type hta application width height border scroll caption window navigator location href document
 getelementbyid addeventlistener createelement appendchild innerhtml click settimeout setinterval length push join split replace substring substr charat charcodeat fromcharcode indexof slice reverse tostring parseint math floor random prototype typeof undefined arguments console echo goto
 exist setlocal enabledelayedexpansion endlocal pause copy move delete mkdir rmdir start timeout title color import module item path itemproperty childitem content value name force recurse filter class public static void using namespace assembly load reflection getmethod entrypoint http https
 file files data date time user users computer local licensed apache license copyright warranties currentversion software microsoft registry hkcu hklm schtasks create task scheduler regsvr32 rundll32 mshta certutil bitsadmin cmd exit this self from test args error number description'''.split()) | frozenset(open(os.path.join(os.path.dirname(__file__), 'data', 'common_words.txt'), encoding='ascii').read().split())       # words found in the scripts of 8 or more unrelated products
_VARIABLE = re.compile(r'''(?:https?|ftp|hxxps?|file|tcp|wss?)[:\\/]+[^\s"'<>]*|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|[A-Za-z0-9+/=_-]{32,}|(?:0x[0-9a-fA-F]+\s*,\s*){4,}|(?:\d+\s*,\s*){6,}\d*|(?:\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}){4,}|(?:[a-z0-9-]+\.)+(?:com|net|org|ru|cn|xyz|top|buzz|info|biz|club|online|site|shop|io|me|cc)\b(?:/[^\s"'<>]*)?|\b[\w .-]{1,60}\.(?:exe|dll|ps1|vbs|js|bat|hta|txt|zip|dat|bin|docx?|xlsx?|pdf)\b''', re.I)
_CUT = re.compile(r'[\r\n\t;{}|\x00]+')
_WORD = re.compile(r'[A-Za-z_][A-Za-z0-9_]{3,}')

def _own(word: str) -> bool:
    """A name somebody chose: not a word every script has, and not random letters."""
    w = word.strip('_').lower()
    if len(w) < 4 or w in _COMMON: return False
    parts = [p for p in re.split(r'_|(?<=[a-z])(?=[A-Z])|\d+', word) if p]
    if all(p.lower() in _COMMON or len(p) < 3 for p in parts): return False
    letters = re.sub(r'[^a-z]', '', w); vowels = sum(c in 'aeiouy' for c in letters)
    flips = sum(a.islower() and b.isupper() for a, b in zip(word, word[1:]))
    return len(letters) >= 4 and .2 <= vowels / len(letters) <= .7 and not re.search(r'[bcdfghjklmnpqrstvwxz]{5}', letters) and sum(c.isdigit() for c in w) <= 2 and flips * 3 <= len(word)

def pieces(text: str, spots: list[int] = ()) -> list[tuple[str, int]]:
    """[(piece, offset in text)], the most distinctive ones first chosen, then in file order. spots: offsets of suspicious code; pieces near them win,
    so that a library pasted into the script does not make the rule."""
    best: dict[str, tuple[int, int]] = {}; pos = 0
    for m in [*_CUT.finditer(text), None]:
        line, start = text[pos:m.start() if m else len(text)], pos; pos = m.end() if m else len(text)
        if len(line) < 10 or '===' in line or '---' in line: continue
        last = 0
        for v in [*_VARIABLE.finditer(line), None]:
            raw = line[last:v.start() if v else len(line)]; at = start + last; last = v.end() if v else len(line)
            p = raw.strip(' \'"(),&+'); at += raw.find(p) if p else 0
            if len(p) > 72: p = p[:72].rsplit(' ', 1)[0]
            if len(p) < 10 or not (p.isascii() and p.isprintable()): continue
            own = sum(len(w) for w in {x for x in _WORD.findall(p) if _own(x)})
            if own < 4 or p in best: continue
            near = min((abs(at - s) for s in spots), default=0); best[p] = (min(own, 30) - min(near // 200, 25), at)
    close = {p: v for p, v in best.items() if min((abs(v[1] - s) for s in spots), default=0) <= NEAR}
    if len(close) >= MIN_PIECES: best = close
    top = sorted(best.items(), key=lambda x: (-x[1][0], x[1][1])); got = []
    for p, (_, at) in top:
        if any(p in q or q in p for q, _ in got): continue
        got.append((p, at))
        if len(got) == MOST: break
    if len(got) < MIN_PIECES or sum(len(w) for w in {x for p, _ in got for x in _WORD.findall(p) if _own(x)}) < MIN_OWN: return []
    return sorted(got, key=lambda x: x[1])

def _most(n: int) -> str: return f'{max(3, -(-n * 3 // 5))} of them'

_PROJECT = re.compile(rb'(?:ID="\{(?!0{8}-)[0-9A-F]{8}-[0-9A-F-]{27}\}"|(?:CMG|DPB|GC)="[0-9A-F]{16,80}")')

def made(raw: bytes, fmt: str, text: str | None, where: list[str], extra: bytes = b'') -> list[tuple[str, str, list[Str], str, bytes]]:
    """[(kind, description, strings, condition, the bytes it must match)] for one file rated high. text: what the reader made readable; where: places of
    the findings; extra: a part of the file that stays packed inside it (a macro project)."""
    from . import lnk
    out = []; spots = [int(m[1], 16) for w in where if (m := re.search(r'file offset (0x[0-9a-f]+)', w))]
    texts = lambda got, pre, what: [Str(f'{pre}{i}', 'text', p, f'{what} {at:#x}') for i, (p, at) in enumerate(got)]
    first: list = []
    if fmt in ft.SCRIPTS or fmt == ft.TEXT:
        d = ft.decode(raw)
        if d: first = [(p, d[2] + at * d[1]) for p, at in pieces(d[0], [(s - d[2]) // d[1] for s in spots])]; first = [(p, at) for p, at in first if p.encode() in raw or p.encode('utf-16le') in raw]
    elif fmt == ft.LNK:
        try: p = lnk.parse(raw)
        except ValueError: p = {'fields': {}}
        ids = []
        if (m := p['fields'].get('machine')) and len(m[1]) >= 4:
            o = m[0]; ids.append(Str('pc', 'hex', ' '.join(f'{c:02X}' for c in raw[o:o + 16]), f'made on {"".join(c if c.isalnum() or c in "-_" else "?" for c in m[1])} @ file offset {o:#x}')); mac = raw[o + 42:o + 48]
            if len(mac) == 6 and any(mac) and not mac[0] & 1: ids.append(Str('card', 'hex', ' '.join(f'{c:02X}' for c in mac), f'network card of that computer @ file offset {o + 42:#x}'))
        if len(ids) == 2: out.append(('maker', 'shortcut made on the same computer', ids, 'all of them', raw))
    elif text:
        both = [(p, at) for p, at in pieces(text) if p.encode() in raw or p.encode('utf-16le') in raw]
        if len(both) >= MIN_PIECES: first = [(p, i if (i := raw.find(p.encode())) >= 0 else raw.find(p.encode('utf-16le'))) for p, _ in both]
    if first: out.append(('code', 'code that stays when address and payload change', texts(first, 's', 'file offset'), _most(len(first)), raw))
    for data, note in ((raw, 'file offset'), (extra, 'offset inside the macro project')):
        ids = list(dict.fromkeys((m[0], m.start()) for m in _PROJECT.finditer(data)))
        if ids: out.append(('macro_id', 'macro project with the same identity', texts([(b.decode(), at) for b, at in ids[:6]], 'id', note), '1 of them', data)); break
    if text and (got := pieces(text)) and len([p for p, _ in got if p not in {q for q, _ in first}]) >= MIN_PIECES:
        out.append(('inside', 'text inside the file; needs slk scan --inside', texts(got, 't', 'offset in the decoded text'), _most(len(got)), text.encode('utf-8', 'replace')))
    return out


def inside(raw: bytes, name: str, depth: int = 0, budget: list[int] | None = None) -> Iterator[bytes]:
    """What a scanner sees when it opens the file: readable text of documents and scripts, files in archives and documents, three levels deep.
    Damaged files give what could be read."""
    from .pipeline import READERS
    from . import script_x
    budget = [200_000_000] if budget is None else budget; fmt = ft.identify(raw, name)
    if fmt not in READERS and fmt not in ft.SCRIPTS: return
    try: a = READERS[fmt](raw) if fmt in READERS else script_x.analyze(raw, fmt)
    except Exception: return                                  # one odd file must not end a scan
    if a['text']: yield a['text'].encode('utf-8', 'replace')
    kids = [(c['name'], c['data']) for c in a['children']]
    if fmt == ft.OOXML: kids += macro_projects(raw)
    for n, d in kids:
        budget[0] -= len(d)
        if budget[0] < 0: return
        yield d
        if depth < 3: yield from inside(d, n, depth + 1, budget)

def macro_projects(raw: bytes) -> list[tuple[str, bytes]]:
    """vbaProject.bin files of a new-style Office document."""
    import io, zipfile, zlib
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z: return [(i.filename, z.read(i)) for i in z.infolist() if i.filename.lower().endswith('.bin') and 'vbaproject' in i.filename.lower() and i.file_size < 50_000_000][:4]
    except (zipfile.BadZipFile, OSError, ValueError, zlib.error, RuntimeError, NotImplementedError): return []
