"""Module 7: PDF files: links, scripts, actions that start by themselves, attached files. Objects are searched, pages are not rendered."""
from __future__ import annotations
import base64, binascii, re, zlib
from . import filetype as ft, script_x

MAX_OBJECTS, MAX_STREAM, MAX_ALL = 100_000, 50_000_000, 300_000_000
_OBJ = re.compile(rb'(?<!\d)(\d{1,10})\s+(\d{1,5})\s+obj\b')
_STREAM = re.compile(rb'stream\r?\n')
_STR = re.compile(rb'\(((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*)\)|<([0-9A-Fa-f\s]*)>', re.S)
_ESC = {b'n': b'\n', b'r': b'\r', b't': b'\t', b'b': b'\b', b'f': b'\f'}

def _string(m) -> bytes:
    """Content of a PDF string match."""
    if m[2] is not None:
        h = re.sub(rb'\s', b'', m[2]); return bytes.fromhex((h + b'0' * (len(h) % 2)).decode())
    return re.sub(rb'\\([0-7]{1,3}|\r\n|.)', lambda e: bytes([int(e[1], 8) & 255]) if e[1][:1].isdigit() else b'' if e[1] in (b'\n', b'\r\n', b'\r') else _ESC.get(e[1], e[1]), m[1], flags=re.S)

def _names(d: bytes) -> bytes: return re.sub(rb'#([0-9A-Fa-f]{2})', lambda m: bytes([int(m[1], 16)]), d) if b'#' in d else d

def _inflate(data: bytes, limit: int) -> bytes:
    d = zlib.decompressobj()
    try: return d.decompress(data, limit)
    except zlib.error:
        out, d = b'', zlib.decompressobj()                 # keep what comes before the damage
        for i in range(0, len(data), 256):
            try: out += d.decompress(data[i:i + 256], limit)
            except zlib.error: break
        return out

def _decode(head: bytes, data: bytes, limit: int) -> bytes | None:
    """Stream content after its filters; None for a filter that is not handled (pictures, encryption)."""
    m = re.search(rb'/Filter\s*(\[[^\]]*\]|/\w+)', head)
    for f in re.findall(rb'/(\w+)', m[1]) if m else []:
        try:
            if f in (b'FlateDecode', b'Fl'): data = _inflate(data, limit)
            elif f in (b'ASCIIHexDecode', b'AHx'): h = re.sub(rb'[^0-9A-Fa-f]', b'', data.split(b'>')[0]); data = bytes.fromhex((h + b'0' * (len(h) % 2)).decode())
            elif f in (b'ASCII85Decode', b'A85'): data = base64.a85decode(re.sub(rb'\s', b'', data.split(b'~>')[0].removeprefix(b'<~')))
            else: return None
        except (ValueError, binascii.Error): return None
    return data

def objects(raw: bytes) -> tuple[dict[int, dict], bool]:
    """({number: {head, data or None, offset}}, complete?). Objects kept in object streams have the offset of that stream."""
    objs, total, ms = {}, 0, []
    for m in _OBJ.finditer(raw):
        ms.append(m)
        if len(ms) >= MAX_OBJECTS: break
    packed, full = [], len(ms) < MAX_OBJECTS
    for k, m in enumerate(ms):
        end = ms[k + 1].start() if k + 1 < len(ms) else len(raw)
        s = _STREAM.search(raw, m.end(), end); head = raw[m.end():s.start() if s else end]
        e = head.find(b'endobj'); head = _names(head if e < 0 else head[:e])
        o = dict(head=head, data=None, offset=m.start(), raw=None)
        if s:
            stop = raw.find(b'endstream', s.end()); o['raw'] = (s.end(), stop if stop >= 0 else len(raw))
            if re.search(rb'/Type\s*/ObjStm', head):
                d = _decode(head, raw[o['raw'][0]:o['raw'][1]], MAX_STREAM) or b''; total += len(d)
                if total > MAX_ALL: full = False; break
                packed.append((d, head, m.start()))
        objs[int(m[1])] = o
    for d, head, at in packed:
        f = re.search(rb'/First\s+(\d+)', head)
        if not f: continue
        nums = [int(x) for x in re.findall(rb'\d+', d[:int(f[1])])]; first = int(f[1])
        for (n, a), (_, b) in zip(pairs := list(zip(nums[::2], nums[1::2])), pairs[1:] + [(0, len(d) - first)]):
            objs.setdefault(n, dict(head=_names(d[first + a:first + b]), data=None, offset=at, raw=None))
    return objs, full

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze: iocs, findings, children, text."""
    res = dict(iocs=[], findings=[], children=[], text=None); done = {}
    def say(what, lvl, o, seen=''):
        if what not in done: done[what] = 1; res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {o["offset"]:#x}', seen=script_x._short(seen)))
    objs, full = objects(raw)
    if not full: say('NOT OPENED: too large, only part of the PDF was examined', '', dict(offset=0))
    locked = re.search(rb'/Encrypt\s+\d+\s+\d+\s+R|/Encrypt\s*<<', raw) or any(b'/Type/XRef' in re.sub(rb'\s', b'', o['head']) and b'/Encrypt' in o['head'] for o in objs.values())
    if locked: say('NOT OPENED: PDF is encrypted; links, scripts and attachments cannot be read', '', dict(offset=getattr(locked, 'start', lambda: 0)() if locked is not True else 0))
    def content(o): return _decode(o['head'], raw[o['raw'][0]:o['raw'][1]], MAX_STREAM) if o['raw'] else None
    def value(head, key):
        """String or stream bytes behind /key, following one reference."""
        m = re.search(rb'/' + key + rb'\s*(?:(\d+)\s+\d+\s+R|(?=[(<](?!<)))', head)
        if not m: return None
        if m[1]:
            o = objs.get(int(m[1]))
            if not o: return None
            if o['raw']: return content(o)
            s = _STR.search(o['head']); return _string(s) if s else None
        s = _STR.match(head, m.end()); return _string(s) if s else None
    auto = None; urls = {}
    for o in objs.values():
        h = o['head']
        if b'/' not in h: continue
        if re.search(rb'/(?:OpenAction|AA)\b', h) and not auto: auto = o
        if not locked and b'/URI' in h:
            for m in re.finditer(rb'/URI\s*(?=[(<](?!<))', h):
                s = _STR.match(h, m.end())
                if s and re.match(rb'(?i)https?://|ftp://', u := _string(s)): urls.setdefault(u.decode('latin-1').strip(), o['offset'])
        if re.search(rb'/S\s*/JavaScript|/JS\b', h):
            js = None if locked else value(h, rb'JS')
            if js and js[:2] == b'\xfe\xff': js = js[2:].decode('utf-16be', 'replace').encode('latin-1', 'replace')
            say('contains a script', 'medium', o, (js or b'')[:200].decode('latin-1'))
            if js:
                a = script_x.analyze(js, ft.JS, where=f'script in the object at file offset {o["offset"]:#x}, offset')
                res['iocs'] += [dict(i, offset=o['offset']) for i in a['iocs']]; res['children'] += [dict(c, offset=o['offset']) for c in a['children']]; res['text'] = (res['text'] or '') + f'\n// === script at {o["offset"]:#x} ===\n' + (a['text'] or js.decode('latin-1'))
                if m := re.search(rb'exportDataObject|util\.printf|Collab\.|getAnnots|media\.newPlayer|unescape\s*\(|app\.launchURL|submitForm', js): say('script uses functions that exploits and droppers use', 'medium', o, m[0].decode())
        if re.search(rb'/S\s*/Launch\b', h): say('starts a program', 'strong', o, h.decode('latin-1'))
        if re.search(rb'/S\s*/(?:GoToR|GoToE|SubmitForm|ImportData)\b', h) and re.search(rb'\\\\\\\\|https?:', h): say('sends data to or opens a file on another computer', 'medium', o, h.decode('latin-1'))
        if re.search(rb'/(?:EF)\s*<<', h):
            name = value(h, rb'UF') or value(h, rb'F') or b'attachment.bin'
            name = name[2:].decode('utf-16be', 'replace') if name[:2] == b'\xfe\xff' else name.decode('latin-1')
            r = re.search(rb'/EF\s*<<.*?/U?F\s+(\d+)\s+\d+\s+R', h, re.S); t = objs.get(int(r[1])) if r else None; d = content(t) if t and not locked else None
            runs = re.search(r'\.(?:exe|scr|com|pif|lnk|jse?|vb[se]|wsf|hta|bat|cmd|ps1|msi|jar|url|iso|img|zip|rar|7z|docm|xlsm)$', name, re.I)
            res['findings'].append(dict(what='carries a file', strength='strong' if runs else 'weak', where=f'file offset {o["offset"]:#x}', seen=script_x._short(name)))
            if d: res['children'].append(dict(name=name, data=d, offset=t['offset'], note='attached to the PDF'))
    script = 'contains a script' in done
    if auto and script: say('script starts when the PDF is opened', 'medium', auto, '')
    if auto and ('starts a program' in done): say('program starts when the PDF is opened', 'strong', auto, '')
    for u, at in urls.items(): res['iocs'].append(dict(kind='url', value=u, offset=at, how='plain'))
    return res
