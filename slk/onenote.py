"""Module 7: OneNote sections (.one): the files attached to the page, which lures hide under a picture of a button."""
from __future__ import annotations
import re, struct
from . import archive, filetype as ft, script_x
from .office import links

_FILE = bytes.fromhex('e716e3bd65261145a4c48d4d0b7a9eac')            # FileDataStoreObject {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
_NAME = re.compile(rb'(?:[^\0\x01-\x1f"*/:<>?\\|]\0|[\x00-\xff][\x4e-\x9f]){1,120}\.\0(?:[A-Za-z0-9]\0){2,5}(?=\0\0|[^\0]?[^\0A-Za-z0-9])')
_PICTURE = ('PNG image', 'JPEG image', 'GIF image')
_EXT = {ft.PE: '.exe', ft.LNK: '.lnk', ft.PS: '.ps1', ft.VBS: '.vbs', ft.JS: '.js', ft.BAT: '.bat', ft.HTA: '.hta', ft.HTML: '.html', ft.WSF: '.wsf', ft.ZIP: '.zip', ft.PDF: '.pdf', ft.OLE: '.doc', ft.OOXML: '.docx'}

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze. File names are kept elsewhere in the section, without a reliable link to the content, so they are listed apart."""
    res = dict(iocs=links(raw), findings=[], children=[], text=None); total = 0
    say = lambda what, lvl, at, seen='': res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {at:#x}', seen=script_x._short(seen)))
    names = list(dict.fromkeys(m[0].decode('utf-16le', 'replace') for m in _NAME.finditer(raw)))
    o = raw.find(_FILE)
    while o >= 0:
        if o + 36 > len(raw): break
        n, = struct.unpack_from('<Q', raw, o + 16); d = raw[o + 36:o + 36 + n]
        if len(d) < n: say('NOT OPENED: an attached file is cut short', '', o)
        fmt = ft.identify(d, ''); total += len(d)
        if len(res['children']) >= archive.MAX_COUNT or total > archive.MAX_ALL: say('NOT OPENED: the rest of the attached files', '', o); break
        if d and fmt not in _PICTURE:
            if fmt == ft.HTML and b'<script' in d.lower(): fmt = ft.HTA                                   # a page opened from a note runs as HTA
            run = fmt in (ft.PE, ft.LNK, *ft.SCRIPTS) and fmt != ft.HTML
            say('carries a program or script' if run else 'carries a file', 'strong' if run else 'weak', o, fmt)
            res['children'].append(dict(name=f'attached_{o:x}{_EXT.get(fmt, ".bin")}', data=d, offset=o + 36, note='attached to the OneNote page'))
        o = raw.find(_FILE, o + 36 + (n if len(d) == n else 0))
    runs = [n for n in names if re.search(r'\.(?:exe|scr|com|pif|lnk|jse?|vb[se]|wsf|hta|bat|cmd|ps1|msi|jar|chm)$', n, re.I)]
    if runs: say('names a program or script as attachment', 'medium', raw.find(runs[0].encode('utf-16le')), ', '.join(runs[:5]))
    return res
