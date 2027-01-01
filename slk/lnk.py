"""Module 7: Windows shortcuts (.lnk, MS-SHLLINK): what they start, with which arguments, and what is hidden behind them."""
from __future__ import annotations
import re, struct
from . import filetype as ft, script_x

_TOOLS = re.compile(r'(?:^|[\\/"\s])(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|conhost|forfiles|ftp|curl|explorer|pcalua|scriptrunner|ssh|wmic|msbuild|installutil)(?:\.exe)?(?=["\s]|$)', re.I)
_DOC_ICON = re.compile(r'\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|zip)\b|acrord32|acrobat|winword|excel\.exe|powerpnt|msedge|imageres|shell32', re.I)

def parse(raw: bytes) -> dict:
    """{target, args, name, relative, workdir, icon, env_target, machine, show, fields: {key: (offset, text)}, end}. Offsets are file offsets. Raises ValueError."""
    if len(raw) < 76 or raw[:4] != b'L\0\0\0': raise ValueError('not a shortcut')
    flags, = struct.unpack_from('<I', raw, 20); show, = struct.unpack_from('<I', raw, 60)
    u16 = lambda o: struct.unpack_from('<H', raw, o)[0]
    u32 = lambda o: struct.unpack_from('<I', raw, o)[0]
    out, o = dict(show=show, fields={}), 76
    try:
        if flags & 1: o += 2 + u16(o)
        if flags & 2:
            size, hdr, lf = u32(o), u32(o + 4), u32(o + 8)
            def cstr(p, wide=False):
                if wide:
                    e = p
                    while e + 1 < o + size and raw[e:e + 2] != b'\0\0': e += 2
                    return raw[p:e].decode('utf-16le', 'replace')
                return raw[p:max(p, raw.find(b'\0', p, o + size))].decode('latin-1')
            if lf & 1:
                wide = hdr >= 0x24
                p, suf = (o + u32(o + 28), o + u32(o + 32)) if wide else (o + u32(o + 16), o + u32(o + 24))
                out['fields']['target'] = (p, cstr(p, wide) + cstr(suf, wide))
            elif lf & 2:
                n = o + u32(o + 20); p = n + u32(n + 8)
                out['fields']['target'] = (p, cstr(p) + '\\' + cstr(o + u32(o + 24)))
            o += size
        for bit, key in ((4, 'name'), (8, 'relative'), (16, 'workdir'), (32, 'args'), (64, 'icon')):
            if not flags & bit: continue
            n = u16(o); w = 2 if flags & 128 else 1
            out['fields'][key] = (o + 2, raw[o + 2:o + 2 + n * w].decode('utf-16le' if w == 2 else 'latin-1', 'replace')); o += 2 + n * w
        while o + 4 <= len(raw) and (size := u32(o)) >= 4:
            sig = u32(o + 4) if size >= 8 else 0
            if sig == 0xA0000001: out['fields']['env_target'] = (o + 268, raw[o + 268:o + 788].decode('utf-16le', 'replace').split('\0')[0] or raw[o + 8:o + 268].split(b'\0')[0].decode('latin-1'))
            elif sig == 0xA0000003: out['fields']['machine'] = (o + 16, raw[o + 16:o + 32].split(b'\0')[0].decode('latin-1'))
            o += size
        o += 4
    except struct.error: raise ValueError('shortcut is cut short') from None
    out['end'] = min(o, len(raw))
    for k, (_, v) in out['fields'].items(): out[k] = v
    return out

def analyze(raw: bytes) -> dict:
    """Same result as script_x.analyze: iocs, findings, children, text."""
    p = parse(raw); F = p['fields']
    target = p.get('env_target') or p.get('target') or p.get('relative') or ''
    args, at = p.get('args', ''), F.get('args', (0, ''))[0]
    res = dict(iocs=[], findings=[], children=[], text=None)
    say = lambda what, lvl, key, seen: res['findings'].append(dict(what=what, strength=lvl, where=f'file offset {F.get(key, (0,))[0]:#x}', seen=script_x._short(seen)))
    tkey = next((k for k in ('env_target', 'target', 'relative') if p.get(k)), 'target')
    if args:
        unicode = raw[20] & 128
        a = script_x.analyze((b'\xff\xfe' if unicode else b'') + args.encode('utf-16le' if unicode else 'latin-1', 'replace'), ft.LNK, base=at - (2 if unicode else 0))
        res['iocs'], res['children'] = a['iocs'], a['children']; res['findings'] += a['findings']
        full = script_x.analyze(f'{target} {args}'.encode('utf-16le'), ft.LNK)          # some signs need the program and its arguments together
        res['findings'] += [dict(f, where=f'file offset {at:#x}') for f in full['findings'] if f['what'] not in {x['what'] for x in res['findings']}]
        res['text'] = f'{target} {(a["text"] or args).strip()}'
    tool = _TOOLS.search(target)
    if tool and tool[1].lower() != 'explorer' and args: say(f'starts {tool[1].lower()} with a command line', 'strong' if tool[1].lower() not in ('cmd', 'rundll32') or len(args) > 100 else 'medium', tkey, f'{target} {args}')
    if len(args) > 260 or re.search(r'\s{50,}', args): say('hides its command behind more text than Windows shows', 'strong', 'args', args)
    if tool and _DOC_ICON.search(p.get('icon', '')) and not re.search(r'cmd|powershell', p.get('icon', ''), re.I): say('shows the icon of a document but starts a program', 'medium', 'icon', p['icon'])
    if p['show'] == 7 and tool: say('starts minimised', 'weak', tkey, 'ShowCommand 7')
    if target.startswith('\\\\') or re.search(r'https?://', target): say('starts something from another computer', 'strong', tkey, target)
    extra = raw[p['end']:]
    if len(extra.strip(b'\0')) > 64:
        res['findings'].append(dict(what=f'has {len(extra)} bytes of other data attached', strength='strong' if len(extra) > 1000 else 'medium', where=f'file offset {p["end"]:#x}', seen=''))
        res['children'].append(dict(name='attached.bin', data=extra, offset=p['end'], note='data after the shortcut'))
    if target: res['findings'].append(dict(what='target', strength='info', where=f'file offset {F[tkey][0]:#x}', seen=script_x._short(f'{target} {args}', 300)))
    if p.get('machine'): res['findings'].append(dict(what='made on the computer named', strength='info', where=f'file offset {F["machine"][0]:#x}', seen=script_x._short(p['machine'])))
    return res
