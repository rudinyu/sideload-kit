"""Module 8: how suspicious each file is, with every reason and its place.

assess(res) gives each input and unpacked file suspicion = {level, reasons: [{what, strength, where}]}. The level follows from the reasons by a fixed rule:
    high           one decisive reason, or two strong ones, or a strong one with two medium ones
    medium         one strong reason, or two medium ones
    low            one medium reason, or three weak ones
    nothing found  less than that. It does not mean the file is safe.
    not judged     less than that, and part of the file could not be examined
"""
from __future__ import annotations
from .report import SIGNED, file_kind, label, rel

HIGH, MEDIUM, LOW, NONE, UNKNOWN = LEVELS = ('high', 'medium', 'low', 'nothing found', 'not judged')
DECISIVE, STRONG, MID, WEAK = ORDER = ('decisive', 'strong', 'medium', 'weak')
MIN_SITES = 4                     # API-hash sites that cannot be chance
# no ordinary file does these
_DECISIVE = {'hides an address and runs or downloads programs', 'opening the document starts a macro that runs or downloads programs', 'hides its command behind more text than Windows shows', 'runs hidden, encoded PowerShell', 'has a field that runs a command (DDE)',
             'builds a hidden file in the browser (HTML smuggling)', 'deletes backup copies', 'starts a program', 'has a hidden Excel 4.0 macro sheet', 'starts its object as soon as it is opened'}
_UNSEEN = ('UNREADABLE', 'ANALYSIS FAILED', 'NOT OPENED', 'PACKED', 'encrypted/compressed container')
_TRICK = ('double extension', 'reverse the text', 'long gap')
_FLAGS = (                        # start of a triage flag, strength, place
    ('SIGNED BUT TAMPERED', STRONG, 'signature'), ('filler export names', DECISIVE, 'exports'), ('starts with x64 code', STRONG, ''), ('trampoline host', WEAK, 'imports'), ('export module name', WEAK, 'exports'),
    ('encrypted/compressed container', MID, ''), ('PACKED', MID, 'entry'), ('unsigned DLL carrying version info', WEAK, 'signature'))

def level(reasons: list[dict], unseen: bool = False) -> str:
    """The rule at the top of this file."""
    d, s, m, w = (sum(r['strength'] == x for r in reasons) for x in ORDER)
    return HIGH if d or s > 1 or s and m > 1 else MEDIUM if s or m > 1 else UNKNOWN if unseen else LOW if m or w > 2 else NONE

def _findings(fs: list[dict], signed: bool) -> list[dict]:
    """Reasons from behaviour and capability findings. What a signed program is able to do says little: many genuine ones can do the same."""
    return [dict(what=f['what'] + (f': {f["seen"]}' if f['seen'] else ''), strength=WEAK if signed else DECISIVE if f['what'] in _DECISIVE else f['strength'], where=f['where'])
            for f in fs if f['strength'] in ORDER]

def _program(a: dict, signed: bool) -> list[dict]:
    """Reasons from the static pass over one program."""
    out, sites = [], [s for s in a['api_sites'] if s['resolved']]
    if sites: out.append(dict(what=f'finds {len(sites)} Windows functions by hash instead of by name', strength=DECISIVE if len(sites) >= MIN_SITES else MID, where=f'first at RVA {sites[0]["rva"]:#x}'))
    hidden = [i for i in a['iocs'] if i['how'] == 'stack' and i['kind'] in ('url', 'domain', 'ipv4') or i['how'] in ('xor', 'revealed', 'decrypted') and i['kind'] == 'url']
    if hidden and not signed: out.append(dict(what=f'hides an address from plain reading: {hidden[0]["value"]}', strength=STRONG, where=f'RVA {hidden[0]["rva"]:#x}'))
    return out + _findings((a.get('capability') or {}).get('findings', []), signed)

def _done(reasons: list[dict], unseen: bool = False) -> dict:
    return dict(level=level(reasons, unseen), reasons=sorted(reasons, key=lambda r: ORDER.index(r['strength'])))

def assess(res: dict) -> None:
    """Set 'suspicion' on every record of res['files'] and res['derived']."""
    docs = {(d['file'], d.get('origin')): d for d in res.get('docs', [])}
    pes = {a['sha256']: a for a in res['pe_analysis']}
    for d in res['derived']:
        d['suspicion'] = _done([dict(what='program taken out of an encrypted container', strength=DECISIVE, where=d['origin'])] + (_program(d['analysis'], False) if 'analysis' in d else []))
    opened = {f['source_file']: f for f in res['families'] if not f.get('error')}
    by_hash: dict[str, dict] = {}
    for r in reversed(res['files']):                          # what is inside comes after its container in the list
        at, signed, why = r.get('at', {}), file_kind(r) == SIGNED, []
        for f in r['flags']:
            if f.startswith('MISLEADING NAME: '): why.append(dict(what=f[17:], strength=DECISIVE if any(t in f for t in _TRICK) else STRONG, where='file name')); continue
            hit = next(((s, p) for t, s, p in _FLAGS if f.startswith(t)), None)
            if hit and not (signed and hit[0] == MID): why.append(dict(what='changed after it was signed' if f == 'SIGNED BUT TAMPERED' else f.split(';')[0], strength=hit[0], where=at.get(hit[1]) or 'file offset 0x0'))
        if label(r) in opened: why.append(dict(what=f'encrypted container that slk unpacked ({opened[label(r)]["family"]})', strength=DECISIVE, where='file offset 0x0'))
        if d := docs.get((r['file'], r.get('origin'))): why += _findings(d['findings'], False)
        a = pes.get(r['sha256'])
        if a: why += _program(a, signed)
        kids = [c for h in dict.fromkeys(r.get('contains', [])) if (c := by_hash.get(h)) and c['suspicion']['level'] in (HIGH, MEDIUM)]; sure = [c for c in kids if any(w['strength'] in (DECISIVE, STRONG) for w in c['suspicion']['reasons'])]
        for c in kids:                     # several files with only medium reasons count once: ordinary installers hold many of those
            why.append(dict(what=f'holds {c["file"]}, rated {c["suspicion"]["level"]}', strength=DECISIVE if c['suspicion']['level'] == HIGH else STRONG if c in sure or not sure and c is kids[0] else WEAK, where=f'offset {c["origin"].rsplit(":", 1)[-1]}'))
        unseen = r.get('type') == 'pe-unparseable' or any(f.startswith(_UNSEEN) for f in r['flags']) and label(r) not in opened or bool(d and any(f['what'].startswith('NOT OPENED') for f in d['findings'])) or bool(r.get('iso_error'))
        r['suspicion'] = _done(why, unseen)
        if d: d['level'] = r['suspicion']['level']
        by_hash[r['sha256']] = r
    bad = {r['file'].rsplit('/', 1)[-1].lower(): r for r in res['files'] if r['suspicion']['level'] == HIGH}
    for r in res['files']:                                    # a genuine program used to start the attacker's DLL
        for dll in dict.fromkeys(i.split('!')[0] for i in r.get('non_system_imports', [])):
            if (b := bad.get(dll.lower())) and b is not r:
                u = any(f.startswith(_UNSEEN) for f in r['flags']); r['suspicion'] = _done(r['suspicion']['reasons'] + [dict(what=f'loads {dll}, which is here and rated high', strength=STRONG, where=r.get('at', {}).get('imports') or 'import table')], u)

def rows(res: dict, most: int = 8) -> list[dict]:
    """Table rows {file, level, reason, strength, where}: the strongest reasons per file, files with the highest level first."""
    every = [(label(r), r.get('suspicion')) for r in res['files']] + [(rel(d['path'], res), d.get('suspicion')) for d in res['derived']]
    out = []
    for n, s in sorted((x for x in every if x[1]), key=lambda x: (HIGH, MEDIUM, UNKNOWN, LOW, NONE).index(x[1]['level'])):
        rs = s['reasons']
        out += [dict(file=n, level=s['level'], reason=r['what'], strength=r['strength'], where=r['where']) for r in rs[:most]] or [dict(file=n, level=s['level'], reason='-', strength='-', where='-')]
        if len(rs) > most: out.append(dict(file=n, level=s['level'], reason=f'{len(rs) - most} more, see Behaviour', strength='-', where='-'))
    return out
