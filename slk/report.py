"""Markdown + IOC CSV writers (output layer only; slk/pipeline.py produces the dict).

report.md has the four tables the README workflow implies:
  1. files            2. loader API sequence (apihash sites, by VA)
  3. decryption stages (from each family driver)      4. config / IOCs
Every row carries a VA, section+offset or file offset so it can be re-checked.
"""
from __future__ import annotations
import csv, os
from . import container, filetype, rea, yara_gen

IOC_COLS = ['indicator_type', 'indicator_value', 'package', 'source', 'handling', 'note', 'found_in']
AI_NAME = 'ai_explanation.md'      # written by slk/explain.py from report.md + iocs.csv

# found_in: what kind of file a value was read from, strongest lead first. A fact, not a verdict: signed
# hosts get abused, and tampered files mix the vendor's strings with the attacker's.
CONFIG, PAYLOAD, HIDDEN, UNSIGNED, DOC, DATA, TAMPERED, UNCHECKED, SIGNED = FOUND_IN = (
    'decrypted config', 'unpacked payload', 'hidden text in a script or document', 'unsigned file', 'script or document', 'data file',
    'signed file, changed after signing', 'signed file, hash not checked', 'signed file, hash matches')

DOC_FORMATS = {*filetype.SCRIPTS, filetype.OOXML, filetype.OLE, filetype.PDF, filetype.LNK, filetype.RTF}

def md_table(rows: list[dict], cols: list[str]) -> str:
    """Rows as a GitHub-flavoured markdown table; missing cells are empty, '|' in cells is escaped."""
    esc = lambda v: str(v).replace('|', '\\|').replace('\n', ' ')
    out = ['| ' + ' | '.join(cols) + ' |', '|' + '---|' * len(cols)]
    for r in rows: out.append('| ' + ' | '.join(esc(r.get(c, '')) for c in cols) + ' |')
    return '\n'.join(out)

def rel(path: str, res: dict) -> str:
    """path relative to the output folder, with forward slashes on every system."""
    return os.path.relpath(path, res['out_dir']).replace(os.sep, '/')

def label(r: dict) -> str:
    """File name as the tables show it: 'name (<image>:<offset>)' for a file extracted from a disk image."""
    return f'{r["file"]} ({r["origin"]})' if r.get('origin') else r['file']

_type = lambda r: r.get('format') if r.get('type') == 'data' else r.get('type')

def triage_md(recs: list[dict]) -> str:
    rows = [dict(file=label(r), type=_type(r), size=r['size'], sha256=r['sha256'], entropy=r['entropy'],
                 signature=r.get('signature', {}).get('status', '-'), flags='; '.join(r['flags'])) for r in recs]
    return md_table(rows, ['file', 'type', 'size', 'sha256', 'entropy', 'signature', 'flags'])

def ioc_csv(rows: list[dict], path: str) -> None:
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=IOC_COLS); w.writeheader(); [w.writerow(r) for r in rows]

def file_kind(r: dict) -> str:
    """found_in value for an input file record. 'hash matches' means unchanged since signing; who signed it
    and whether Windows would trust the certificate are not checked."""
    st = (r.get('signature') or {}).get('status')
    if st is None: return DOC if r.get('format', filetype.DATA) in DOC_FORMATS else DATA
    return {'unsigned': UNSIGNED, 'valid': SIGNED}.get(st, TAMPERED if st.startswith('hash-mismatch') else UNCHECKED)

# --- report.md sections ---------------------------------------------------------------------
def _sig(r: dict) -> str:
    s = r.get('signature') or {}
    st = s.get('status', '-'); al = s.get('declared_algo') or s.get('algo')
    return f'{st} ({al})' if al and st != 'unsigned' else st

def files_table(res: dict) -> str:
    rows = [dict(file=label(r), type=_type(r), arch=r.get('arch', '-'), size=r['size'], sha256=r['sha256'],
                 entropy=r['entropy'], signature=_sig(r), flags='; '.join(r['flags'])) for r in res['files']]
    for d in res['derived']:
        rows.append(dict(file=rel(d['path'], res) + f' (derived: {d["origin"]})',
                         type='pe-dump' if d.get('mapped') else 'pe-carved', arch=d.get('analysis', {}).get('arch', '-'),
                         size=d.get('size'), sha256=d.get('sha256'), entropy='', signature='-', flags=d.get('error', '')))
    return md_table(rows, ['file', 'type', 'arch', 'size', 'sha256', 'entropy', 'signature', 'flags'])

def _pe_blocks(res: dict):
    """(display name, analysis) of every analysed PE: inputs, then unpacked ones."""
    for a in res['pe_analysis']: yield label(dict(file=a.get('name') or os.path.basename(a['file']), origin=a.get('origin'))), a
    for d in res['derived']:
        if 'analysis' in d: yield rel(d['path'], res), d['analysis']

def entry_points(a: dict, limit: int = 20) -> str:
    """'entry point: VA; exports: name VA, ...': where to start reading (or decompiling) a PE."""
    ep = f'{a["base"] + a["entry_rva"]:x}' if a['entry_rva'] else 'none'
    ex = [f'{s["name"] or "#%d" % s["ordinal"]} {a["base"] + s["rva"]:x}' for s in a['exports']]
    return f'entry point: {ep}; exports: {", ".join(ex[:limit]) or "-"}' + (f' (+{len(ex) - limit} more)' if len(ex) > limit else '')

def api_sequence(res: dict) -> str:
    out = []
    for name, a in _pe_blocks(res):
        hints = '; '.join(a['crypto']['hints']) or '-'
        consts = ', '.join(f'{k} x{v}' for k, v in list(a['crypto']['constants'].items())[:6]) or '-'
        out.append(f'### {name}\ncrypto hints: {hints}  \nconstants: {consts}  \nsites: {len(a["api_sites"])}  \n{entry_points(a)}\n')
        rows = [dict(va=f'{s["va"]:x}', rva=f'{s["rva"]:#x}', seed=f'{s["seed"]:08x}', target=f'{s["target"]:08x}',
                     resolved=' / '.join(f'{al}: {", ".join(r)}' for al, r in s['resolved'].items()) or '?')
                for s in a['api_sites']]
        out.append(md_table(rows, ['va', 'rva', 'seed', 'target', 'resolved']) if rows else '_no seed/cmp sites_')
        out.append('')
    return '\n'.join(out) or '_no PE files_'

def stages_table(res: dict) -> str:
    rows = []
    for f in res['families']:
        for s in f.get('stages', []): rows.append(dict(family=f['family'], container=f['source_file'], **s))
        if f.get('error'): rows.append(dict(family=f['family'], container=f['source_file'], stage='ERROR', cipher=f['error']))
    for r in res['files']:
        for c in r.get('container_guess', []):      # no driver matched: structure guesses (file offsets)
            out = '-'
            if c['kind'] == 'iso9660' and 'iso_extracted' in r:    # the image was opened (slk/iso9660.py)
                out = f'extracted {r["iso_extracted"]} files' + (f' (error: {r["iso_error"]})' if r.get('iso_error') else '')
            rows.append(dict(family='?', container=label(r), stage='structure guess',
                             input=f'{r["size"]} bytes, entropy {r["entropy"]}', cipher=container.summary(c),
                             key_source='-', output=out, location=f'{container.locate(c)} [score {c["score"]:.0f}]'))
    return md_table(rows, ['family', 'container', 'stage', 'input', 'cipher', 'key_source', 'output', 'location']) if rows else '_no family driver matched, no unknown container_'

def port_note(i: dict) -> str:
    """How a port was found, in words that fit a CSV note."""
    return (f'inferred: stored beside {i["host"]}; its users reach {i["net_api"]} in fn {i["net_fn"]:x}' +
            ('; built-in default, other code can replace it' if i['writable'] else ''))

def config_rows(res: dict) -> list[dict]:
    """Config fields + recovered IOCs as uniform rows: kind, value, found_in (see FOUND_IN), source
    (file+offset/RVA), how."""
    rows = []
    kinds = {r['sha256']: file_kind(r) for r in res['files'] if r.get('sha256')}
    levels = {r['sha256']: r['suspicion']['level'] for r in res['files'] if r.get('sha256') and 'suspicion' in r}
    unpacked = {id(d['analysis']) for d in res['derived'] if 'analysis' in d}
    for f in res['families']:
        p = f.get('parsed')
        if not p: continue
        src = rel(f['config']['path'], res) + f' (inner RVA {f["config"]["rva"]:#x})'
        for c in p.get('c2', []):
            if c.get('host'): rows.append(dict(kind='c2', value=f'{c["host"]}:{c["port"]} {c["proto"]}', source=src, how='config', found_in=CONFIG))
        for k in ('service_name', 'display_name', 'description', 'install_dir', 'host_exe', 'dll', 'payload', 'group', 'version'):
            if p.get(k): rows.append(dict(kind=k, value=p[k], source=src, how='config', found_in=CONFIG))
        if p.get('flags'): rows.append(dict(kind='flags', value=' '.join(p['flags']), source=src, how='config', found_in=CONFIG))
    for name, a in _pe_blocks(res):
        where = PAYLOAD if id(a) in unpacked else kinds.get(a['sha256'], UNCHECKED)
        for i in a['iocs']:
            if 'section' in i: loc = f'{i["section"]}+{i["offset"]:#x} (RVA {i["rva"]:#x}, xor {i["key"]:#x})'
            elif i['kind'] == 'port':
                rows.append(dict(kind='port', value=i['value'], source=f'{name} constant at {i["va"]:x} in fn {i["host_fn"]:x}', how=port_note(i), found_in=where)); continue
            elif i['how'] in ('revealed', 'decrypted', 'joined', 'download'): loc = f'.NET code at RVA {i["rva"]:#x}'
            elif 'va' in i: loc = f'stack string in fn {i["va"]:x}'
            else: loc = f'file offset {i["offset"]:#x}'
            rows.append(dict(kind=i['kind'], value=i['value'], source=f'{name} {loc}', how=i['how'], level=levels.get(a['sha256'], ''), found_in=where))
    for d in res.get('docs', []):
        for i in d['iocs']:
            rows.append(dict(kind=i['kind'], value=i['value'], source=f'{label(d)} {i.get("where", "file offset")} {i["offset"]:#x}', how=i['how'],
                             level=d.get('level', ''), found_in=HIDDEN if i['how'] == 'decoded' else DOC if d['format'] in DOC_FORMATS else DATA))
    seen, uniq = set(), []
    for r in rows:
        key = (r['kind'], r['value'], r['source'])
        if key not in seen: seen.add(key); uniq.append(r)
    return uniq

def ioc_rows(res: dict) -> list[dict]:
    """iocs.csv rows: hashes of every input and derived file, config fields, recovered IOCs."""
    pkg, rows = res['case'], []
    def add(t, v, src, note, found_in):
        rows.append(dict(indicator_type=t, indicator_value=v, package=pkg, source=src, handling='TLP:AMBER', note=note, found_in=found_in))
    for r in res['files']:
        if r.get('type') == 'unreadable': continue       # no hashes
        if r.get('listing'): continue                    # made by slk: no such file exists elsewhere
        src = label(r)                                   # extracted files: 'name (<image>:<offset>)'
        kind = file_kind(r)
        add('sha256', r['sha256'], src, r.get('type', ''), kind); add('md5', r['md5'], src, r.get('type', ''), kind)
        if r.get('imphash'): add('imphash', r['imphash'], src, '', kind)
        add('file_name', r['file'], src, '; '.join(r['flags'])[:200], kind)
    for d in res['derived']:
        src = rel(d['path'], res)
        add('sha256', d['sha256'], src, d['origin'], PAYLOAD); add('md5', d['md5'], src, d['origin'], PAYLOAD)
        if d.get('analysis', {}).get('imphash'): add('imphash', d['analysis']['imphash'], src, '', PAYLOAD)
    kind_map = dict(c2='domain', service_name='service_name', display_name='service_name', host_exe='file_name', dll='file_name', payload='file_name', install_dir='file_name')
    for r in config_rows(res):
        k, fi = r['kind'], r['found_in']
        if k == 'c2':
            host, port = r['value'].split(':')[0], r['value'].split(':')[1].split()[0]
            add('ipv4' if host.replace('.', '').isdigit() else 'domain', host, r['source'], 'C2 ' + r['value'], fi)
            add('port', port, r['source'], 'C2 ' + r['value'], fi)
        elif k == 'port': add('port', r['value'], r['source'], r['how'], fi)
        elif k in kind_map: add(kind_map[k], r['value'], r['source'], k, fi)
        elif k in ('url', 'ipv4', 'domain', 'pdb', 'mutex', 'clsid'):
            if k == 'ipv4' and ':' in r['value']:
                add('ipv4', r['value'].split(':')[0], r['source'], r['how'], fi); add('port', r['value'].split(':')[1], r['source'], r['value'], fi)
            else: add(k, r['value'], r['source'], r['how'], fi)
    seen, uniq = set(), []
    for r in rows:
        key = (r['indicator_type'], r['indicator_value'], r['source'])
        if key not in seen: seen.add(key); uniq.append(r)
    return uniq

def behaviour_rows(res: dict) -> list[dict]:
    """What scripts and documents do and what programs are able to do, one row per finding, with its place."""
    found = [(label(d), d['findings']) for d in res.get('docs', [])] + [(label(dict(file=a['name'], origin=a.get('origin'))), a['capability']['findings']) for a in res['pe_analysis'] if 'capability' in a] + \
            [(rel(d['path'], res), d['analysis']['capability']['findings']) for d in res['derived'] if 'capability' in d.get('analysis', {})]
    return [dict(file=n, what=f['what'], strength=f['strength'], where=f['where'], seen=f['seen']) for n, fs in found for f in fs]

def decompiled_table(res: dict) -> str:
    """Section 5 (only with `report --decompile`): one row per decompiled function, code in its own file."""
    rows = [dict(file=name, rva=f'{f["rva"]:#x}', va=f'{f["va"]:x}', apis=', '.join(f['apis']),
                 code=rel(f['path'], res) if 'path' in f else 'ERROR: ' + f['error'])
            for name, a in _pe_blocks(res) for f in a.get('decompiled', [])]
    return md_table(rows, ['file', 'rva', 'va', 'apis', 'code']) if rows else ''

def summary(res: dict) -> str:
    """The findings worth reading first, for the terminal: flagged files, network indicators, names left
    by the author, and everything that failed. Control characters from the sample are removed."""
    out = [f'{res["case"]}: {len(res["files"])} files, {len(res["derived"])} PE files unpacked']
    from . import suspicion
    firsts = {r['file']: r for r in reversed(suspicion.rows(res))}
    for lv in (suspicion.HIGH, suspicion.MEDIUM, suspicion.UNKNOWN, suspicion.LOW, suspicion.NONE):
        here = [r for r in firsts.values() if r['level'] == lv][::-1]
        if here: out += ['', f'Suspicion: {lv}'] + [f'  {r["file"]}' + (f': {r["reason"]} ({r["where"]})' if r['reason'] != '-' else '') for r in here[:20]] + ([f'  and {len(here) - 20} more'] if len(here) > 20 else [])
    flagged = [f'  {label(r)}: {"; ".join(r["flags"])}' for r in res['files'] if r['flags']]
    if flagged: out += ['', 'Flagged files'] + flagged
    rows = config_rows(res)
    c2 = {r['value'].split(':')[0] for r in rows if r['kind'] == 'c2'}
    for title, kinds in (('Network', ('c2', 'url', 'ipv4', 'port', 'domain')), ('Names', ('service_name', 'install_dir', 'pdb', 'mutex'))):
        got: dict[tuple, str] = {}
        for r in sorted((r for r in rows if r['kind'] in kinds), key=lambda r: (kinds.index(r['kind']), FOUND_IN.index(r['found_in']))):
            if not (r['kind'] == 'domain' and r['value'] in c2): got.setdefault((r['kind'], r['value']), f'{r["found_in"]}: {r["source"]}' + (f'; {r["how"]}' if r['kind'] == 'port' else ''))
        if got: out += ['', title] + [f'  {k:<12} {v}   [{s}]' for (k, v), s in got.items()]
    bad = [f'  {f["source_file"]}: {f["error"]}' for f in res['families'] if f.get('error')]
    bad += [f'  {os.path.basename(d["path"])}: {d["error"]}' for d in res['derived'] if d.get('error')]
    bad += [f'  {label(r)}: {f}' for r in res['files'] for f in r['flags'] if f.startswith(('UNREADABLE', 'ANALYSIS FAILED', 'NOT OPENED'))]
    bad += [f'  {label(d)}: {f["what"]}' for d in res.get('docs', []) for f in d['findings'] if not f['strength']]
    bad += [f'  {label(r)}: {r["iso_error"]}' for r in res['files'] if r.get('iso_error')]
    bad += [f'  {n}: {a["emu_strings_error"]}' for n, a in _pe_blocks(res) if a.get('emu_strings_error')]
    bad += [f'  {n}: {a["port_error"]}' for n, a in _pe_blocks(res) if a.get('port_error')]
    bad += [f'  decompile {n} RVA {f["rva"]:#x}: {f["error"]}' for n, a in _pe_blocks(res) for f in a.get('decompiled', []) if 'error' in f]
    if bad: out += ['', 'Incomplete'] + bad
    return '\n'.join(rea.clean(l) for l in out)

def report_md(res: dict) -> str:
    from . import suspicion
    dec = decompiled_table(res)
    return '\n'.join([
        f'# sideload-kit report: {res["case"]}', '', f'case dir: `{res["case_dir"]}`  \noutput: `{res["out_dir"]}`', '',
        '## How suspicious', '', md_table(suspicion.rows(res), ['file', 'level', 'reason', 'strength', 'where']), '',
        "'nothing found' does not mean safe: slk runs nothing and knows only the signs it looks for. 'not judged' means that part of the file could not be examined.", '',
        '## 1. Files', '', files_table(res), '',
        '## 2. Loader API sequence (apihash seed/cmp sites)', '', api_sequence(res),
        '## 3. Decryption stages', '', stages_table(res), '',
        '## 4. Config / IOCs', '', md_table(config_rows(res), ['kind', 'value', 'found_in', 'source', 'how']) or '_none_', ''] +
        (['## Behaviour', '', md_table(beh, ['file', 'what', 'strength', 'where', 'seen']), ''] if (beh := behaviour_rows(res)) else []) +
        (['## 5. Decompiled loader functions (Ghidra pseudocode)', '', dec, ''] if dec else []))

def write_report(res: dict, out_dir: str) -> tuple[str, str]:
    """Write report.md, iocs.csv and rules.yar (YARA draft, see slk/yara_gen.py) into out_dir;
    returns the (report.md, iocs.csv) paths."""
    os.makedirs(out_dir, exist_ok=True)
    old = os.path.join(out_dir, AI_NAME)                 # explains the previous report, not this one
    if os.path.isfile(old): os.remove(old)
    md, cs = os.path.join(out_dir, 'report.md'), os.path.join(out_dir, 'iocs.csv')
    open(md, 'w', encoding='utf-8').write(report_md(res)); ioc_csv(ioc_rows(res), cs)
    yara_gen.write_rules(res, out_dir)
    return md, cs
