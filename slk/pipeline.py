"""Module 8: case pipeline — runs M1..M7 and the family drivers over one case directory.

run_case(case_dir, out_dir) -> dict is the only entry point; slk/report.py turns the dict into
report.md + iocs.csv. Nothing here executes a sample: the family drivers only emulate their
decrypt routines under slk.emu (unhandled API stops), and every finding carries a VA/RVA, a
section+offset or a file offset so it can be re-checked by hand.

Conventions in the result dict:
  * 'va'  = ImageBase + RVA as the image declares it (hex strings in the report)
  * 'section'+'offset' = offset inside that section's data (strings)
  * 'offset' alone = file offset (carved PEs, plain strings, IOCs)
"""
from __future__ import annotations
import os, re, hashlib
from .pe_load import PEImage
from . import archive, capability, chm, suspicion, filetype, lnk, msi, office, onenote, pdf, script_x, winsafe, triage, apihash, crypto_id, strings_x, carve, container, iso9660, rea, families, ports, disasm, upx, vdisk, volumes, bundle


MAX_DEPTH, MAX_FILES = 4, 500        # containers inside containers; files in one case
READERS = {filetype.LNK: lnk.analyze, filetype.ZIP: archive.analyze, filetype.OLE: office.analyze_ole, filetype.OOXML: office.analyze_ooxml, filetype.RTF: office.analyze_rtf, filetype.PDF: pdf.analyze,
           filetype.SEVENZIP: archive.analyze_7z, filetype.CAB: archive.analyze_cab, filetype.RAR: archive.analyze_rar, filetype.MSI: msi.analyze, filetype.ONENOTE: onenote.analyze, filetype.CHM: chm.analyze, **dict.fromkeys((filetype.VHD, filetype.VHDX, filetype.DISK), vdisk.analyze), filetype.JAR: archive.analyze, filetype.APK: archive.analyze,
           filetype.TAR: archive.analyze_tar, **dict.fromkeys((filetype.GZIP, filetype.XZ, filetype.BZIP2), archive.analyze_single)}

# --- IOC patterns -------------------------------------------------------------------------
_TLDS = 'com|net|org|info|biz|io|cc|co|me|top|xyz|buzz|bond|site|online|club|vip|shop|live|cn|tw|hk|ru|kr|jp|us|uk|de|pw|tk|ml|ga|cf|gq|icu|cyou|sbs|lol|fun'
IOC_RES = {
    'url':    re.compile(r'\b(?:https?|wss?|ftp)://[A-Za-z0-9.\-_:/?#\[\]@!$&()*+,;=%~]+'),
    'ipv4':   re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b'),
    'domain': re.compile(r'\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' + _TLDS + r')\b', re.I),
    'pdb':    re.compile(r'[A-Za-z]:\\[^\x00-\x1f"<>|*?]{1,200}?\.pdb', re.I),
    'mutex':  re.compile(r'\b(?:Global|Local)\\[A-Za-z0-9_\-{}.]{4,}'),
    'clsid':  re.compile(r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'),
}
_PRINT = re.compile(rb'[\x20-\x7e]{6,}')
_WIDE = re.compile(rb'(?:[\x20-\x7e]\x00){6,}')
_BORING_IP = ('0.0.0.0', '127.0.0.1', '255.255.255.255')

def iocs_in(text: str) -> list[tuple[str, str]]:
    """All (kind, value) IOC matches inside one recovered string. A url's host is not also
    reported as a domain/ipv4; placeholder IPs and version-like dotted numbers are dropped."""
    out, seen = [], set()
    for kind in ('url', 'pdb', 'mutex', 'clsid', 'ipv4', 'domain'):
        for m in IOC_RES[kind].finditer(text):
            v = m.group()
            if kind == 'ipv4':
                ip = v.split(':')[0]
                octs = [int(x) for x in ip.split('.')]
                # OID / version-like dotted numbers (2.5.4.3, 6.0.0.0) are not addresses
                if ip in _BORING_IP or octs[0] == 0 or ip.count('.') != 3 or max(octs) < 32 or ip.endswith('.0'): continue
            if kind == 'domain' and any(v.lower() in u.lower() for u in seen): continue
            if v in seen: continue
            seen.add(v); out.append((kind, v))
    return out

# --- per-file analysis ----------------------------------------------------------------------
def _hashes(raw: bytes) -> dict:
    return dict(sha256=hashlib.sha256(raw).hexdigest(), md5=hashlib.md5(raw).hexdigest())

def _c2_ports(pe: PEImage, iocs: list[dict]) -> list[dict]:
    """IOC records for ports stored beside hosts that were found as stack strings (slk/ports.py)."""
    hosts = {i['va']: i['value'] for i in iocs if i['how'] == 'stack' and (i['kind'] == 'domain' or i['kind'] == 'ipv4' and ':' not in i['value'])}
    ins, out = disasm.text_instructions(pe) if hosts else None, []
    for fn, host in hosts.items():
        p = ports.find_port(pe, fn, ins)
        if p: out.append(dict(kind='port', value=str(p['port']), va=p['va'], rva=p['va'] - pe.base, how='code', host=host,
                              host_fn=fn, net_fn=p['net_fn'], net_api=p['net_api'], writable=p['writable']))
    return out

def analyze_pe(path: str, mapped: bool = False, base: int | None = None, emu_strings: bool = False,
               names: set | None = None, origin: str | None = None) -> dict:
    """Static pass over one PE (input, carved or dumped): apihash seed/cmp sites (fnv1a_lower, plus
    ror13 when the rotation stats suggest it), crypto fingerprint, XOR-recovered strings from
    .rdata/.data (section+offset) and plain strings (file offset), each scanned for IOCs.
    emu_strings=True adds per-function emulated stack strings (slow). origin ('<image>:<offset>') tags a
    file that was extracted from a disk image."""
    pe = PEImage(path, mapped=mapped, base=base)
    names = names or apihash.load_names()
    rec = dict(file=path, mapped=mapped, base=pe.base, arch='x64' if pe.is64 else 'x86', imphash=pe.imphash(),
               **_hashes(pe.raw))
    if origin: rec['origin'] = origin
    rec['entry_rva'] = pe.pe.OPTIONAL_HEADER.AddressOfEntryPoint
    rec['exports'] = (pe.exports() or {}).get('symbols', [])
    rec['crypto'] = cry = crypto_id.fingerprint(pe)
    algos = ['fnv1a_lower'] + (['ror13'] if any('ror13' in h for h in cry['hints']) else [])
    sites = []
    for st in apihash.scan_seed_cmp_sites(pe):
        va, seed, tgt = st['cmp_va'], st['seed'], st['target']
        hits = {}
        for al in algos:
            r = apihash.resolve(tgt, names, al, seed)
            if r: hits[al] = r
        sites.append(dict(va=va, rva=va - pe.base, seed=seed, target=tgt, resolved=hits, mov_va=st['mov_va'],
                          mov_bytes=st['mov_bytes'].hex(), cmp_bytes=st['cmp_bytes'].hex()))   # bytes for yara_gen
    rec['api_sites'] = sorted(sites, key=lambda s: s['va'])
    try: rec['capability'] = capability.analyze(pe, {n: s['rva'] for s in rec['api_sites'] for ns in s['resolved'].values() for n in ns})
    except Exception as ex: rec['capability_error'] = f'capabilities not judged: {type(ex).__name__}: {ex}'     # keep everything else
    cap = rec.get('capability', {}); carried, hid = cap.pop('children', []), cap.pop('iocs', [])
    if carried: rec['carried'] = carried                           # bytes: the caller takes them out
    strs = []
    for sec in ('.rdata', '.data'):
        s = pe.section(sec)
        if not s: continue
        data = pe.read(s.VirtualAddress, s.Misc_VirtualSize)
        for off, key, txt in strings_x.xor_bruteforce(data):
            strs.append(dict(kind='xor', section=sec, offset=off, rva=s.VirtualAddress + off, key=key, text=txt.decode()))
    raw = pe.raw
    cva, csz = pe.security_dir()                       # skip the certificate table: CA/CRL URLs are not IOCs
    in_cert = lambda o: bool(csz) and cva <= o < cva + csz
    for m in _PRINT.finditer(raw):
        if not in_cert(m.start()): strs.append(dict(kind='plain', offset=m.start(), text=m.group().decode()))
    for m in _WIDE.finditer(raw):
        if not in_cert(m.start()): strs.append(dict(kind='wide', offset=m.start(), text=m.group().decode('utf-16le')))
    if emu_strings:
        try:
            for va, sb in strings_x.emulated_stack_strings(pe):
                strs.append(dict(kind='stack', va=va, rva=va - pe.base, text=sb.decode(errors='replace')))
        except Exception as ex:  # keep the report even if one image trips the emulator
            rec['emu_strings_error'] = str(ex)
    rec['strings'] = strs
    rec['iocs'] = [dict(kind=k, value=v, **{x: s[x] for x in ('section', 'offset', 'rva', 'va', 'key') if x in s},
                        how=s['kind']) for s in strs for k, v in iocs_in(s['text'])]
    rec['iocs'] += hid
    try: rec['iocs'] += _c2_ports(pe, rec['iocs'])
    except Exception as ex: rec['port_error'] = f'port search failed: {type(ex).__name__}: {ex}'     # keep everything else
    return rec

def case_files(paths: list[str]) -> list[str]:
    """Input files for a case: files as given, folders expanded one level. Raises ValueError when there
    is nothing to analyse or two inputs share a name (their outputs and report rows would mix)."""
    files = []
    for p in paths:
        if os.path.isdir(p): files += triage.list_files(p)
        elif os.path.isfile(p): files.append(p)
        else: raise ValueError(f'no such file or folder: {p}')
    if not files: raise ValueError('no files to analyse in ' + ', '.join(paths))
    names = [os.path.basename(f) for f in files]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup: raise ValueError('several inputs are named ' + ', '.join(dup))
    return files

def case_name(paths: list[str]) -> str:
    """Folder name, or the first file's name without its extension."""
    p = os.path.abspath(paths[0])
    return os.path.basename(p) if os.path.isdir(p) else os.path.splitext(os.path.basename(p))[0]

def run_case(case_dir: str | list[str], out_dir: str, emu_strings: bool = False, progress=lambda name: None) -> dict:
    """Analyse every file in case_dir (a folder, a file, or a list of them): triage -> (per PE) apihash/crypto/strings -> (per container with a
    matching family driver) driver.analyze into out_dir/<family>/ -> the same static pass over every
    carved or dumped PE. An ISO 9660 image (.img/.iso, 'CD001' at 0x8001) is extracted to
    out_dir/iso_<image-stem>/iso/ and its files go through the same chain as inputs, tagged with
    origin '<image>:<offset>' (file offset inside the image). Returns one JSON-friendly dict; see
    write_report for the files it becomes."""
    os.makedirs(out_dir, exist_ok=True)
    names = apihash.load_names()
    paths = [case_dir] if isinstance(case_dir, str) else list(case_dir)
    res = dict(case=case_name(paths), case_dir=', '.join(paths), out_dir=out_dir,
               files=[], pe_analysis=[], docs=[], families=[], derived=[])
    todo = []
    for path in case_files(paths):
        r = triage.triage_file(path); r['path'] = path; todo.append((r, path))
    _mark_sets(todo)
    for r, path in todo:
        progress(r['file']); _take(res, r, path, out_dir, emu_strings, names, progress, 0)
    suspicion.assess(res)
    return res

def _mark_sets(files: list[tuple[dict, str]]) -> None:
    """Find archives split over several of these files ([(record, path)]). The leading record gets 'set', the others 'part_of'."""
    heads = []
    for r, p in files:
        try:
            with open(p, 'rb') as f: head = f.read(64)
        except OSError: head = b''                          # said when the file is analysed
        heads.append((r['file'], r.get('format') or '', head))
    for g in volumes.groups(heads):
        lead = files[g['lead']][0]; lead['set'] = dict(g, parts=[(files[i][0]['file'], files[i][1]) for i in g['parts']])
        lead['flags'].append(f'first of {len(g["parts"])} files that belong together (split archive)' if g['kind'] != 'zip' else f'last of {len(g["parts"])} files that belong together (split archive)')
        for i in g['parts']:
            if i != g['lead']: files[i][0]['part_of'] = lead['file']; files[i][0]['flags'].append(f'part of a split archive; read together with {lead["file"]}')

def _take(res: dict, r: dict, path: str, out: str, emu_strings: bool, names: set, progress, depth: int) -> None:
    """Record one file, analyse it, then do the same for every file it holds (at most MAX_DEPTH containers deep)."""
    res['files'].append(r)
    try:
        if r.get('part_of'): return
        if r.get('set'): inside = _analyze_doc(res, r, path, out)
        elif r.get('format') == filetype.ISO: inside = _extract_iso(res, r, path, out)
        else: inside = _analyze_file(res, r, path, out, emu_strings, names) or []
        if inside: r['contains'] = [er['sha256'] for er, _, _ in inside]
        _mark_sets([(er, epath) for er, epath, _ in inside])
        for er, epath, eout in inside:
            if depth >= MAX_DEPTH or len(res['files']) >= MAX_FILES:
                r['flags'].append('NOT OPENED: too many files or containers inside each other; some files were not analysed'); break
            progress(f'{r["file"]}: {er["file"]}')
            _take(res, er, epath, eout, emu_strings, names, progress, depth + 1)
    except OSError as ex:                 # a sample can vanish between two reads: antivirus
        r['flags'].append(f'ANALYSIS FAILED: {ex.strerror or ex}; antivirus may have blocked or removed a file')

def _inside_dir(res: dict, r: dict, out: str, prefix: str) -> str:
    """Folder for the files found inside r: out/<prefix><name>, plus part of its hash when another container of this case has that name."""
    d = os.path.join(out, iso9660.safe_name(prefix + os.path.splitext(r['file'].rsplit('/', 1)[-1])[0]))
    if any(x.get('inside_dir') == d for x in res['files'] if x is not r): d += '_' + r['sha256'][:8]
    r['inside_dir'] = d
    return d

def _save_children(res: dict, r: dict, children: list[dict], out: str) -> list[tuple[dict, str, str]]:
    """Write what a document or archive holds ([{name, data, offset, note}], with listing=True for a text that slk made itself) to out/in_<name>/files/ and triage each. Same return value as _extract_iso."""
    if not children: return []
    d = _inside_dir(res, r, out, 'in_'); os.makedirs(os.path.join(d, 'files'), exist_ok=True)
    got, taken = [], set()
    for c in children:
        name = iso9660.safe_name(c['name'].replace('\\', '/').rsplit('/', 1)[-1])[-120:]; disk, k = winsafe.disk_name(name), 2
        while disk.lower() in taken: disk = winsafe.disk_name(f'{k}_{name}'); k += 1
        taken.add(disk.lower()); p = os.path.join(d, 'files', disk)
        with open(p, 'wb') as f: f.write(c['data'])
        er = triage.triage_file(p, c['name'].rsplit('/', 1)[-1])
        er.update(file=c['name'], origin=f'{c.get("volume") or r["file"]}:{c["offset"]:#x}', path=p, extracted_path=p, note=c.get('note', ''), **(dict(listing=True) if c.get('listing') else {}))
        got.append((er, p, d))
    return got

def _extract_iso(res: dict, r: dict, path: str, out_dir: str) -> list[tuple[dict, str, str]]:
    """Extract an ISO 9660 input into out_dir/iso_<stem>/ and triage every file inside it. The image's
    own record keeps its 'structure guess' (container_guess) plus iso_files / iso_extracted (count);
    a broken image gets iso_error and extracts nothing. Returns (triage rec, path, driver out dir)
    per extracted file, each rec carrying origin='<image>:<offset>' and image_offset."""
    raw = open(path, 'rb').read()
    r['container_guess'] = container.guess(raw)[:3]
    iso_out = _inside_dir(res, r, out_dir, 'iso_')
    try: files = iso9660.extract(raw, iso_out)
    except Exception as ex:
        r['iso_error'] = str(ex); r['iso_extracted'] = 0
        return []
    r['iso_files'] = [dict(path=f['path'], size=f['size'], offset=f['offset'], sha256=f['sha256']) for f in files]
    r['iso_extracted'] = len(files)
    out = []
    for f in files:
        er = triage.triage_file(f['out_path'], os.path.basename(f['path']))
        er['file'] = f['path']
        er['origin'] = f'{r["file"]}:{f["offset"]:#x}'
        er['image_offset'] = f['offset']
        er['path'] = er['extracted_path'] = f['out_path']
        out.append((er, f['out_path'], iso_out))
    return out

def _analyze_doc(res: dict, r: dict, path: str, out: str) -> list[tuple[dict, str, str]]:
    """Scripts and documents: indicators and behaviour into res['docs'], a readable version of hidden text into out/decoded/.
    Returns the files found inside, like _extract_iso."""
    if s := r.pop('set', None): a = volumes.analyze(s['kind'], s['name'].rsplit('/', 1)[-1], [(n.rsplit('/', 1)[-1], open(p, 'rb').read()) for n, p in s['parts']], s['missing'])
    else:
        with open(path, 'rb') as f: raw = f.read()
        a = READERS[r['format']](raw) if r['format'] in READERS else script_x.analyze(raw, r['format'])
    doc = dict(file=r['file'], origin=r.get('origin'), sha256=r['sha256'], format='split archive' if s else r['format'], iocs=a['iocs'], findings=a['findings'])
    if a['text']: doc['decoded'] = _decoded(res, r, a['text'])
    res['docs'].append(doc)
    return _save_children(res, r, a['children'], out)

def _decoded(res: dict, r: dict, text: str) -> str:
    """Write a readable version of what r hides to out/decoded/ and return the path."""
    d = os.path.join(res['out_dir'], 'decoded'); os.makedirs(d, exist_ok=True); p = os.path.join(d, f'{iso9660.safe_name(r["file"].rsplit("/", 1)[-1])}_{r["sha256"][:8]}.txt')
    with open(p, 'w', encoding='utf-8', errors='replace') as f: f.write(text)
    return p

def _unpack(path: str) -> tuple[list[dict], str]:
    """([the original of a UPX-packed program] or [], why it could not be restored or ''). For _save_children; the offset is that of the packed block."""
    pe = PEImage(path); ss = pe.pe.sections
    if len(ss) < 2: return [], ''
    second = ss[1].PointerToRawData; at = upx.header(pe.raw, second)
    if at is None: return [], ''
    try: data, bad = upx.unpack(pe.raw, pe.img, second, max(s.PointerToRawData + s.SizeOfRawData for s in ss if s.SizeOfRawData))
    except ValueError as ex: return [], f'unpacking failed: {ex}'
    return [dict(name='unpacked_' + os.path.basename(path), data=data, offset=at + 32, note='restored from UPX' + (f'; not restored: {", ".join(bad)}' if bad else ''))], ''

def _analyze_file(res: dict, r: dict, path: str, drv_out: str, emu_strings: bool, names: set) -> list | None:
    """The per-file chain for one triaged record: PE -> analyze_pe; script or document -> _analyze_doc; data -> family driver (output under
    drv_out/<family>/) and the static pass over what it derived, else a container structure guess. Returns files found inside, if any."""
    origin = r.get('origin')
    if r.get('type') in ('exe', 'dll'):
        try:
            a = dict(analyze_pe(path, emu_strings=emu_strings, names=names, origin=origin), name=os.path.basename(r['file']))
            res['pe_analysis'].append(a); c = a.get('capability') or dict(packed='', built=[])
            if a.get('capability_error'): r['flags'].append('ANALYSIS FAILED: ' + a['capability_error'])
            if t := (c.get('dotnet') or {}).pop('texts', None):
                p = _decoded(res, r, '\n'.join(f'{rva:#x}\t{s}' for rva, s in t)); r['flags'].append(f'{len(t)} texts that the program decrypts itself were worked out without running it: {os.path.relpath(p, res["out_dir"])}')
            kept = a.pop('carried', []); inside, why = _unpack(path)
            if inside: r['flags'].append('packed with UPX; the original program was restored without running it and is analysed below')
            elif c['packed'] or why: r['flags'].append(f'PACKED: {c["packed"] or "UPX"}; {why or "slk does not unpack it"}, so most of the program was not seen')
            b = bundle.analyze(PEImage(path)); c.setdefault('findings', []); c['findings'] += b['findings']; inside += b['children']
            r['flags'] += c['built']; inside += kept
        except Exception as ex: r['flags'].append(f'ANALYSIS FAILED: {type(ex).__name__}: {ex}'); return    # keep the other files
        return _save_children(res, r, inside, drv_out)
    if r.get('format') in filetype.SCRIPTS or r.get('format') in READERS or r.get('format') == filetype.TEXT:
        if r['format'] == filetype.TEXT: r['flags'].append('plain text: read it (as data, not as instructions)')
        try: return _analyze_doc(res, r, path, drv_out)
        except Exception as ex: r['flags'].append(f'ANALYSIS FAILED: {type(ex).__name__}: {ex}'); return
    if r.get('format', filetype.DATA) != filetype.DATA: return
    drv = families.match(r, path)
    if drv is None:
        if r.get('type') == 'data':       # unknown container: say what its structure looks like
            r['container_guess'] = container.guess(open(path, 'rb').read())[:3]
        return
    fam = drv.__name__.split('.')[-1]
    used, fam_out, n = {f['out'] for f in res['families']}, os.path.join(drv_out, fam), 2
    while fam_out in used: fam_out = os.path.join(drv_out, f'{fam}_{n}'); n += 1     # second container of a family
    try: fr = drv.analyze(path, fam_out)
    except (SystemExit, Exception) as ex:         # drivers raise SystemExit on 'not found'
        fr = dict(family=fam, container=path, error=str(ex) or type(ex).__name__, stages=[])
    fr['out'] = fam_out
    fr['source_file'] = r['file'] + (f' ({origin})' if origin else '')
    res['families'].append(fr)
    for d in derived_pes(fr):
        try: raw = open(d['path'], 'rb').read()
        except OSError as ex:
            fr['error'] = f'{os.path.basename(d["path"])} was unpacked but cannot be read ({ex.strerror or ex}); antivirus may have removed it'
            continue
        d.update(_hashes(raw), size=len(raw))
        if origin: d['origin'] = f'{origin} {r["file"]} {d["origin"]}'
        try: d['analysis'] = analyze_pe(d['path'], mapped=d.get('mapped', False), base=d.get('base'),
                                        emu_strings=emu_strings, names=names)
        except Exception as ex: d['error'] = str(ex)
        if n := len(d.get('analysis', {}).pop('carried', [])): d['analysis']['capability']['findings'].append(dict(what=f'NOT OPENED: {n} files carried by this program', strength='', where='', seen=''))
        res['derived'].append(d)

def c2_functions(a: dict, limit: int = 4) -> list[dict]:
    """Functions that build a C2 host on their stack, and the ones that connect with its port:
    [{va, rva, apis}] for the decompiler ('apis' says why the function was chosen)."""
    why: dict[int, str] = {}
    for i in a['iocs']:
        if i['kind'] == 'port': why[i['net_fn']] = f'calls {i["net_api"]}'
        elif i['how'] == 'stack' and i['kind'] in ('ipv4', 'domain', 'url'): why[i['va']] = f'builds {i["value"]}'
    return [dict(va=va, rva=va - a['base'], apis=[w]) for va, w in list(why.items())[:limit]]

def decompile_case(res: dict, limit: int = 5) -> None:
    """Optional last step: for every analysed PE with resolved API-hash sites, decompile its `limit`
    busiest loader functions in the REA sandbox (slk/rea.py), plus those handling a C2 host. Adds 'decompiled' [{va, rva, apis, code,
    path} | {.., error}] to each analysis and writes the code to out_dir/decompiled/. A sandbox failure
    is recorded per PE; the rest of the report is unaffected."""
    outd = os.path.join(res['out_dir'], 'decompiled')
    for a in res['pe_analysis'] + [d['analysis'] for d in res['derived'] if 'analysis' in d]:
        c2 = c2_functions(a)
        if not c2 and not any(s['resolved'] for s in a['api_sites']): continue
        pe = PEImage(a['file'], mapped=a['mapped'], base=a['base'] if a['mapped'] else None)
        fns = rea.api_functions(pe, a['api_sites'], limit)
        fns += [f for f in c2 if f['rva'] not in {x['rva'] for x in fns}]
        try: got = {g['rva']: g for g in rea.decompile(pe, [f['va'] for f in fns])}
        except rea.SandboxError as ex: got = {f['rva']: dict(error=str(ex)) for f in fns}
        a['decompiled'] = [dict(got[f['rva']], **f) for f in fns]
        for f in a['decompiled']:
            if 'code' not in f: continue
            os.makedirs(outd, exist_ok=True)
            f['path'] = os.path.join(outd, f'{(a.get("name") or os.path.basename(a["file"]))}_{a["sha256"][:8]}_{f["rva"]:x}.c')
            with open(f['path'], 'w', encoding='utf-8') as fh:
                fh.write(f'// {(a.get("name") or os.path.basename(a["file"]))} sha256 {a["sha256"]}\n// function RVA {f["rva"]:#x}, VA {f["va"]:#x}; '
                         f'chosen for: {", ".join(f["apis"])}\n// Ghidra pseudocode, not original source\n\n{f["code"]}')

def derived_pes(fr: dict) -> list[dict]:
    """PE files a driver produced: carved .pe_ files (file images) and memory dumps (mapped=True, base)."""
    out = []
    for b in fr.get('blobs', []):
        for pe in b['pes']:
            out.append(dict(family=fr['family'], path=pe['path'], mapped=False, origin=f'blob{b["index"]}+{pe["offset"]:#x}'))
    if 'inner' in fr:
        out.append(dict(family=fr['family'], path=fr['inner']['path'], mapped=True, base=fr['inner']['base'],
                        origin=f'stub dump @ {fr["inner"]["base"]:#x}'))
    return out
