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
import os, re, sys, hashlib
from .pe_load import PEImage
from . import triage, apihash, crypto_id, strings_x, carve, container, iso9660, rea

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)
import families  # noqa: E402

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
    return rec

def run_case(case_dir: str, out_dir: str, emu_strings: bool = False) -> dict:
    """Analyse every file in case_dir: triage -> (per PE) apihash/crypto/strings -> (per container with a
    matching family driver) driver.analyze into out_dir/<family>/ -> the same static pass over every
    carved or dumped PE. An ISO 9660 image (.img/.iso, 'CD001' at 0x8001) is extracted to
    out_dir/iso_<image-stem>/iso/ and its files go through the same chain as inputs, tagged with
    origin '<image>:<offset>' (file offset inside the image). Returns one JSON-friendly dict; see
    write_report for the files it becomes."""
    os.makedirs(out_dir, exist_ok=True)
    names = apihash.load_names()
    recs = triage.triage_dir(case_dir)
    res = dict(case=os.path.basename(os.path.normpath(case_dir)), case_dir=case_dir, out_dir=out_dir,
               files=[], pe_analysis=[], families=[], derived=[])
    for r in recs:
        path = os.path.join(case_dir, r['file'])
        res['files'].append(r)
        if r.get('type') == 'data' and iso9660.is_iso(open(path, 'rb').read()):
            for er, epath, eout in _extract_iso(r, path, out_dir):
                res['files'].append(er)
                _analyze_file(res, er, epath, eout, emu_strings, names)
            continue
        _analyze_file(res, r, path, out_dir, emu_strings, names)
    return res

def _extract_iso(r: dict, path: str, out_dir: str) -> list[tuple[dict, str, str]]:
    """Extract an ISO 9660 input into out_dir/iso_<stem>/ and triage every file inside it. The image's
    own record keeps its 'structure guess' (container_guess) plus iso_files / iso_extracted (count);
    a broken image gets iso_error and extracts nothing. Returns (triage rec, path, driver out dir)
    per extracted file, each rec carrying origin='<image>:<offset>' and image_offset."""
    raw = open(path, 'rb').read()
    r['container_guess'] = container.guess(raw)[:3]
    iso_out = os.path.join(out_dir, 'iso_' + os.path.splitext(r['file'])[0])
    try: files = iso9660.extract(raw, iso_out)
    except Exception as ex:
        r['iso_error'] = str(ex); r['iso_extracted'] = 0
        return []
    r['iso_files'] = [dict(path=f['path'], size=f['size'], offset=f['offset'], sha256=f['sha256']) for f in files]
    r['iso_extracted'] = len(files)
    out = []
    for f in files:
        er = triage.triage_file(f['out_path'])
        er['file'] = f['path']
        er['origin'] = f'{r["file"]}:{f["offset"]:#x}'
        er['image_offset'] = f['offset']
        er['extracted_path'] = f['out_path']
        out.append((er, f['out_path'], iso_out))
    return out

def _analyze_file(res: dict, r: dict, path: str, drv_out: str, emu_strings: bool, names: set) -> None:
    """The per-file chain for one triaged record: PE -> analyze_pe; data -> family driver (output under
    drv_out/<family>/) and the static pass over what it derived, else a container structure guess."""
    origin = r.get('origin')
    if r.get('type') in ('exe', 'dll'):
        res['pe_analysis'].append(analyze_pe(path, emu_strings=emu_strings, names=names, origin=origin))
        return
    drv = families.match(r, path)
    if drv is None:
        if r.get('type') == 'data':       # unknown container: say what its structure looks like
            r['container_guess'] = container.guess(open(path, 'rb').read())[:3]
        return
    fam = drv.__name__.split('.')[-1]
    try:
        fr = drv.analyze(path, os.path.join(drv_out, fam))
    except SystemExit as ex:                      # drivers raise SystemExit on 'not found'
        fr = dict(family=fam, container=path, error=str(ex), stages=[])
    fr['source_file'] = r['file'] + (f' ({origin})' if origin else '')
    res['families'].append(fr)
    for d in derived_pes(fr):
        raw = open(d['path'], 'rb').read()
        d.update(_hashes(raw), size=len(raw))
        if origin: d['origin'] = f'{origin} {r["file"]} {d["origin"]}'
        try: d['analysis'] = analyze_pe(d['path'], mapped=d.get('mapped', False), base=d.get('base'),
                                        emu_strings=emu_strings, names=names)
        except Exception as ex: d['error'] = str(ex)
        res['derived'].append(d)

def decompile_case(res: dict, limit: int = 5) -> None:
    """Optional last step: for every analysed PE with resolved API-hash sites, decompile its `limit`
    busiest loader functions in the REA sandbox (slk/rea.py). Adds 'decompiled' [{va, rva, apis, code,
    path} | {.., error}] to each analysis and writes the code to out_dir/decompiled/. A sandbox failure
    is recorded per PE; the rest of the report is unaffected."""
    outd = os.path.join(res['out_dir'], 'decompiled')
    for a in res['pe_analysis'] + [d['analysis'] for d in res['derived'] if 'analysis' in d]:
        if not any(s['resolved'] for s in a['api_sites']): continue
        pe = PEImage(a['file'], mapped=a['mapped'], base=a['base'] if a['mapped'] else None)
        fns = rea.api_functions(pe, a['api_sites'], limit)
        try: got = {g['rva']: g for g in rea.decompile(pe, [f['va'] for f in fns])}
        except rea.SandboxError as ex: got = {f['rva']: dict(error=str(ex)) for f in fns}
        a['decompiled'] = [dict(got[f['rva']], **f) for f in fns]
        for f in a['decompiled']:
            if 'code' not in f: continue
            os.makedirs(outd, exist_ok=True)
            f['path'] = os.path.join(outd, f'{os.path.basename(a["file"])}_{a["sha256"][:8]}_{f["rva"]:x}.c')
            with open(f['path'], 'w', encoding='utf-8') as fh:
                fh.write(f'// {os.path.basename(a["file"])} sha256 {a["sha256"]}\n// function RVA {f["rva"]:#x}, VA {f["va"]:#x}; '
                         f'hashed APIs: {", ".join(f["apis"])}\n// Ghidra pseudocode, not original source\n\n{f["code"]}')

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
