"""Module 8: deployable detection files from a finished case: OUT/detect/.

  scan.yar          YARA rules strict enough to scan with (rules.yar stays the analyst's draft)
  clamav.hsb        SHA-256 signatures for ClamAV           sha256.txt      the same hashes, one per line
  block-ip.txt, block-domain.txt, block-url.txt             one entry per line, for firewalls and DNS filters
  suricata.rules    alerts for the same addresses
  held-back.csv     everything found but not listed above, with the reason

A wrong entry here blocks an innocent site or deletes a good program, so the default is to hold back. A
value is listed only when its place in the chain shows that the attacker put it there; a genuine signed
program, a vendor's update domain or a public service is held back. Values come from malware: each one
must parse as what it claims to be before it is written into a file another product reads. Every YARA string
carries its RVA or file offset, and a rule that does not match the file it was made from is not written.
"""
from __future__ import annotations
import csv, datetime, hashlib, ipaddress, os, re
from dataclasses import replace
from . import authenticode, disasm, docrules, filetype, pipeline, scan
from .pe_load import PEImage
from .report import CONFIG, PAYLOAD, SIGNED, TAMPERED, UNCHECKED, UNSIGNED, config_rows, file_kind, label, rel
from .scan import Rule, Str
from .suspicion import HIGH, MIN_SITES
from .yara_gen import ident

DIR = 'detect'
LISTS = ('sha256.txt', 'block-ip.txt', 'block-domain.txt', 'block-url.txt')        # always written, may be empty
OPTIONAL = ('scan.yar', 'clamav.hsb', 'suricata.rules')                            # only when there is content
HELD = 'held-back.csv'
HELD_COLS = ['type', 'value', 'reason', 'source', 'found_in']
MAX_SITES, MAX_GAP = 20, 128                    # API-hash sites for a rule; distance of a seed/compare pair
MIN_CODE, MAX_CODE, STUB = 32, 160, 128         # bytes

# Public services: many unrelated people depend on them, so an automatic block does more harm than good.
SHARED = tuple('''microsoft.com windows.com windowsupdate.com windows.net live.com msn.com bing.com office.com office365.com office.net
azure.com azureedge.net azurewebsites.net sharepoint.com skype.com google.com googleapis.com gstatic.com googleusercontent.com
googlevideo.com youtube.com github.com githubusercontent.com github.io gitlab.com bitbucket.org amazonaws.com amazon.com
cloudfront.net cloudflare.com workers.dev pages.dev akamai.net akamaized.net akamaiedge.net fastly.net dropbox.com
dropboxusercontent.com telegram.org t.me discord.com discordapp.com slack.com apple.com icloud.com mozilla.org mozilla.com
firefox.com adobe.com oracle.com java.com qq.com tencent.com myqcloud.com weixin.com baidu.com bcebos.com aliyun.com
aliyuncs.com alicdn.com taobao.com 163.com 126.com facebook.com twitter.com x.com line.me yahoo.com pastebin.com
digicert.com verisign.com symantec.com symcb.com symcd.com thawte.com globalsign.com globalsign.net sectigo.com comodoca.com
usertrust.com entrust.net letsencrypt.org lencr.org w3.org xmlsoap.org openssl.org curl.se python.org rust-lang.org crates.io
npmjs.org nuget.org sourceforge.net wikipedia.org'''.split())
RESOLVERS = {'8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '208.67.222.222', '208.67.220.220', '114.114.114.114',
             '114.114.115.115', '223.5.5.5', '223.6.6.6', '119.29.29.29', '180.76.76.76', '168.95.1.1', '168.95.192.1', '101.101.101.101'}
RESERVED = ('example', 'test', 'invalid', 'localhost', 'local', 'example.com', 'example.net', 'example.org')
_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_DOMAIN = re.compile(rf'(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})')
_URL = re.compile(r'(?:https?|wss?|ftp)://([A-Za-z0-9.-]+)(:\d{1,5})?((?:/[A-Za-z0-9._~/?&=%+@:-]*)?)')
_under = lambda host, names: any(host == n or host.endswith('.' + n) for n in names)


# --- which addresses may be blocked ---------------------------------------------------------
def clean(kind: str, value: str) -> tuple[str | None, str]:
    """(value as the lists write it, '') or (None, reason). kind: ipv4, domain or url. A URL loses its scheme."""
    if kind == 'url':
        m = _URL.fullmatch(value)
        if not m: return None, 'has characters that are unsafe in a block list'
        host = m[1].lower()
        ok, why = clean('ipv4' if host.replace('.', '').isdigit() else 'domain', host)
        # one page on a shared service can be blocked without blocking the service
        if not ok and not (why.startswith('public service') and len(m[3]) > 1): return None, why
        return host + (m[2] or '') + (m[3] or '/'), ''
    if kind == 'ipv4':
        try: ip = ipaddress.IPv4Address(value)
        except ValueError: return None, 'not a valid IPv4 address'
        if not ip.is_global or ip.is_multicast: return None, 'private or reserved address'
        return (None, 'public DNS resolver') if value in RESOLVERS else (value, '')
    d = value.lower().rstrip('.')
    try: d = d.encode('idna').decode() if not d.isascii() else d
    except UnicodeError: return None, 'not a valid domain name'
    if len(d) > 253 or not _DOMAIN.fullmatch(d): return None, 'not a valid domain name'
    if _under(d, RESERVED): return None, 'reserved name, used in tests'
    return (None, 'public service: a block would hit other users') if _under(d, SHARED) else (d, '')

def not_proven(kind: str, how: str, found_in: str, level: str = '') -> str:
    """Why this origin does not show that the attacker uses the address; '' when it does. level: how suspicious the script or document is."""
    if how in ('decoded', 'download'):                       # hidden on purpose, or given to a download command
        if kind != 'url': return 'only part of an address, read from a script or document'
        return '' if level == HIGH else 'used by a file that is not rated high'
    if found_in == CONFIG or found_in in (PAYLOAD, UNSIGNED) and how in ('stack', 'revealed', 'decrypted'): return ''
    if how == 'xor':
        if kind == 'url' and found_in in (PAYLOAD, UNSIGNED, TAMPERED): return ''
        return 'short text found by trying XOR keys can be chance'
    if how == 'joined': return 'put together in the code of a program: may belong to a library'
    if found_in == TAMPERED: return "file was changed after signing: may be the vendor's own address"
    if found_in in (SIGNED, UNCHECKED): return "signed file: may be the vendor's own address"
    return 'plain text in the file: may belong to a library or a document'

def network(res: dict) -> tuple[dict[str, list[str]], list[dict]]:
    """({'ipv4': [...], 'domain': [...], 'url': [...]} to block, rows held back)."""
    go, held = dict(ipv4=set(), domain=set(), url=set()), []
    for r in config_rows(res):
        kind, v = r['kind'], r['value']
        if kind == 'c2': v = v.rsplit(':', 1)[0]; kind = 'ipv4' if v.replace('.', '').isdigit() else 'domain'
        if kind not in go: continue
        if kind == 'ipv4': v = v.split(':')[0]
        ok, why = clean(kind, v)
        why = why or not_proven(kind, r['how'], r['found_in'], r.get('level', ''))
        if why: held.append(dict(type=kind, value=v, reason=why, source=r['source'], found_in=r['found_in'])); continue
        go[kind].add(ok)
        if kind == 'url':                          # DNS filters and plain firewalls cannot match a URL
            host = re.split('[:/]', ok)[0]; k = 'ipv4' if host.replace('.', '').isdigit() else 'domain'
            if clean(k, host)[0]: go[k].add(host)
    listed = set().union(*go.values())                         # the same address can be proven in one place and not in another
    return {k: sorted(v) for k, v in go.items()}, [h for h in held if h['type'] not in go or clean(h['type'], h['value'])[0] not in listed]


# --- which files may be called malicious ----------------------------------------------------
def evidence(res: dict) -> dict[str, str]:
    """{sha256: what shows that this input file belongs to the attack}."""
    sites = {a['sha256']: sum(bool(s['resolved']) for s in a['api_sites']) for a in res['pe_analysis']}
    opened = {f['source_file'] for f in res['families'] if not f.get('error')}
    out = {}
    for r in res['files']:
        if r.get('type') == 'unreadable' or r.get('listing') or file_kind(r) == SIGNED: continue
        fl = '; '.join(r['flags'])
        why = ('changed after signing' if file_kind(r) == TAMPERED else
               'side-loading template exports' if 'filler export names' in fl else
               f'finds {sites[r["sha256"]]} APIs by hash' if sites.get(r['sha256'], 0) >= MIN_SITES else
               'encrypted container that slk unpacked' if label(r) in opened else
               'machine code followed by a packed payload' if 'starts with x64 code' in fl else
               r['suspicion']['reasons'][0]['what'][:100] if r.get('suspicion', {}).get('level') == HIGH else '')
        if why: out[r['sha256']] = why
    for r in res['files']:
        n = sum(f['sha256'] in out for f in r.get('iso_files', []))
        if n: out[r['sha256']] = f'disk image holding {n} of these files'
    return out

def hashes(res: dict, ev: dict[str, str]) -> tuple[list[dict], list[dict]]:
    """([{sha256, size, name, why}] to detect, rows held back)."""
    go, held = {}, []
    def hold(r, src, kind, why): held.append(dict(type='sha256', value=r['sha256'], reason=why, source=src, found_in=kind))
    for r in res['files']:
        if r.get('type') == 'unreadable' or r.get('listing'): continue
        h, kind = r['sha256'], file_kind(r)
        if h in ev: go.setdefault(h, dict(sha256=h, size=r['size'], name=os.path.basename(r['file']), why=ev[h]))
        else: hold(r, label(r), kind, 'signature matches: probably a genuine program the attacker borrowed' if kind == SIGNED else
                                      'slk found nothing that ties this file to an attack')
    for d in res['derived']:
        if not d.get('sha256'): continue
        src = rel(d['path'], res)
        if d.get('mapped'): hold(d, src, PAYLOAD, 'memory image made by slk: no file with this hash exists elsewhere')
        elif _genuine(d['path']): hold(d, src, PAYLOAD, 'signature matches: probably a genuine program the attacker carries')
        else: go.setdefault(d['sha256'], dict(sha256=d['sha256'], size=d['size'], name=os.path.basename(d['path']), why='unpacked payload'))
    return list(go.values()), [h for h in held if h['value'] not in go]      # an input can equal an unpacked file

def _genuine(path: str) -> bool:
    try: return authenticode.check(PEImage(path)).get('status') == 'valid'
    except Exception: return False               # damaged or not a PE: nothing vouches for it


# --- YARA rules -----------------------------------------------------------------------------
_hex = lambda b: ' '.join(f'{c:02X}' for c in b)
_shown = lambda s: ''.join(c if c.isascii() and c.isprintable() else '?' for c in s)      # for a comment

def _text(sid: str, s: str, note: str) -> Str:
    """A string rule for s as ASCII and UTF-16; names outside ASCII are matched as UTF-16 bytes."""
    if s.isascii() and s.isprintable(): return Str(sid, 'text', s, note)
    return Str(sid, 'hex', _hex(s.encode('utf-16le')), note)

def apihash_strings(a: dict) -> list[Str]:
    """The 'mov REG, seed ... cmp REG, target' bytes of resolved API-hash loops."""
    out = []
    for s in sorted((s for s in a['api_sites'] if s['resolved'] and s.get('mov_bytes')), key=lambda s: s['va']):
        mv = bytes.fromhex(s['mov_bytes'])
        gap = s['va'] - (s['mov_va'] + len(mv))
        if not 0 <= gap <= MAX_GAP: continue
        api = '/'.join(n for r in s['resolved'].values() for n in r)
        out.append(Str(f'h{len(out)}', 'hex', f'{_hex(mv)} {f"[0-{gap}] " if gap else ""}{_hex(bytes.fromhex(s["cmp_bytes"]))}',
                       f'{_shown(api)} @ RVA {s["mov_va"] - a["base"]:#x}'))
    return out[:MAX_SITES]

def export_names(pe: PEImage) -> Str | None:
    """The export name block (module name, then the names, as the linker lays them out) up to 128 bytes, whole names only."""
    e = getattr(pe.pe, 'DIRECTORY_ENTRY_EXPORT', None)
    if not e or not e.struct.Name: return None
    rva, names = e.struct.Name, sorted(s.name for s in e.symbols if s.name)
    blob, end = pe.read(rva, 128), 0
    for part in [pe.pe.get_string_at_rva(rva) or b'', *names]:
        if blob[end:end + len(part) + 1] != part + b'\0': break
        end += len(part) + 1
    return Str('names', 'hex', _hex(blob[:end]), f'{_shown(blob[:end - 1].decode("latin-1").replace(chr(0), " "))} @ RVA {rva:#x}') if end >= 24 else None

def masked_code(pe: PEImage, va: int) -> str | None:
    """Hex string of the function holding va, at most MAX_CODE bytes, with the parts a rebuild moves (rip-relative and absolute
    addresses, call and jump distances) as ??. None when too little is left to be distinctive."""
    rva = va - pe.base
    start, end = next(((b, e) for b, e in pe.pdata_functions() if b <= rva < e), (rva, rva + MAX_CODE))
    toks: list[str] = []
    inside = lambda v: pe.base <= v < pe.base + len(pe.img)
    for i in disasm.disasm(pe.img, start, min(end, start + MAX_CODE), pe.base, pe.is64, detail=True):
        if i.mnemonic == 'int3' or i.id == 0: break
        t, far = [f'{c:02X}' for c in i.bytes], i.mnemonic == 'call' or i.mnemonic[0] == 'j'
        disp, imm = [o.mem for o in i.operands if o.type == 3], [o.imm for o in i.operands if o.type == 2]
        if i.disp_offset and any(i.reg_name(m.base) == 'rip' or inside(m.disp) for m in disp):
            t[i.disp_offset:i.disp_offset + 4] = ['??'] * 4        # always 32 bits; capstone reports 2 after a 66 prefix
        if i.imm_offset and (far or any(inside(v) for v in imm)):
            t[i.imm_offset:i.imm_offset + i.imm_size] = ['??'] * i.imm_size
        toks += t
    for n, t in enumerate(toks):                     # ClamAV needs two fixed bytes between wildcards
        if t != '??' and toks[n - 1:n] in ([], ['??']) and toks[n + 1:n + 2] in ([], ['??']): toks[n] = '??'
    while toks and toks[-1] == '??': toks.pop()
    while toks and toks[0] == '??': toks.pop(0)
    return ' '.join(toks) if sum(t != '??' for t in toks) >= MIN_CODE else None

def payload_strings(res: dict, fr: dict) -> tuple[list[Str], bytes]:
    """Marks of one unpacked payload and the bytes they were read from: the author's PDB path, the code that builds and uses the
    C2 address, and the decrypted config (present in memory only)."""
    out, seen, blobs = [], set(), []
    def add(prefix, s, note):
        if s not in seen and len(s) >= 8: seen.add(s); out.append(_text(f'{prefix}{len(out)}', s, note))
    paths = {d['path'] for d in pipeline.derived_pes(fr)}
    for d in res['derived']:
        if d['path'] not in paths or 'analysis' not in d or _genuine(d['path']): continue
        a = d['analysis']; blobs.append(open(d['path'], 'rb').read())
        for i in a['iocs']:
            if i['kind'] == 'pdb' and 'offset' in i and i['how'] in ('plain', 'wide'): add('pdb', i['value'], f'file offset {i["offset"]:#x}')
        fns = pipeline.c2_functions(a)
        pe = PEImage(d['path'], mapped=a['mapped'], base=a['base'] if a['mapped'] else None) if fns else None
        for f in fns:
            code = masked_code(pe, f['va'])
            if code and code not in seen: seen.add(code); out.append(Str(f'code{len(out)}', 'hex', code, f'{_shown(f["apis"][0])} @ RVA {f["rva"]:#x}'))
    p, cfg = fr.get('parsed'), fr.get('config')
    if p and cfg:
        blobs.append(open(cfg['path'], 'rb').read())
        where = f'decrypted config, inner RVA {cfg["rva"]:#x}'
        for c in p.get('c2', []):
            if c.get('host'): add('c2_', c['host'], where)
        if len(p.get('service_name') or '') >= 12: add('name', p['service_name'], where)
        if (d := p.get('install_dir') or '') and not d.lower().startswith(('c:\\windows', '%windir%', '%systemroot%')): add('path', d, where)
    return out, b'\0\0'.join(blobs)

def rules(res: dict, ev: dict[str, str]) -> tuple[list[Rule], list[dict]]:
    """(rules that match their own sample, rows for rules that could not be made)."""
    out, held, used, seen = [], [], set(), set()
    cid = ident(res['case'])
    def add(src: str, kind: str, desc: str, sha: str, strings: list[Str], cond: str, data: bytes) -> None:
        name = base = f'slk_{cid}_{ident(os.path.basename(src))}_{kind}'; n = 2
        key = (cond, tuple(s.body for s in strings))
        if key in seen: return                       # the same file, or a variant one rule already covers
        while name in used: name = f'{base}_{n}'; n += 1
        r = Rule(name, desc, sha, tuple(strings), cond)
        if not scan.matches(r, data): held.append(dict(type='yara', value=name, reason='rule does not match its own sample', source=src, found_in='')); return
        seen.add(key); used.add(name); out.append(r)
    path_of = {a['sha256']: a for a in res['pe_analysis']}; docs = {(d['file'], d.get('origin')): d for d in res.get('docs', [])}
    for r in res['files']:
        h = r.get('sha256')
        if h not in ev or r.get('iso_files'): continue
        a = path_of.get(h)
        if a:
            pe = PEImage(a['file'])
            hs = apihash_strings(a)
            if len(hs) >= MIN_SITES: add(r['file'], 'loader', 'loader that finds APIs by hash', h, hs, f'mz and {min(6, len(hs))} of them', pe.raw)
            if 'filler export names' in '; '.join(r['flags']) and (s := export_names(pe)):
                add(r['file'], 'exports', 'side-loading DLL template, recognised by its export names', h, [s], 'mz and all of them', pe.raw)
        elif any('starts with x64 code' in f for f in r['flags']):
            raw = open(r['path'], 'rb').read()
            add(r['file'], 'stub', 'container that starts with an unpacking stub', h, [Str('stub', 'hex', _hex(raw[:STUB]), 'file offset 0x0')], '$stub at 0', raw)
        elif d := docs.get((r['file'], r.get('origin'))):
            with open(r['path'], 'rb') as f: raw = f.read()
            if d['format'] in docrules.HOLDERS: continue             # an archive: the files in it get the rules
            text = open(d['decoded'], encoding='utf-8', errors='replace').read() if d.get('decoded') else None
            extra = b''.join(b for _, b in docrules.macro_projects(raw)) if d['format'] == filetype.OOXML else b''
            made = docrules.made(raw, d['format'], text, [f['where'] for f in d['findings'] if f['strength'] in ('strong', 'medium', 'decisive')], extra)
            for kind, desc, ss, cond, data in made: add(r['file'], kind, desc, h, ss, cond, data)
            if not made: held.append(dict(type='yara', value=f'slk_{cid}_{ident(os.path.basename(r["file"]))}', reason='too little of its own to recognise variants; the hash is listed', source=label(r), found_in=file_kind(r)))
    for fr in res['families']:
        if fr.get('error'): continue
        ss, data = payload_strings(res, fr)
        if len(ss) >= 2: add(fr['source_file'].split(' (')[0], 'payload', 'unpacked payload, on disk or in memory', hashlib.sha256(open(fr['container'], 'rb').read()).hexdigest(), ss, '2 of them', data)
    return out, held

# --- file formats ---------------------------------------------------------------------------
def suricata(ips: list[str], domains: list[str]) -> list[str]:
    """Alert rules. sids come from the address (local range 1000000-1999999), so they stay the same between runs."""
    used, out = set(), []
    def sid(key):
        n = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % 1_000_000
        while n in used: n = (n + 1) % 1_000_000
        used.add(n); return 1_000_000 + n
    for ip in ips:
        out.append(f'alert ip $HOME_NET any -> {ip} any (msg:"slk C2 address {ip}"; threshold:type limit, track by_src, seconds 300, count 1; sid:{sid("ip " + ip)}; rev:1;)')
    for d in domains:
        m = f'dotprefix; content:".{d}"; nocase; endswith;'
        out.append(f'alert dns $HOME_NET any -> any any (msg:"slk DNS lookup of C2 {d}"; dns.query; {m} sid:{sid("dns " + d)}; rev:1;)')
        out.append(f'alert tls $HOME_NET any -> any any (msg:"slk TLS connection to C2 {d}"; flow:established,to_server; tls.sni; {m} sid:{sid("tls " + d)}; rev:1;)')
    return out

def _write(out: str, files: dict[str, str], held: list[dict], cols: list[str]) -> None:
    os.makedirs(out, exist_ok=True)
    for n in LISTS + OPTIONAL:
        p, text = os.path.join(out, n), files.get(n, '')
        if text or n in LISTS:
            with open(p, 'w', encoding='utf-8', newline='\n') as f: f.write(text)
        elif os.path.exists(p): os.remove(p)        # left by an earlier run
    with open(os.path.join(out, HELD), 'w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(held)

_lines = lambda xs: ''.join(x + '\n' for x in xs)

def write(res: dict, out_dir: str) -> dict:
    """Write OUT/detect/ for one case. Returns {dir, rules, hashes, ipv4, domain, url, held} (counts)."""
    ev = evidence(res)
    net, held_n = network(res); hs, held_h = hashes(res, ev); rs, held_r = rules(res, ev)
    seen, held = set(), []
    for r in held_n + held_h + held_r:
        if (k := (r['type'], r['value'], r['reason'])) not in seen: seen.add(k); held.append(r)
    cid, out = ident(res['case']), os.path.join(out_dir, DIR)
    head = f'// slk scan rules for case {cid}, {datetime.date.today().isoformat()}. Test against clean files before automatic deletion.\n'
    _write(out, {
        'scan.yar': head + '\n'.join(scan.dump(r) for r in rs) if rs else '',
        'clamav.hsb': _lines(f'{h["sha256"]}:{h["size"]}:Slk.{cid}.{ident(h["name"])}' for h in hs),
        'sha256.txt': _lines(h['sha256'] for h in hs),
        'block-ip.txt': _lines(net['ipv4']), 'block-domain.txt': _lines(net['domain']), 'block-url.txt': _lines(net['url']),
        'suricata.rules': _lines(suricata(net['ipv4'], net['domain']))}, held, HELD_COLS)
    return dict(dir=out, rules=len(rs), hashes=len(hs), held=len(held), **{k: len(v) for k, v in net.items()})

def find(path: str) -> str:
    """The detect folder for a path that is one, or that holds one. Raises ValueError otherwise."""
    for p in (os.path.join(path, DIR), path):
        if all(os.path.isfile(os.path.join(p, n)) for n in LISTS): return p
    raise ValueError(f'{path} has no detection files; run slk analyze first')

def merge(dirs: list[str], out: str, allow: set[str] = frozenset()) -> dict:
    """Combine the detect folders of several cases into out, for a firewall or scanner that reads one place. allow: domains (with their
    subdomains), IPs, hashes and rule names to leave out, in lower case. Returns counts like write()."""
    got: dict[str, set[str]] = {n: set() for n in (*LISTS, 'clamav.hsb')}
    rs: dict[str, Rule] = {}; bodies, held = set(), []
    srcs = [find(d) for d in dirs]
    if os.path.realpath(out) in map(os.path.realpath, srcs): raise ValueError('the output folder is also an input')
    for src in srcs:
        case = os.path.basename(os.path.dirname(os.path.abspath(src))) if os.path.basename(src) == DIR else os.path.basename(src)
        for n in got:
            if os.path.isfile(p := os.path.join(src, n)): got[n] |= {l for l in open(p, encoding='utf-8').read().split('\n') if l and not _under(re.split('[:/]', l)[0].lower(), allow)}
        if os.path.isfile(p := os.path.join(src, 'scan.yar')):
            for r in scan.load(open(p, encoding='utf-8').read()):
                if r.name.lower() in allow or (r.strings, r.cond) in bodies: continue
                name, k = r.name, 2
                while name in rs: name = f'{r.name}_{k}'; k += 1
                bodies.add((r.strings, r.cond)); rs[name] = replace(r, name=name)
        if os.path.isfile(p := os.path.join(src, HELD)):
            held += [dict(r, case=case) for r in csv.DictReader(open(p, encoding='utf-8', newline=''))]
    files = {n: _lines(sorted(v)) for n, v in got.items()}
    ips, doms = (sorted(got[n]) for n in ('block-ip.txt', 'block-domain.txt'))
    files['suricata.rules'] = _lines(suricata(ips, doms))
    files['scan.yar'] = '// slk scan rules, merged. Test against clean files before automatic deletion.\n' + '\n'.join(scan.dump(r) for r in rs.values()) if rs else ''
    _write(out, files, held, ['case', *HELD_COLS])
    return dict(dir=out, rules=len(rs), hashes=len(got['sha256.txt']), ipv4=len(ips), domain=len(doms), url=len(got['block-url.txt']), held=len(held))

def describe(n: dict) -> str:
    """One line for the terminal."""
    return (f'{n["rules"]} scan rules, {n["hashes"]} file hashes, {n["ipv4"]} IPs, {n["domain"]} domains, {n["url"]} URLs' +
            (f'; {n["held"]} values held back, see {HELD}' if n['held'] else ''))
