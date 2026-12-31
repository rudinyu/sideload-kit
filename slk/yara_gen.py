"""Module 8 output helper: YARA rule DRAFTS from what the pipeline already found.

Only formats the result dict of slk.pipeline.run_case (no analysis here):
  * <file>_apihash  — the actual 'mov REG, seed' / 'cmp REG, target' instruction bytes of the
                      inlined hash loops (apihash sites), one hex string per site, RVA in a comment
  * <file>_crypto   — 'ror/rol r32, imm8' opcode patterns for the rotation amounts seen and the
                      recognised constants (FNV prime, ChaCha words...) as little-endian bytes
Rules are drafts for a human to prune; every string carries the RVA it was taken from.
"""
from __future__ import annotations
import datetime, os, re

_HINT_ROTS = {16, 12, 8, 7, 11, 5, 21, 24, 27, 9, 13, 18}    # amounts that belong to a known cipher/hash set
_WEAK = ('weak',)
_ROR_MODRM = '(C8|C9|CA|CB|CC|CD|CE|CF)'       # C1 /1 ib : ror r32, imm8   (ModRM 11 001 rrr)
_ROL_MODRM = '(C0|C1|C2|C3|C4|C5|C6|C7)'       # C1 /0 ib : rol r32, imm8
MAX_SITES, MAX_GAP = 20, 128

def ident(s: str) -> str:
    """YARA identifier from a file/case name: non [A-Za-z0-9_] -> '_', runs collapsed, no leading digit."""
    s = re.sub(r'_+', '_', re.sub(r'[^A-Za-z0-9_]', '_', s)).strip('_') or 'x'
    return ('_' + s) if s[0].isdigit() else s

def _hex(b: bytes) -> str: return ' '.join(f'{c:02X}' for c in b)

def _meta(a: dict, case: str) -> list[str]:
    m = [f'        sha256 = "{a["sha256"]}"']
    if a.get('imphash'): m.append(f'        imphash = "{a["imphash"]}"')
    m += [f'        case = "{case}"', '        source = "sideload-kit draft"',
          f'        generated = "{datetime.date.today().isoformat()}"']
    return m

def apihash_rule(name: str, a: dict, case: str) -> str | None:
    """One rule from a PE record's api_sites (needs mov_bytes/cmp_bytes); None unless at least one site
    resolved to an API name. Resolved sites first, at most MAX_SITES; a pair further apart than MAX_GAP bytes becomes two strings."""
    sites = [s for s in a.get('api_sites', []) if s.get('mov_bytes') and s.get('cmp_bytes')]
    if not any(s['resolved'] for s in sites): return None      # all-unresolved sites are noise, not a signature
    sites = sorted(sites, key=lambda s: (not s['resolved'], s['va']))[:MAX_SITES]
    strs = []
    for n, s in enumerate(sites):
        mv, cp = bytes.fromhex(s['mov_bytes']), bytes.fromhex(s['cmp_bytes'])
        who = ', '.join(f'{al}: {"/".join(r)}' for al, r in s['resolved'].items()) or 'unresolved'
        gap = s['va'] - (s['mov_va'] + len(mv))
        rva_mov, rva_cmp = s['mov_va'] - a['base'], s['rva']
        if 0 <= gap <= MAX_GAP:
            body = _hex(mv) + (f' [0-{gap}] ' if gap else ' ') + _hex(cp)
            strs.append(f'        $h{n} = {{ {body} }}   // {who}  seed {s["seed"]:08x} @ RVA {rva_mov:#x}, target {s["target"]:08x} @ RVA {rva_cmp:#x}')
        else:
            strs.append(f'        $h{n}a = {{ {_hex(mv)} }}   // {who}  seed {s["seed"]:08x} @ RVA {rva_mov:#x}')
            strs.append(f'        $h{n}b = {{ {_hex(cp)} }}   // {who}  target {s["target"]:08x} @ RVA {rva_cmp:#x}')
    need = 'all of ($h*)' if len(strs) < 6 else '6 of ($h*)'
    return '\n'.join([f'rule {name}_apihash', '{', '    meta:', f'        description = "DRAFT: inlined API-hash seed/cmp sites ({len(sites)} of {len(a["api_sites"])}) — prune before use"',
                      *_meta(a, case), '    strings:', *strs, '    condition:', f'        uint16(0) == 0x5A4D and {need}', '}'])

def _rotations(cry: dict) -> list[tuple[str, int, int]]:
    """[(mnemonic, amount, count)] for 'ror 0x10'-style keys with an immediate amount."""
    out = []
    for k, cnt in cry.get('rotations', {}).items():
        m = re.match(r'^(ror|rol) (0x[0-9a-f]+|\d+)$', k)
        if m: out.append((m.group(1), int(m.group(2), 0), cnt))
    return out

def _constants(cry: dict) -> list[tuple[int, str, int]]:
    """[(value, description, count)] from '0x1000193 FNV prime (32-bit)'-style keys, weak ones dropped."""
    out = []
    for k, cnt in cry.get('constants', {}).items():
        v, _, desc = k.partition(' ')
        if any(w in desc for w in _WEAK): continue
        out.append((int(v, 16), desc, cnt))
    return out

def crypto_rule(name: str, a: dict, case: str) -> str | None:
    """Rotation opcode patterns (amount in a known cipher set or seen >= 2 times; count-1 amounts are
    dropped once any amount repeats) + recognised constants.
    Emitted only when crypto_id produced a hint or at least two usable constants."""
    cry = a.get('crypto', {})
    rots = [(mn, amt, c) for mn, amt, c in _rotations(cry) if 0 < amt < 32]
    min_count = 2 if any(c >= 2 for _, _, c in rots) else 1       # singletons only when nothing repeats
    rots = [(mn, amt, c) for mn, amt, c in rots if c >= min_count and (amt in _HINT_ROTS or c >= 2)]
    consts = _constants(cry)
    if not cry.get('hints') and len(consts) < 2: return None
    if not rots and not consts: return None
    strs, cond = [], ['uint16(0) == 0x5A4D']
    for n, (mn, amt, c) in enumerate(sorted(set(rots))):
        strs.append(f'        $r{n} = {{ C1 {_ROR_MODRM if mn == "ror" else _ROL_MODRM} {amt:02X} }}   // {mn} r32, {amt:#x}  (x{c})')
    for n, (v, desc, c) in enumerate(consts):
        strs.append(f'        $c{n} = {{ {_hex(v.to_bytes(8 if v > 0xffffffff else 4, "little"))} }}   // {v:#x} {desc} (x{c})')
    if rots: cond.append('all of ($r*)')
    if consts: cond.append('1 of ($c*)')
    hints = '; '.join(cry.get('hints', [])) or 'no hint'
    return '\n'.join([f'rule {name}_crypto', '{', '    meta:', f'        description = "DRAFT: rotation/constant fingerprint — {hints}"',
                      *_meta(a, case), '    strings:', *strs, '    condition:', '        ' + ' and '.join(cond), '}'])

def _pe_blocks(res: dict):
    for a in res.get('pe_analysis', []): yield a.get('name') or os.path.basename(a['file']), a
    for d in res.get('derived', []):
        if 'analysis' in d: yield os.path.relpath(d['path'], res['out_dir']).replace(os.sep, '/'), d['analysis']

def rules_for_case(res: dict, case: str | None = None) -> str:
    """YARA text for a run_case() result: a header comment plus apihash/crypto rules per PE that has material."""
    case = case or res.get('case', 'case')
    cid, used, rules = ident(case), set(), []
    for fname, a in _pe_blocks(res):
        name = f'slk_{cid}_{ident(os.path.basename(fname))}'
        k = 2
        while name in used: name = f'slk_{cid}_{ident(os.path.basename(fname))}_{k}'; k += 1
        used.add(name)
        for r in (apihash_rule(name, a, case), crypto_rule(name, a, case)):
            if r: rules.append(f'// {fname}\n' + r)
    head = (f'// sideload-kit YARA DRAFT for case "{case}" — generated {datetime.date.today().isoformat()}\n'
            '// Every string is taken from the sample at the RVA in its comment; review and prune before deployment.\n')
    return head + ('\n\n'.join(rules) + '\n' if rules else '// no PE with apihash sites or crypto fingerprint\n')

_HEXSTR = re.compile(r'^(?:[0-9A-F]{2}|\?\?|\[\d+-\d+\]|\(|\)|\||\s)+$')
def check(text: str) -> list[str]:
    """Cheap syntax self-check (yara is not a dependency): balanced braces, every $name in a condition
    defined in that rule's strings (wildcards allowed), hex strings made of bytes/??/jumps/alternatives
    and never starting or ending with a jump. Returns a list of problems ([] = ok)."""
    probs = []
    if text.count('{') != text.count('}'): probs.append('unbalanced braces')
    for m in re.finditer(r'rule (\w+)\s*\{(.*?)\n\}', text, re.S):
        name, body = m.group(1), m.group(2)
        defined = dict(re.findall(r'\$(\w+)\s*=\s*\{([^}]*)\}', body))
        for sname, hx in defined.items():
            if not _HEXSTR.match(hx.strip()): probs.append(f'{name}: ${sname} bad hex string')
            if hx.strip().startswith('[') or hx.strip().endswith(']'): probs.append(f'{name}: ${sname} starts/ends with a jump')
        cond = body.split('condition:', 1)[1] if 'condition:' in body else ''
        if not cond.strip(): probs.append(f'{name}: no condition')
        for ref in re.findall(r'\$(\w+\*?)', cond):
            ok = any(d.startswith(ref[:-1]) for d in defined) if ref.endswith('*') else ref in defined
            if not ok: probs.append(f'{name}: ${ref} used but not defined')
    try:
        import yara  # optional extra check
        yara.compile(source=text)
    except ImportError: pass
    except Exception as ex: probs.append(f'yara: {ex}')
    return probs

def write_rules(res: dict, out_dir: str) -> str:
    """Write rules.yar into out_dir (after self-check; problems become a trailing comment) and return its path."""
    os.makedirs(out_dir, exist_ok=True)
    text = rules_for_case(res)
    probs = check(text)
    if probs: text += '\n// SELF-CHECK PROBLEMS: ' + '; '.join(probs) + '\n'
    p = os.path.join(out_dir, 'rules.yar'); open(p, 'w', encoding='utf-8').write(text)
    return p
