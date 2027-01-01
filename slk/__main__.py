"""CLI:  slk <cmd> ...   (from a checkout: python3 -I slk-cli.py <cmd> ...)

  analyze PATH [PATH..]      START HERE: files, a folder or a disk image -> all steps below, summary + report
  scan OUT_DIR PATH [PATH..] look for the files of an analysed case on this computer (reads only, deletes nothing)
  feed OUT_DIR [..] -o DIR   merge the scan rules and block lists of several cases into one folder
  explain OUT_DIR            optional: a model on this computer (Ollama) explains a finished analysis in plain words
  triage DIR|FILE            classify files (host / side-load DLL / container), signatures, flags
  sig FILE                   Authenticode check only
  apihash FILE [--algo A]    scan mov/cmp seed pairs in .text and resolve against slk/data/api_names.txt
  strings FILE [--emu]       XOR brute force on .rdata/.data (+ emulated stack strings with --emu)
  crypto FILE                constant / rotation fingerprint
  xrefs FILE VA              instructions that use, call or jump to VA
  carve FILE                 list embedded PEs + entropy map
  container FILE [--json]    guess an unknown container's structure (XOR'd length table, stub, ISO...)
  report CASE_DIR -o OUT     whole chain: triage -> sig -> apihash -> crypto -> family driver -> strings; report.md + iocs.csv + rules.yar
  decompile FILE VA [VA..]   Ghidra pseudocode of the functions at VA, via REA in an offline VM
  yara CASE_DIR -o OUT       only the YARA draft (rules.yar) from apihash sites + crypto fingerprints
  family NAME FILE -o OUT    run one family driver directly (teniodl_db, rainmeter_bin); options: slk family NAME -h
  build-sandbox              build the VM image used by decompile (once)
  skill [--install [DIR]]    print the guide that teaches any AI agent to use slk, or install it as an Agent Skill
"""
import os, sys, json, argparse, contextlib
from . import winsafe
winsafe.harden()                    # before capstone and unicorn load their DLLs
from . import __version__, families
import pefile
from .pe_load import PEImage
from . import triage, authenticode, apihash, crypto_id, strings_x, carve, report, disasm, pipeline, container, yara_gen, rea, skill, iso9660, detect, docrules, scan

def analyze(paths: list[str], out: str | None, fast: bool) -> None:
    """Everything slk can do for the given inputs, then a summary on stdout. Progress goes to stderr.
    Decompilation runs only if the sandbox is ready; otherwise the summary says why it was skipped."""
    try: pipeline.case_files(paths)
    except ValueError as ex: raise SystemExit(f'analyze: {ex}')
    out = out or os.path.join('out', iso9660.safe_name(pipeline.case_name(paths)))
    say = lambda m: print(m, file=sys.stderr, flush=True)
    skipped = 'emulated strings and decompilation (--fast)' if fast else None
    with open(os.devnull, 'w', encoding='utf-8') as null, contextlib.redirect_stdout(null):      # drivers narrate on stdout
        res = pipeline.run_case(paths, out, emu_strings=not fast, progress=lambda n: say(f'analysing {rea.clean(n)}'))
        if not fast:
            try: rea.check_available()
            except rea.SandboxError as ex: skipped = f'decompilation ({ex})'
            else: say('decompiling loader functions in the sandbox'); pipeline.decompile_case(res)
        md, cs = report.write_report(res, out)
        det = detect.write(res, out)
    print(report.summary(res))
    if skipped: print('\nSkipped: ' + skipped)
    print(f'\nReport: {md}\nIOCs:   {cs}\nYARA:   {os.path.join(out, "rules.yar")} (draft)')
    print(f'\nFor scanners and firewalls: {det["dir"]}\n  {detect.describe(det)}')

def scan_files(rules_dir: str, paths: list[str], inside: bool = False) -> int:
    """Print every file under paths that matches the case; exit status like clamscan: 0 nothing found, 1 found, 2 not all was read."""
    try:
        d = detect.find(rules_dir); y = os.path.join(d, 'scan.yar')
        rules = scan.load(open(y, encoding='utf-8').read()) if os.path.isfile(y) else []
    except ValueError as ex: print(f'scan: {ex}', file=sys.stderr); return 2
    hashes = set(open(os.path.join(d, 'sha256.txt'), encoding='utf-8').read().split())
    if not rules and not hashes: print('scan: this case has no rules and no hashes to look for', file=sys.stderr); return 2
    failed, count, found = [], [0], 0
    for p, hits in scan.scan(paths, rules, hashes, failed, count, docrules.inside if inside else None):
        found += 1; print(f'FOUND {rea.clean(p)}: {", ".join(hits)}', flush=True)
    for f in failed: print(f'NOT READ {rea.clean(f)}', file=sys.stderr)
    print(f'{count[0]} files read, {found} found' + (f', {len(failed)} could not be read' if failed else ''))
    return 1 if found else 2 if failed else 0

def main():
    ap = argparse.ArgumentParser(prog='slk', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--version', action='version', version=f'slk {__version__}')
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('analyze'); s.add_argument('paths', nargs='+', metavar='PATH'); s.add_argument('-o', '--out', help='output folder (default out/<name>)')
    s.add_argument('--fast', action='store_true', help='skip the slow steps: emulated stack strings and decompilation')
    s = sub.add_parser('scan'); s.add_argument('case_out', metavar='OUT_DIR', help='output folder of slk analyze or slk feed'); s.add_argument('paths', nargs='+', metavar='PATH')
    s.add_argument('--inside', action='store_true', help='also open archives and documents (slower)')
    s = sub.add_parser('feed'); s.add_argument('cases', nargs='+', metavar='OUT_DIR'); s.add_argument('-o', '--out', required=True)
    s.add_argument('--allow', metavar='FILE', help='text file: addresses, hashes and rule names to leave out, one per line')
    s = sub.add_parser('explain'); s.add_argument('case_out', metavar='OUT_DIR', help='output folder of slk analyze'); s.add_argument('--model', help='default: the only model installed')
    s.add_argument('--lang', choices=['en', 'zh-TW'], default='en'); s.add_argument('--url', help='Ollama address on this computer (default http://127.0.0.1:11434)')
    s.add_argument('--ctx', type=int, default=32768, metavar='N', help='largest context to ask for, in tokens (default 32768)'); s.add_argument('--timeout', type=float, default=600, metavar='SECONDS')
    s = sub.add_parser('triage'); s.add_argument('path'); s.add_argument('--json', action='store_true')
    s = sub.add_parser('sig'); s.add_argument('file')
    s = sub.add_parser('apihash'); s.add_argument('file'); s.add_argument('--algo', default='fnv1a_lower'); s.add_argument('--names', help='extra names file'); s.add_argument('--mapped', action='store_true'); s.add_argument('--base', type=lambda x: int(x, 0))
    s = sub.add_parser('strings'); s.add_argument('file'); s.add_argument('--emu', action='store_true'); s.add_argument('--mapped', action='store_true'); s.add_argument('--base', type=lambda x: int(x, 0))
    s = sub.add_parser('crypto'); s.add_argument('file'); s.add_argument('--mapped', action='store_true'); s.add_argument('--base', type=lambda x: int(x, 0))
    s = sub.add_parser('xrefs'); s.add_argument('file'); s.add_argument('va', type=lambda x: int(x, 0)); s.add_argument('--mapped', action='store_true'); s.add_argument('--base', type=lambda x: int(x, 0))
    s = sub.add_parser('carve'); s.add_argument('file')
    s = sub.add_parser('container'); s.add_argument('file'); s.add_argument('--json', action='store_true')
    s = sub.add_parser('report'); s.add_argument('case_dir'); s.add_argument('-o', '--out', required=True); s.add_argument('--emu-strings', action='store_true'); s.add_argument('--json', action='store_true'); s.add_argument('--decompile', type=int, nargs='?', const=5, default=0, metavar='N', help='decompile the N busiest loader functions per PE in the REA sandbox (default 5)')
    s = sub.add_parser('decompile'); s.add_argument('file'); s.add_argument('va', type=lambda x: int(x, 0), nargs='+'); s.add_argument('--mapped', action='store_true'); s.add_argument('--base', type=lambda x: int(x, 0)); s.add_argument('--timeout', type=float, default=600); s.add_argument('--json', action='store_true')
    s = sub.add_parser('yara'); s.add_argument('case_dir'); s.add_argument('-o', '--out', required=True)
    drivers = {d.__name__.rsplit('.', 1)[-1]: d for d in families.DRIVERS}
    s = sub.add_parser('family', add_help=False); s.add_argument('name', choices=drivers); s.add_argument('args', nargs=argparse.REMAINDER)
    sub.add_parser('build-sandbox')
    s = sub.add_parser('skill'); s.add_argument('--install', nargs='?', const=skill.SHARED_DIR, metavar='DIR', help=f'copy into DIR (default {skill.SHARED_DIR}, read by many agents; Claude Code reads ~/.claude/skills)')
    s.add_argument('--force', action='store_true', help='replace a copy that differs')
    a = ap.parse_args()
    def load():
        try: return PEImage(a.file, mapped=getattr(a, 'mapped', False), base=getattr(a, 'base', None))
        except pefile.PEFormatError as ex:
            raise SystemExit(f'{a.cmd}: {a.file} is not a PE file ({str(ex).strip(chr(39))}). For disk images and containers use `slk analyze`.')
    if a.cmd == 'analyze': analyze(a.paths, a.out, a.fast)
    elif a.cmd == 'scan': raise SystemExit(scan_files(a.case_out, a.paths, a.inside))
    elif a.cmd == 'feed':
        try:
            allow = {l.strip().lower() for l in open(a.allow, encoding='utf-8-sig') if l.strip() and l[0] != '#'} if a.allow else set()
            n = detect.merge(a.cases, a.out, allow)
        except (ValueError, OSError) as ex: raise SystemExit(f'feed: {ex}')
        print(f'{n["dir"]}: {detect.describe(n)}')
    elif a.cmd == 'explain':
        from . import explain                      # only here: nothing else in slk opens a connection
        try: path, page, bad = explain.explain(a.case_out, a.model, a.lang, a.url or explain.URL, a.ctx, a.timeout, lambda m: print(m, file=sys.stderr, flush=True))
        except explain.ExplainError as ex: raise SystemExit(f'explain: {ex}')
        print(page + f'\nWritten to {path}')
        if bad: print(f'explain: {len(bad)} values in the AI text are not in the report; they are marked', file=sys.stderr)
    elif a.cmd == 'triage':
        recs = triage.triage_dir(a.path) if os.path.isdir(a.path) else [triage.triage_file(a.path)]
        print(json.dumps(recs, indent=2, ensure_ascii=False) if a.json else report.triage_md(recs))
    elif a.cmd == 'sig':
        print(json.dumps(authenticode.check(load()), indent=2))
    elif a.cmd == 'apihash':
        pe = load(); names = apihash.load_names(open(a.names, encoding='utf-8').read().split() if a.names else None)
        pairs = apihash.scan_seed_cmp_pairs(pe)
        for va, seed, tgt in pairs:
            hit = apihash.resolve(tgt, names, a.algo, seed)
            print('%x seed=%08x target=%08x -> %s' % (va, seed, tgt, hit or '?'))
        print(len(pairs), 'sites')
    elif a.cmd == 'strings':
        pe = load()
        for sec in ('.rdata', '.data'):
            s = pe.section(sec)
            if not s: continue
            data = pe.read(s.VirtualAddress, s.Misc_VirtualSize)
            for off, key, txt in strings_x.xor_bruteforce(data):
                print('%s+0x%05x key=0x%02x %s' % (sec, off, key, txt.decode()))
        if a.emu:
            print('--- emulated stack strings')
            for va, sstr in strings_x.emulated_stack_strings(pe): print('%x %s' % (va, sstr.decode(errors='replace')))
    elif a.cmd == 'crypto':
        print(json.dumps(crypto_id.fingerprint(load()), indent=2))
    elif a.cmd == 'xrefs':
        pe = load(); ins = disasm.text_instructions(pe)
        refs = disasm.xrefs_to(ins, a.va)
        for i in refs: print(disasm.fmt(i))
        print(f'{len(refs)} direct references to {a.va:#x}')
    elif a.cmd == 'carve':
        d = open(a.file, 'rb').read()
        print('entropy map:', carve.entropy_map(d)); print('embedded PEs at:', list(carve.find_pe(d)))
    elif a.cmd == 'container':
        cands = container.guess(open(a.file, 'rb').read())
        print(json.dumps(cands, indent=2) if a.json else container.describe(cands))
    elif a.cmd == 'report':
        if a.decompile:                                # fail before the long run, not after it
            try: rea.check_available()
            except rea.SandboxError as ex: raise SystemExit(f'report --decompile: {ex}')
        res = pipeline.run_case(a.case_dir, a.out, emu_strings=a.emu_strings)
        if a.decompile: pipeline.decompile_case(res, a.decompile)
        md, cs = report.write_report(res, a.out); det = detect.write(res, a.out)
        if a.json: print(json.dumps(res, indent=2, ensure_ascii=False, default=str))
        print('wrote', md, 'and', cs, 'and', os.path.join(a.out, 'rules.yar'), 'and', det['dir'])
    elif a.cmd == 'decompile':
        try: fns = rea.decompile(load(), a.va, a.timeout)
        except (rea.SandboxError, ValueError) as ex: raise SystemExit(f'decompile: {ex}')
        if a.json: print(json.dumps(fns, indent=2, ensure_ascii=False))
        else:
            for f in fns: print(f'// function VA {f["va"]:#x} RVA {f["rva"]:#x}\n' + (f.get('code') or f'// ERROR: {f["error"]}\n'))
        if any('error' in f for f in fns): raise SystemExit(1)
    elif a.cmd == 'family':
        drivers[a.name].main(a.args)
    elif a.cmd == 'skill':
        if a.install is None: print(skill.text(), end='')
        else:
            try: print(skill.install(a.install, a.force))
            except FileExistsError as ex: raise SystemExit(f'skill: {ex}')
    elif a.cmd == 'build-sandbox':
        try: raise SystemExit(rea.build_image())
        except rea.SandboxError as ex: raise SystemExit(f'build-sandbox: {ex}')
    elif a.cmd == 'yara':
        print('wrote', yara_gen.write_rules(pipeline.run_case(a.case_dir, a.out), a.out))
if __name__ == '__main__': main()
