"""P3: export-dictionary builder (tools/build_api_names.py) and the resolve() hash-table cache."""
import os, shutil, subprocess, sys
import pytest
from slk import apihash
from fixtures.pe_writer import FNV_SEED, FNV_TARGET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, 'tools', 'build_api_names.py')
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import build_api_names as tool   # noqa: E402


def test_exports_of_fixture(fx64_path):
    assert tool.exports_of(fx64_path) == {'Run', 'Stop'}


def test_exports_of_broken_pe_raises(tmp_path):
    p = tmp_path / 'junk.dll'; p.write_bytes(b'MZ' + b'\0' * 100)
    with pytest.raises(Exception):
        tool.exports_of(str(p))


def test_collect_counts_failures_and_module_names(fx64_path, tmp_path):
    d = tmp_path / 'sys32'; d.mkdir()
    shutil.copy(fx64_path, d / 'FIXTURE.DLL')
    (d / 'broken.sys').write_bytes(b'MZ' + b'\0' * 64)
    (d / 'readme.txt').write_text('not a pe', encoding='utf-8')
    names, scanned, failed = tool.collect(str(d))
    assert (scanned, failed) == (2, 1)
    assert names == {'Run', 'Stop', 'fixture.dll'}


def test_merge_names_keeps_comments_dedups_sorts():
    existing = ['# module names', 'kernel32.dll', '# functions', 'LoadLibraryA', 'CreateFileA', 'CreateFileA']
    out = tool.merge_names(existing, {'ReadFile', 'LoadLibraryA', 'loadLibraryA', 'ntdll.dll', ''})
    assert out[:2] == ['# module names', '# functions']
    assert out[2:] == ['CreateFileA', 'kernel32.dll', 'LoadLibraryA', 'loadLibraryA', 'ntdll.dll', 'ReadFile']
    assert len(out) == len(set(out))


def test_tool_dry_run_and_merge_into_copy(fx64_path, tmp_path):
    d = tmp_path / 'sys32'; d.mkdir(); shutil.copy(fx64_path, d / 'fixture.dll')
    dic = tmp_path / 'api_names.txt'; shutil.copy(os.path.join(ROOT, 'slk', 'data', 'api_names.txt'), dic)
    orig = dic.read_text(encoding='utf-8').splitlines()
    comments = [l for l in orig if l.startswith('#')]
    before = len({l.strip() for l in orig if l.strip() and not l.startswith('#')})
    py = sys.executable
    r = subprocess.run([py, '-I', TOOL, str(d), '-o', str(dic), '--dry-run'], capture_output=True, encoding='utf-8')
    assert r.returncode == 0, r.stderr
    assert 'files scanned: 1  parse failures: 0  exports found: 3' in r.stdout
    assert f'names before: {before}  after: {before + 3}  added: 3' in r.stdout
    assert dic.read_text(encoding='utf-8').splitlines() == orig                     # dry run wrote nothing
    r = subprocess.run([py, '-I', TOOL, str(d), '-o', str(dic)], capture_output=True, encoding='utf-8')
    assert r.returncode == 0, r.stderr
    new = dic.read_text(encoding='utf-8').splitlines()
    assert [l for l in new if l.startswith('#')] == comments         # comments survive, in order
    assert new[:len(comments)] == comments
    body = new[len(comments):]
    assert {'Run', 'Stop', 'fixture.dll'} <= set(body) and 'LoadLibraryA' in body
    assert body == sorted(body, key=lambda n: (n.lower(), n)) and len(body) == len(set(body))
    assert apihash.load_names(path=str(dic)) >= {'Run', 'Stop', 'fixture.dll', 'LoadLibraryA'}


def _brute(target, names, algo, seed=None, combine_dll=None):
    f = apihash.ALGOS[algo]; out = []
    for n in names:
        if combine_dll:
            for d in combine_dll:
                if (f(d) + f(n)) & 0xffffffff == target: out.append(f'{d}!{n}')
        elif (f(n, seed) if seed is not None else f(n)) == target: out.append(n)
    return sorted(out)


def test_resolve_matches_bruteforce():
    names = apihash.load_names(['LoadLibraryA'])
    for algo, seed, comb in (('fnv1a_lower', FNV_SEED, None), ('fnv1a_lower', None, None),
                             ('ror13', None, ['kernel32.dll']), ('fnv1a_lower', 0x1234, None)):
        f = apihash.ALGOS[algo]
        tgt = (f('kernel32.dll') + f('LoadLibraryA')) & 0xffffffff if comb else (f('LoadLibraryA', seed) if seed is not None else f('LoadLibraryA'))
        got = sorted(apihash.resolve(tgt, names, algo, seed, comb))
        assert got == _brute(tgt, names, algo, seed, comb) and got
        assert apihash.resolve(0x12345678, names, algo, seed, comb) == []
    assert apihash.resolve(FNV_TARGET, names, 'fnv1a_lower', FNV_SEED) == ['LoadLibraryA']
    assert 'kernel32.dll!LoadLibraryA' in apihash.resolve(
        (apihash.ror13('kernel32.dll') + apihash.ror13('LoadLibraryA')) & 0xffffffff, names, 'ror13', None, ['kernel32.dll'])


def test_table_built_once_per_key(monkeypatch):
    calls = []
    def counting(name, seed=0x811c9dc5, prime=0x1000193):
        calls.append(name); return apihash.fnv1a_lower(name, seed, prime)
    monkeypatch.setitem(apihash.ALGOS, 'fnv1a_lower', counting)
    apihash.clear_cache()
    names = apihash.load_names(['LoadLibraryA'])
    apihash.resolve(FNV_TARGET, names, 'fnv1a_lower', FNV_SEED)
    apihash.resolve(0x1111, names, 'fnv1a_lower', FNV_SEED)
    apihash.resolve(0x2222, set(names), 'fnv1a_lower', FNV_SEED)       # equal set, same key
    assert len(calls) == len(names)
    apihash.resolve(0x2222, names, 'fnv1a_lower', 0x9999)              # other seed -> new table
    assert len(calls) == 2 * len(names)
    apihash.clear_cache()
    apihash.resolve(0x2222, names, 'fnv1a_lower', 0x9999)
    assert len(calls) == 3 * len(names)
    apihash.clear_cache()
