"""P5: YARA draft generation from the pipeline result (format only; bytes come from the fixture)."""
import os, re
import pytest
from slk import pipeline, report, yara_gen, apihash
from fixtures.pe_writer import CODE_FNV

HEX_TOKEN = re.compile(r'^(?:[0-9A-F]{2}|\?\?|\[\d+-\d+\]|\(|\)|\|)$')   # one token of a YARA hex string


def hex_tokens(rule_text: str, name: str) -> list[str]:
    m = re.search(r'\$' + re.escape(name) + r'\s*=\s*\{([^}]*)\}', rule_text)
    assert m, name
    return m.group(1).split()


@pytest.fixture(scope='module')
def case(tmp_path_factory, fx64):
    d = tmp_path_factory.mktemp('ycase'); fx64.write(d / 'fixture.dll')
    out = str(tmp_path_factory.mktemp('yout'))
    res = pipeline.run_case(str(d), out)
    return dict(res=res, out=out, text=yara_gen.rules_for_case(res))


def test_sites_carry_instruction_bytes(pe64, fx64):
    sites = apihash.scan_seed_cmp_sites(pe64)
    assert len(sites) == 1
    s = sites[0]
    assert s['mov_bytes'] == bytes.fromhex('41B8C59D1C81') and s['cmp_bytes'] == bytes.fromhex('4181F82F71BC4D')
    assert s['mov_va'] == pe64.base + fx64.rvas['fnv'] and s['reg'] == 'r8d'
    assert apihash.scan_seed_cmp_pairs(pe64) == [(s['cmp_va'], s['seed'], s['target'])]


def test_apihash_rule_uses_fixture_bytes(case):
    t = case['text']
    assert 'rule slk_ycase' in t and '_apihash' in t
    toks = hex_tokens(t, 'h0')
    assert all(HEX_TOKEN.match(x) for x in toks)
    mov, cmp_ = '41 B8 C5 9D 1C 81'.split(), '41 81 F8 2F 71 BC 4D'.split()
    assert toks[:6] == mov and toks[-7:] == cmp_
    gap = len(CODE_FNV) - 6 - 7 - 1 - 3 - 3        # bytes between mov and cmp in the fixture loop
    assert toks[6] == f'[0-{gap}]'
    assert 'LoadLibraryA' in t and 'all of ($h*)' in t and 'uint16(0) == 0x5A4D' in t


def test_crypto_rule_has_rotations_and_hint(case):
    t = case['text']
    assert '_crypto' in t and 'ChaCha VARIANT rotations' in t
    ror16 = [ln for ln in t.splitlines() if ln.strip().startswith('$r') and ln.rstrip().endswith('ror r32, 0x10  (x1)')]
    assert len(ror16) == 1
    assert hex_tokens(ror16[0], ror16[0].split('=')[0].strip()[1:]) == ['C1', '(C8|C9|CA|CB|CC|CD|CE|CF)', '10']
    for amt in ('15', '18', '1B'):
        assert f'(C8|C9|CA|CB|CC|CD|CE|CF) {amt} ' in t
    assert 'all of ($r*)' in t


def test_self_check_passes_and_catches_breakage(case):
    assert yara_gen.check(case['text']) == []
    broken = case['text'].replace('all of ($h*)', 'all of ($zz*)').replace('C1 (C8', 'C1 [0-4] (C8', 1)
    probs = yara_gen.check(broken)
    assert any('$zz*' in p for p in probs)
    assert yara_gen.check('rule x { strings: $a = { [0-4] 90 } condition: $a }\n}')  # jump first + extra brace


def test_identifiers_sanitized():
    assert yara_gen.ident('blob3_pe_4841.pe_') == 'blob3_pe_4841_pe'
    assert yara_gen.ident('12月31日.exe') == '_12_31_exe'
    assert yara_gen.ident('a-b c.dll').isidentifier()


def test_write_report_writes_rules(case):
    report.write_report(case['res'], case['out'])
    p = os.path.join(case['out'], 'rules.yar')
    assert os.path.exists(p)
    txt = open(p, encoding='utf-8').read()
    assert txt.startswith('// sideload-kit YARA DRAFT') and 'SELF-CHECK PROBLEMS' not in txt
    assert 'sha256 = "' in txt and 'generated = "' in txt


def test_no_material_gives_comment_only():
    res = dict(case='empty', out_dir='.', pe_analysis=[], derived=[])
    t = yara_gen.rules_for_case(res)
    assert 'no PE with apihash' in t and yara_gen.check(t) == []


def test_unresolved_only_sites_give_no_apihash_rule():
    a = dict(sha256='00', imphash=None, base=0x1000, crypto={}, api_sites=[dict(va=0x1010, rva=0x10, mov_va=0x1008, seed=1, target=2,
             resolved={}, mov_bytes='b801000000', cmp_bytes='3d02000000')])
    assert yara_gen.apihash_rule('x', a, 'c') is None
