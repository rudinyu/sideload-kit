"""slk/detect.py and slk/scan.py: what may be listed, file formats, matching, merging and the two commands."""
import csv, hashlib, os
import pytest
from slk import __main__ as cli, apihash, detect, pipeline, report, scan
from slk.report import CONFIG, DATA, PAYLOAD, SIGNED, TAMPERED, UNCHECKED, UNSIGNED
from slk.scan import Rule, Str
from test_report import make_container

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'samples')


def read(d, n):
    with open(os.path.join(d, n), encoding='utf-8', newline='') as f: return f.read()


def config_case(tmp_path, hosts, **fields) -> dict:
    """A result dict whose only finding is a decrypted config."""
    cfg = tmp_path / 'config_dec.bin'; cont = tmp_path / 'c.bin'; cont.write_bytes(b'container')
    cfg.write_bytes(b'\0'.join([*(h.encode('utf-8', 'replace') for h in hosts), *(v.encode('utf-16le') + b'\0' for v in fields.values())]))
    fam = dict(family='x', source_file='c.bin', container=str(cont), stages=[], config=dict(path=str(cfg), rva=0x50),
               parsed=dict(c2=[dict(host=h, port=443, proto='WSS') for h in hosts], **fields))
    return dict(case='t', case_dir='.', out_dir=str(tmp_path), files=[], pe_analysis=[], families=[fam], derived=[])


# --- addresses --------------------------------------------------------------------------------
@pytest.mark.parametrize('kind, value, want', [
    ('domain', 'Evil-Host.BUZZ.', 'evil-host.buzz'), ('domain', '例子.cn', 'xn--fsqu00a.cn'), ('ipv4', '112.213.111.93', '112.213.111.93'),
    ('url', 'https://evil.buzz:8443/a/b?c=1', 'evil.buzz:8443/a/b?c=1'), ('url', 'http://evil.buzz', 'evil.buzz/'),
    ('url', 'https://raw.githubusercontent.com/x/y/p.bin', 'raw.githubusercontent.com/x/y/p.bin')])
def test_clean_accepts(kind, value, want): assert detect.clean(kind, value) == (want, '')


@pytest.mark.parametrize('kind, value, why', [
    ('domain', 'p2pupdate.gamedl.qq.com', 'public service'), ('domain', 'microsoft.com', 'public service'), ('domain', 'c2.example', 'reserved'),
    ('domain', 'localhost', 'not a valid'), ('domain', 'a b.com', 'not a valid'), ('domain', 'evil.com\nmicrosoft.com', 'not a valid'), ('domain', 'evil.com\n', 'not a valid'),
    ('domain', 'x.com"; sid:1;) drop ip any any', 'not a valid'), ('domain', '*.com', 'not a valid'), ('domain', 'com', 'not a valid'), ('domain', '', 'not a valid'),
    ('ipv4', '192.168.1.5', 'private'), ('ipv4', '127.0.0.1', 'private'), ('ipv4', '0.0.0.0', 'private'), ('ipv4', '224.0.0.1', 'private'), ('ipv4', '203.0.113.5', 'private'),
    ('ipv4', '8.8.8.8', 'resolver'), ('ipv4', '999.1.1.1', 'not a valid'), ('ipv4', '0.0.0.0/0', 'not a valid'),
    ('url', 'https://evil.buzz/a b', 'unsafe'), ('url', 'https://evil.buzz/a\n0.0.0.0', 'unsafe'), ('url', 'https://github.com/', 'public service'), ('url', 'http://10.0.0.1/x', 'private')])
def test_clean_refuses(kind, value, why):
    ok, reason = detect.clean(kind, value)
    assert ok is None and why in reason


def test_origin_decides():
    listed = lambda *a: detect.not_proven(*a) == ''
    assert listed('domain', 'config', CONFIG) and listed('ipv4', 'stack', PAYLOAD) and listed('ipv4', 'stack', UNSIGNED) and listed('url', 'xor', TAMPERED)
    for f in (PAYLOAD, UNSIGNED, DATA, TAMPERED, UNCHECKED, SIGNED): assert not listed('domain', 'plain', f) and not listed('domain', 'xor', f)
    for f in (TAMPERED, UNCHECKED, SIGNED): assert not listed('domain', 'stack', f)
    assert not listed('url', 'xor', SIGNED)


def test_config_hosts_cannot_inject(tmp_path):
    """Hosts come from malware: bad ones are held back and never reach a list another product reads."""
    bad = ['evil.buzz"; sid:9;)\nalert ip any any -> any any (msg:"x', 'update.microsoft.com', '10.0.0.1', 'a.buzz\nwindowsupdate.com', '0.0.0.0/0']
    n = detect.write(config_case(tmp_path, ['good.buzz', '45.32.1.9', *bad]), str(tmp_path))
    d = n['dir']
    assert read(d, 'block-domain.txt') == 'good.buzz\n' and read(d, 'block-ip.txt') == '45.32.1.9\n' and read(d, 'block-url.txt') == ''
    rules = read(d, 'suricata.rules').splitlines()
    assert len(rules) == 3 and all(r.startswith('alert ') and r.endswith('rev:1;)') and r.count('sid:') == 1 for r in rules)
    with open(os.path.join(d, 'held-back.csv'), encoding='utf-8', newline='') as f: held = list(csv.DictReader(f))
    assert len([h for h in held if h['type'] in ('domain', 'ipv4')]) == len(bad) and all(h['reason'] for h in held)
    scan.load(read(d, 'scan.yar'))                # the same hosts as YARA strings stay one rule
    assert read(d, 'scan.yar').count('\nrule ') == 1


# --- hashes -----------------------------------------------------------------------------------
@pytest.fixture(scope='module')
def case(tmp_path_factory, fx64):
    d = tmp_path_factory.mktemp('dcase'); fx64.write(d / 'fixture.dll')
    blobs = [b'plain text blob zero ' * 20, b'\0' * 300 + b'second', b'third blob ' * 10, b'\x90' * 0x40 + fx64.data + b'\0' * 64]
    (d / 'zymophore.db').write_bytes(make_container(blobs)); (d / 'readme.txt').write_text('hello, see http://unproven.buzz/a')
    out = str(tmp_path_factory.mktemp('dout')); res = pipeline.run_case(str(d), out)
    return dict(dir=str(d), out=out, res=res, n=detect.write(res, out))


def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def test_only_files_tied_to_the_attack(case):
    d = case['n']['dir']; got = read(d, 'sha256.txt').split()
    assert sha(os.path.join(case['dir'], 'zymophore.db')) in got and len(got) == case['n']['hashes'] == 2       # container, unpacked PE
    size = os.path.getsize(os.path.join(case['dir'], 'zymophore.db'))
    assert f'{got[0]}:{size}:Slk.' in read(d, 'clamav.hsb')
    held = read(d, 'held-back.csv')
    assert not any(h in held for h in got)
    assert sha(os.path.join(case['dir'], 'readme.txt')) in held and 'nothing that ties' in held


def test_genuine_programs_are_held(case, monkeypatch):
    """A validly signed file is never listed, whether it was an input or carried by the payload."""
    res = dict(case['res'], files=[dict(f, signature=dict(status='valid'), type='exe') for f in case['res']['files']])
    monkeypatch.setattr(detect.authenticode, 'check', lambda pe: dict(status='valid'))
    go, held = detect.hashes(res, detect.evidence(res))
    assert go == [] and len(held) == len(res['files']) + len(res['derived']) and all('genuine' in h['reason'] for h in held)
    for f in res['families']: assert detect.payload_strings(res, f)[0] == []


def test_evidence_kinds():
    f = lambda h, *flags, **k: dict(file=h, sha256=h, flags=list(flags), type='dll', signature=dict(status='unsigned'), **k)
    site = dict(resolved=dict(fnv=['Sleep']))
    res = dict(files=[f('a', 'filler export names (A1/A2/A3/MAX_FUNCS)'), f('b'), f('c'), f('d', 'starts with x64 code (...)'), f('e'),
                      dict(f('t'), signature=dict(status='hash-mismatch (tampered after signing)')), dict(f('img'), iso_files=[dict(sha256='a'), dict(sha256='b')]),
                      dict(f('img2'), iso_files=[dict(sha256='b')]), dict(file='u', type='unreadable', flags=[])],
               pe_analysis=[dict(sha256='c', api_sites=[site] * 4), dict(sha256='b', api_sites=[site] * 3)], families=[dict(source_file='e', error='no')])
    assert set(detect.evidence(res)) == {'a', 'c', 'd', 't', 'img'}


# --- rules ------------------------------------------------------------------------------------
R = lambda cond, *ss: Rule('r', 'd', 'ab', tuple(ss), cond)
H, T = (lambda b, i='a': Str(i, 'hex', b, 'n')), (lambda b, i='t': Str(i, 'text', b))
MATCH = [(R('all of them', H('41 ?? 43')), b'xxA\nCxx', True), (R('all of them', H('41 ?? 43')), b'xxACxx', False),
         (R('all of them', H('41 42 [0-2] 43 44')), b'ABCD', True), (R('all of them', H('41 42 [0-2] 43 44')), b'AB..CD', True), (R('all of them', H('41 42 [0-2] 43 44')), b'AB...CD', False),
         (R('all of them', H('41 42')), b'xAB', True), (R('$a at 0', H('41 42')), b'ABx', True), (R('$a at 0', H('41 42')), b'xAB', False), (R('$a at 0', H('41 ?? 43')), b'A.C', True),
         (R('mz and all of them', H('41 42')), b'MZ..AB', True), (R('mz and all of them', H('41 42')), b'ZM..AB', False),
         (R('2 of them', H('41 42'), T('needle'), T('other', 'u')), b'AB needle', True), (R('2 of them', H('41 42'), T('needle'), T('other', 'u')), b'AB', False),
         (R('all of them', T('C:\\a "b"')), 'C:\\a "b"'.encode('utf-16le'), True), (R('all of them', T('needle')), b'NEEDLE', False), (R('all of them', H('2A 2E 5B')), b'*.[', True)]


@pytest.mark.parametrize('rule, data, want', MATCH)
def test_matching(rule, data, want):
    assert scan.matches(rule, data) is want
    try: import yara                              # when a real engine is installed, it must agree
    except ImportError: return
    assert bool(yara.compile(source=scan.dump(rule)).match(data=data)) is want


def test_dump_and_load_round_trip():
    rs = [r for r, _, _ in MATCH]
    for r in rs: assert scan.load('// head\n' + scan.dump(r)) == [r]


@pytest.mark.parametrize('text', ['rule x { strings: $a = "b" condition: $a }', 'private rule x\n{\n condition: true\n}',
                                  scan.dump(MATCH[0][0]).replace('all of them', 'any of them'), scan.dump(MATCH[0][0]).replace('41 ??', '(41|42) ??')])
def test_load_refuses_what_it_cannot_read(text):
    with pytest.raises(ValueError): scan.load(text)


def test_loader_rule_needs_enough_sites(pe64, fx64_path, tmp_path):
    a = pipeline.analyze_pe(fx64_path)
    f = dict(file='fixture.dll', sha256=a['sha256'], flags=[], type='dll')
    res = lambda n: dict(case='c', files=[f], pe_analysis=[dict(a, api_sites=[s for s in a['api_sites'] if s['resolved']][:1] * n)], families=[])
    assert detect.rules(res(3), {a['sha256']: 'x'})[0] == []
    (r,), held = detect.rules(res(4), {a['sha256']: 'x'})
    assert r.cond == 'mz and 4 of them' and 'LoadLibraryA @ RVA' in r.strings[0].note and not held
    bad = res(4); bad['pe_analysis'][0]['api_sites'] = [dict(s, cmp_bytes='deadbeefdeadbeef') for s in bad['pe_analysis'][0]['api_sites']]
    got, held = detect.rules(bad, {a['sha256']: 'x'})
    assert got == [] and 'does not match its own sample' in held[0]['reason']


def test_masked_code_survives_a_rebuild():
    """Same function at another address, with other distances: one pattern fits both."""
    class PE:
        base, is64 = 0x140000000, True
        def __init__(s, pad, d): s.img = b'\xcc' * pad + bytes.fromhex('4883EC38 0FB705') + d + bytes.fromhex('33C9 660F6F2D') + d + bytes.fromhex('C7442420 82230000 C744242401000000 B90C000000 E8') + d + bytes.fromhex('4889442428 4883C438 C3') + b'\xcc' * 64; s.pad = pad
        def pdata_functions(s): return [(s.pad, len(s.img) - 64)]
    a, b = PE(0x1000, b'\x11\x22\x03\x00'), PE(0x1230, b'\x55\x66\x04\x00')
    code = detect.masked_code(a, a.base + 0x1005)
    assert code == detect.masked_code(b, b.base + 0x1230) and code.count('??') == 12 and '82 23 00 00' in code
    r = R('all of them', H(code))
    assert scan.matches(r, a.img) and scan.matches(r, b.img) and not scan.matches(r, a.img.replace(b'\x82\x23', b'\x82\x24'))


def test_payload_rule_from_config(tmp_path):
    res = config_case(tmp_path, ['good.buzz'], service_name='谷歌瀏覽器應用程式說明檢視器服務', install_dir='C:\\ProgramData\\Odd "x"')
    (r,), held = detect.rules(res, {})
    assert r.cond == '2 of them' and [s.kind for s in r.strings] == ['text', 'hex', 'text'] and not held
    assert scan.load(scan.dump(r)) == [r]
    only = config_case(tmp_path, ['good.buzz'], service_name='svc', install_dir='C:\\Windows\\System32')
    assert detect.rules(only, {}) == ([], [])      # one mark is not enough; common names do not count


# --- files, merging, commands -----------------------------------------------------------------
def test_second_run_leaves_nothing_stale(tmp_path):
    d = detect.write(config_case(tmp_path, ['good.buzz'], service_name='A long service name'), str(tmp_path))['dir']
    assert {'scan.yar', 'suricata.rules'} <= set(os.listdir(d))
    detect.write(dict(config_case(tmp_path, []), families=[]), str(tmp_path))
    assert set(os.listdir(d)) == {*detect.LISTS, detect.HELD} and read(d, 'block-domain.txt') == ''


def test_merge(tmp_path):
    a, b = tmp_path / 'a', tmp_path / 'b'; a.mkdir(); b.mkdir()
    for p, hosts in ((a, ['one.buzz', 'both.buzz', '45.32.1.9']), (b, ['two.buzz', 'both.buzz'])):
        detect.write(config_case(p, hosts, service_name='A long service name'), str(p))
    n = detect.merge([str(a), str(b / 'detect')], str(tmp_path / 'feed'))
    f = n['dir']
    assert read(f, 'block-domain.txt').split() == ['both.buzz', 'one.buzz', 'two.buzz'] and n['ipv4'] == 1
    assert sorted(r.name for r in scan.load(read(f, 'scan.yar'))) == ['slk_t_c_bin_payload', 'slk_t_c_bin_payload_2']
    sids = [l.split('sid:')[1].split(';')[0] for l in read(f, 'suricata.rules').splitlines()]
    assert len(set(sids)) == len(sids) == 7 and all(1_000_000 <= int(s) < 2_000_000 for s in sids)
    assert set(read(str(a / 'detect'), 'suricata.rules').splitlines()) <= set(read(f, 'suricata.rules').splitlines())     # same address, same sid
    n = detect.merge([str(a), str(b)], str(tmp_path / 'feed'), {'both.buzz', '45.32.1.9', 'slk_t_c_bin_payload'})
    assert read(f, 'block-domain.txt').split() == ['one.buzz', 'two.buzz'] and read(f, 'block-ip.txt') == '' and 'both.buzz' not in read(f, 'suricata.rules')
    with pytest.raises(ValueError): detect.merge([str(a)], str(a / 'detect'))
    with pytest.raises(ValueError): detect.merge([str(tmp_path)], str(tmp_path / 'x'))


def run(monkeypatch, *args):
    monkeypatch.setattr(cli.sys, 'argv', ['slk', *map(str, args)])
    with pytest.raises(SystemExit) as e: cli.main()
    return e.value.code


def test_scan_command(case, tmp_path, monkeypatch, capsys):
    d = tmp_path / '掃描'; (d / 'sub').mkdir(parents=True); data = open(os.path.join(case['dir'], 'zymophore.db'), 'rb').read()
    (d / 'clean.txt').write_text('hello'); (d / 'empty').write_bytes(b'')
    assert run(monkeypatch, 'scan', case['out'], d) == 0 and '2 files read, 0 found' in capsys.readouterr().out
    bad = d / 'sub' / 'renamed.jpg'; bad.write_bytes(data)
    assert run(monkeypatch, 'scan', case['out'], d) == 1
    out = capsys.readouterr().out
    assert 'FOUND' in out and 'renamed.jpg: sha256' in out and bad.read_bytes() == data       # reported, left alone
    assert run(monkeypatch, 'scan', case['out'], d / 'clean.txt', d / 'missing') == 2 and 'NOT READ' in capsys.readouterr().err
    assert run(monkeypatch, 'scan', tmp_path, d) == 2


def test_feed_command(case, tmp_path, monkeypatch, capsys):
    allow = tmp_path / 'allow.txt'; allow.write_text('\ufeff# mine\n' + sha(os.path.join(case['dir'], 'zymophore.db')).upper() + '\n', encoding='utf-8')
    monkeypatch.setattr(cli.sys, 'argv', ['slk', 'feed', case['out'], '-o', str(tmp_path / 'f'), '--allow', str(allow)]); cli.main()
    assert '1 file hashes' in capsys.readouterr().out and len(read(str(tmp_path / 'f'), 'clamav.hsb').splitlines()) == 1


@pytest.mark.skipif(not os.path.isdir(os.path.join(SAMPLES, 'img_cases')), reason='real samples not present')
def test_real_rules_find_the_other_variant(tmp_path, monkeypatch):
    """Rules from one Rainmeter case find the loader and container of a build they were not made from."""
    monkeypatch.setattr(pipeline.families, 'match', lambda r, path: None)       # unpacking takes a minute and has its own tests
    monkeypatch.setattr(pipeline.strings_x, 'xor_bruteforce', lambda data: [])
    img = next(os.path.join(SAMPLES, 'img_cases', f) for f in sorted(os.listdir(os.path.join(SAMPLES, 'img_cases'))) if '第四期' in f)
    a = pipeline.run_case(os.path.join(SAMPLES, 'rainmeter'), str(tmp_path / 'a')); rs, held = detect.rules(a, detect.evidence(a))
    assert len(rs) == 2 and not held
    b = pipeline.run_case(img, str(tmp_path / 'b'))
    hit = {f['file']: [r.name.rsplit('_', 1)[1] for r in rs if scan.matches(r, open(f['path'], 'rb').read())] for f in b['files']}
    assert hit['Rainmeter.dll'] == ['exports'] and hit['Rainmeter.bin'] == ['stub'] and hit['MSU804761.exe'] == []
