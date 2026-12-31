"""P2: family dispatch, driver analyze() shape and the report pipeline on a synthetic case dir."""
import csv, os, struct
import pytest
from slk import families
from slk.families import teniodl_db, rainmeter_bin
from slk import pipeline, report, triage


def make_container(blobs: list[bytes]) -> bytes:
    """A zymophore.db-style container: 4 sizes XOR 0xAA, blobs encrypted with the same keystream
    decrypt() uses (XOR cipher, so decrypt == encrypt) with ctr = index + 1."""
    hdr = bytes(c ^ 0xaa for c in struct.pack('<4I', *[len(b) for b in blobs]))
    return hdr + b''.join(teniodl_db.decrypt(b, i + 1) for i, b in enumerate(blobs))


@pytest.fixture(scope='module')
def case(tmp_path_factory, fx64) -> dict:
    d = tmp_path_factory.mktemp('case')
    fx64.write(d / 'fixture.dll')
    blobs = [b'plain text blob zero ' * 20, b'\x00' * 300 + b'second', b'third blob ' * 10,
             b'\x90' * 0x40 + fx64.data + b'\x00' * 64]     # PE at offset 0x40 inside blob3
    (d / 'zymophore.db').write_bytes(make_container(blobs))
    (d / 'noise.dat').write_bytes(os.urandom(5000))
    return dict(dir=str(d), blobs=blobs)


def test_is_candidate_both_drivers(case, fx64):
    cont = open(os.path.join(case['dir'], 'zymophore.db'), 'rb').read()
    assert teniodl_db.is_candidate(cont) and not rainmeter_bin.is_candidate(cont)
    stub = b'H\x83\xec\x28' + b'\x90' * 0x2000
    assert rainmeter_bin.is_candidate(stub) and not teniodl_db.is_candidate(stub)
    assert not teniodl_db.is_candidate(fx64.data) and not rainmeter_bin.is_candidate(fx64.data)


def test_match_picks_driver_by_bytes(case):
    for name, want in (('zymophore.db', teniodl_db), ('noise.dat', None), ('fixture.dll', None)):
        p = os.path.join(case['dir'], name)
        assert families.match(triage.triage_file(p), p) is want


def test_teniodl_analyze_shape(case, tmp_path):
    r = teniodl_db.analyze(os.path.join(case['dir'], 'zymophore.db'), str(tmp_path))
    assert r['family'] == 'teniodl_db' and r['header_xor'] == 0xaa
    assert r['sizes'] == [len(b) for b in case['blobs']] and r['trailer_len'] == 0
    assert [b['ctr'] for b in r['blobs']] == [1, 2, 3, 4]
    assert r['blobs'][0]['offset'] == 16 and r['blobs'][1]['offset'] == 16 + len(case['blobs'][0])
    pes = r['blobs'][3]['pes']
    assert pes == [dict(offset=0x40, path=os.path.join(str(tmp_path), 'blob3_pe_64.pe_'))]
    assert open(pes[0]['path'], 'rb').read()[:2] == b'MZ'
    assert len(r['stages']) == 4 and 'rot 16/11/8/5' in r['stages'][0]['cipher'] and '+0x40' in r['stages'][3]['location']


@pytest.fixture(scope='module')
def result(case, tmp_path_factory):
    out = str(tmp_path_factory.mktemp('out'))
    res = pipeline.run_case(case['dir'], out)
    md, cs = report.write_report(res, out)
    return dict(res=res, out=out, md=open(md, encoding='utf-8').read(), csv=list(csv.DictReader(open(cs, encoding='utf-8'))))


def test_report_sections_and_rows(result, fx64):
    md = result['md']
    for h in ('## 1. Files', '## 2. Loader API sequence', '## 3. Decryption stages', '## 4. Config / IOCs'):
        assert h in md
    assert 'fnv1a_lower: LoadLibraryA' in md
    assert 'blob3_pe_64.pe_ (derived: blob3+0x40)' in md
    assert '| url | http://fixture.example/c2 | unpacked payload | teniodl_db/blob3_pe_64.pe_ .rdata+0x0 (RVA 0x2000, xor 0x5a) | xor |' in md
    assert 'ChaCha-variant 12 rounds rot 16/11/8/5' in md


def test_api_site_has_va(result, fx64):
    sites = [s for a in result['res']['pe_analysis'] for s in a['api_sites']]
    assert sites and all('LoadLibraryA' in s['resolved'].get('fnv1a_lower', []) for s in sites)
    assert all(fx64.base + 0x1000 <= s['va'] < fx64.base + 0x2000 for s in sites)   # inside .text


def test_iocs_csv(result, case):
    rows = result['csv']
    assert set(rows[0]) == set(report.IOC_COLS)
    sha = {r['source'] for r in rows if r['indicator_type'] == 'sha256'}
    assert {'fixture.dll', 'zymophore.db', 'noise.dat', 'teniodl_db/blob3_pe_64.pe_'} <= sha
    urls = [r for r in rows if r['indicator_type'] == 'url' and r['indicator_value'] == 'http://fixture.example/c2']
    assert urls and all(r['package'] == os.path.basename(case['dir']) and r['handling'] == 'TLP:AMBER' for r in urls)
    assert any('.rdata+0x0' in r['source'] for r in urls)


def test_iocs_in_filters():
    assert pipeline.iocs_in('connect wss://c2.example.buzz:8443/ws now') == [('url', 'wss://c2.example.buzz:8443/ws')]
    assert ('ipv4', '203.0.113.93:9090') in pipeline.iocs_in('srv 203.0.113.93:9090')
    assert pipeline.iocs_in('127.0.0.1 and 1.2.3 and client.pdb') == []
    assert pipeline.iocs_in(r'D:\VS-\Example\bin\client.pdb') == [('pdb', r'D:\VS-\Example\bin\client.pdb')]


def test_iocs_in_drops_oid_like_ipv4():
    from slk.pipeline import iocs_in
    assert ('ipv4', '2.5.4.3') not in iocs_in('oid 2.5.4.3 here')
    assert ('ipv4', '6.0.0.0') not in iocs_in('ver 6.0.0.0')
    assert ('ipv4', '203.0.113.93:9090') in iocs_in('c2 203.0.113.93:9090')


def test_encrypted_data_is_not_taken_for_code():
    import random
    rnd = random.Random(1)                       # fixed seed: the old one-byte rule failed about 1 in 130
    hits = sum(rainmeter_bin.is_candidate(rnd.randbytes(0x1001)) for _ in range(3000))
    assert hits <= 3
    for code in ('5548 8bec', '4053 4883ec20', '4883ec28', '558b ec83'): assert rainmeter_bin.is_candidate(bytes.fromhex(code.replace(' ', '')) + bytes(0x1001))


@pytest.mark.parametrize('sig, kind', [
    (None, 'data file'), ('unsigned', 'unsigned file'), ('valid', 'signed file, hash matches'),
    ('hash-mismatch (tampered after signing)', 'signed file, changed after signing'),
    ('signature present, digest not parsed', 'signed file, hash not checked')])
def test_file_kind(sig, kind):
    assert report.file_kind(dict(signature=dict(status=sig)) if sig else {}) == kind and kind in report.FOUND_IN


def test_found_in_says_where_a_value_was_read():
    ioc = lambda v, off: dict(kind='domain', value=v, offset=off, how='plain')
    host = dict(file='h.exe', name='h.exe', sha256='aa',
                iocs=[ioc('vendor.example', 0x100), ioc('both.example', 0x120)])
    host['iocs'].append(dict(host['iocs'][0], value='xor.example', section='.data', offset=0x950, rva=0x3950, key=0x5a, how='xor'))
    inner = dict(file='p.bin', sha256='bb', iocs=[ioc('both.example', 0x10)])
    res = dict(case='c', out_dir='o', files=[dict(file='h.exe', type='exe', sha256='aa', md5='1', flags=[], signature=dict(status='valid'))],
               pe_analysis=[host], families=[], derived=[dict(path='o/p.bin', origin='x', sha256='bb', md5='2', analysis=inner)])
    got = {(r['value'], r['found_in']) for r in report.config_rows(res)}
    signed = 'signed file, hash matches'
    assert got == {('vendor.example', signed), ('both.example', signed), ('xor.example', signed),
                   ('both.example', 'unpacked payload')}
    assert {r['found_in'] for r in report.ioc_rows(res) if r['indicator_type'] == 'sha256'} == {signed, 'unpacked payload'}
    s = report.summary(res)
    assert 'both.example   [unpacked payload: p.bin' in s and s.count('both.example') == 1        # strongest source is shown
    assert s.index('both.example') < s.index('vendor.example')


def test_every_csv_row_says_found_in(result):
    assert report.IOC_COLS[-1] == 'found_in' and all(r['found_in'] in report.FOUND_IN for r in result['csv'])
    url = [r for r in result['csv'] if r['indicator_value'] == 'http://fixture.example/c2']
    assert 'unpacked payload' in {r['found_in'] for r in url}
