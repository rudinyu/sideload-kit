""".NET analysis on fixtures/dotnet_sample.cs, compiled once (dotnet_sample.b64 is that library, zlib + base64). It is harmless and never run."""
import base64, os, struct, zlib
import pytest
from slk import detect, dotnet, pipeline, report
from slk.pe_load import PEImage

D = os.path.join(os.path.dirname(__file__), 'fixtures')
RAW = zlib.decompress(base64.b64decode(open(os.path.join(D, 'dotnet_sample.b64')).read()))

@pytest.fixture(scope='module')
def a(): return dotnet.analyze(PEImage(data=RAW))


def test_every_method_is_read(a): assert (a['methods'], a['unread'], a['protector'], a['version']) == (8, 0, '', 'v4.0.30319')

def test_hidden_addresses(a):
    got = {i['value'].split('//')[1].split('.')[0]: i for i in a['iocs']}
    assert {k: v['how'] for k, v in got.items()} == dict(hidden='revealed', back='revealed', joined='joined', swap='joined', files='download')
    pe = PEImage(data=RAW); assert pe.img[got['hidden']['rva']] == 0x72 and pe.img[got['joined']['rva']] == 0x28           # ldstr, and the call that joins

def test_behaviour(a):
    got = {f['what']: f for f in a['findings']}
    assert got['downloads a program and loads it straight into memory']['seen'] == 'Made.Up.Loader::Hidden' and got['downloads something and runs it']['seen'] == 'Made.Up.Loader::Plain'
    assert 'reads passwords saved by several programs' in got and 'runs programs with a hidden window' in got
    assert sum('memory' in w for w in got) == 1                          # Load("System.Xml") by name is ordinary

def test_resources(a):
    c, = a['children']; assert c['name'] == 'inner.ps1' and c['data'].startswith(b'Write-Host') and PEImage(data=RAW).img[c['offset']:].startswith(c['data'])

def test_resource_container():
    def num(v): return bytes([v]) if v < 128 else bytes([v & 127 | 128, v >> 7])
    exe = b'MZ' + bytes(600); data = b'\x01' + num(5) + b'hello' + b'\x20' + struct.pack('<I', len(exe)) + exe; names = b''.join(num(2 * len(n)) + n.encode('utf-16le') + struct.pack('<I', o) for n, o in (('text', 0), ('prog', 7)))
    h = b'\xce\xca\xef\xbe' + struct.pack('<II', 1, 4) + b'type' + struct.pack('<3I', 2, 2, 0); h += b'PAD'[:-len(h) % 8] if -len(h) % 8 < 4 else b'PADPADP'[:-len(h) % 8]
    first = h + bytes(8) + struct.pack('<2I', 0, len(num(8) + 'text'.encode('utf-16le')) + 4); d = first + struct.pack('<I', len(first) + 4 + len(names)) + names + data
    assert [(n, b) for n, b, _ in dotnet.entries(d)] == [(None, b'hello'), ('prog', exe)]

def _lists(res, d): detect.write(res, str(d / 'o')); return (d / 'o/detect/block-url.txt').read_text()

def test_in_the_case(tmp_path):
    p = tmp_path / 'a.dll'; p.write_bytes(RAW); res = pipeline.run_case(str(p), str(tmp_path / 'o')); r, inner = res['files']
    assert r['suspicion']['level'] == 'high' and inner['file'] == 'inner.ps1' and '.NET program (v4.0.30319)' in r['flags']
    report.write_report(res, str(tmp_path / 'o')); urls = _lists(res, tmp_path); held = (tmp_path / 'o/detect/held-back.csv').read_text()
    assert all(f'{h}.evil' in urls for h in ('hidden', 'back', 'files')) and 'joined.evil' not in urls and '//joined.evil' in held and '//files.evil' not in held

def test_damaged_or_protected():
    bad = RAW.replace(b'BSJB', b'XXXX'); 
    with pytest.raises(ValueError): dotnet.analyze(PEImage(data=bad))
    pe = PEImage(data=RAW); m = dotnet.Meta(pe); raw = bytearray(RAW); s = pe.pe.sections[0]
    for r in m.tables[6][:5]: raw[r[0] - s.VirtualAddress + s.PointerToRawData] = 0                     # method headers wiped, as protectors do until the program runs
    assert dotnet.analyze(PEImage(data=bytes(raw)))['protector'] == 'an unknown protector'
