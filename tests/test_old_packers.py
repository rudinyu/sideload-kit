"""Old compression methods (PPMd, Deflate64, Quantum, RAR 2) and archives split over several files."""
import io, os, random, struct, zipfile, zlib
import pytest
import packbuild as b
from slk import archive, deflate64, filetype, pipeline, ppmd, rar, sevenzip, volumes

R = random.Random(5)
WORDS = b' '.join(R.choice([b'alpha', b'beta', b'gamma delta', b'epsilon']) for _ in range(900))
FILES = {'words.txt': WORDS, 'same.bin': b'0123456789abcdef' * 90 + bytes(300), 'noise.bin': R.randbytes(1500), 'tiny': b'x'}
got = lambda a: {c['name']: c['data'] for c in a['children']}
what = lambda a: [f['what'] for f in a['findings']]

@pytest.mark.parametrize('order', [2, 5, 16])
def test_rar_text_compression(order):
    a = archive.analyze_rar(b.rar4_wrap(*[b.rar4_file(n, d, b.rar_text(d, order), 29) for n, d in FILES.items()])); assert got(a) == FILES and not a['findings']

def test_ppmd_fills_its_memory_and_starts_again():
    d = b''.join(R.randbytes(3) + b'abc' for _ in range(3000)); rc = b.RarCoder(); e = b.Wanted(ppmd.Model(8, 30000), rc.put); [e.code(c) for c in d]
    m, r = ppmd.Model(8, 30000), ppmd.RangeRar(rc.end()); assert bytes(m.decode(r) for _ in d) == d

def test_7z_text_compression():
    import base64
    d = b''.join(b'%d bottles of beer on the wall, ' % i for i in range(60)); raw = base64.b64decode(SEVENZ); assert got(archive.analyze_7z(raw)) == {'beer.txt': d}

@pytest.mark.parametrize('sound', [0, 1, 3])
def test_rar_version_2(sound):
    a = archive.analyze_rar(b.rar4_wrap(*[b.rar4_file(n, d, b.rar2(d, sound), 20) for n, d in FILES.items()])); assert got(a) == FILES and not a['findings']

def test_rar_1_is_named(): assert any('RAR version 1.5' in w for w in what(archive.analyze_rar(b.rar4_wrap(b.rar4_file('a', b'abc', b'zzzz', 15)))))

def zip_with(method, d, body, enc=None):
    n = b'f.bin'; lh = struct.pack('<4sHHHHHIIIHH', b'PK\3\4', 21, 0, method, 0, 33, zlib.crc32(d), len(body), len(d), 5, 0) + n
    cd = struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\1\2', 21, 21, 0, method, 0, 33, zlib.crc32(d), len(body), len(d), 5, 0, 0, 0, 0, 0, 0) + n
    return lh + body + cd + struct.pack('<4sHHHHIIH', b'PK\5\6', 0, 0, 1, 1, len(cd), len(lh) + len(body), 0)

def test_zip_deflate64():
    d = R.randbytes(60010); d += d[:400] + bytes(70000); z = b.deflate64(d); assert deflate64.inflate(z) == d; raw = zip_with(9, d, z); assert got(archive.analyze(raw)) == {'f.bin': d}
    bad = bytearray(raw); bad[200] ^= 4; a = archive.analyze(bytes(bad)); assert not a['children'] and any('NOT OPENED' in w for w in what(a))
    for m in (98, 6, 1): assert any('not supported' in w for w in what(archive.analyze(zip_with(m, d, z))))

def test_zip_xz():
    import lzma
    assert got(archive.analyze(zip_with(95, WORDS, lzma.compress(WORDS)))) == {'f.bin': WORDS}

def test_old_zip_encryption(tmp_path):
    import shutil, subprocess
    if not shutil.which('zip'): pytest.skip('needs the zip command')
    (tmp_path / 'f.txt').write_bytes(WORDS); subprocess.run(['zip', '-q', '-0', '-P', 'infected', 'x.zip', 'f.txt'], cwd=tmp_path, check=True)
    z = zipfile.ZipFile(tmp_path / 'x.zip'); i = z.infolist()[0]; d = archive._zipcrypto(archive._member(z, i), b'infected'); assert d[12:] == WORDS

# --- split sets, through the whole pipeline ---
def run(tmp_path, parts):
    c = tmp_path / 'case'; c.mkdir(exist_ok=True); [(c / n).write_bytes(d) for n, d in parts.items()]; return pipeline.run_case(str(c), str(tmp_path / 'out'))
def found(res):
    return {f['file']: open(f['path'], 'rb').read() for f in res['files'] if f.get('origin')}
def said(res): return [x['what'] for d in res['docs'] for x in d['findings']] + [w for f in res['files'] for w in f['flags']]

def _zip():
    z = io.BytesIO()
    with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED) as f: [f.writestr(k, v) for k, v in FILES.items()]
    return z.getvalue()

CABS = ['disk1.cab', 'disk2.cab', 'disk3.cab']; BIG = {'a.txt': WORDS, 'b.bin': R.randbytes(70000), 'c.txt': WORDS[::-1]}
def sets():
    z = _zip(); text = b.rar_text(WORDS); r4 = b.rar4_split('words.txt', WORDS, text, 29, [150, 150]); old = b.rar4_split('words.txt', WORDS, b.rar2(WORDS), 20, [900, 900]); r5 = b.rar5_split('words.txt', WORDS, 2500); s7 = b.sevenz(FILES)
    yield 'zip', dict(zip(('s.z01', 's.z02', 's.zip'), b.zip_split(z, [700, 800]))), FILES
    yield '7z', {f's.7z.{i + 1:03}': s7[i * 900:(i + 1) * 900] for i in range(-(-len(s7) // 900))}, FILES
    yield 'rar4', {f'a.part{i + 1}.rar': d for i, d in enumerate(r4)}, {'words.txt': WORDS}
    yield 'oldrar', {'a.rar' if not i else f'a.r{i - 1:02}': d for i, d in enumerate(old)}, {'words.txt': WORDS}
    yield 'rar5', {f'a.part{i + 1:02}.rar': d for i, d in enumerate(r5)}, {'words.txt': WORDS}
    yield 'rarnum', {f'a.rar.{i + 1:03}': d for i, d in enumerate(r5)}, {'words.txt': WORDS}
    yield 'cab', dict(zip(CABS, b.cab_split(BIG, 1, 30000, CABS))), BIG
    yield 'cab0', dict(zip(CABS, b.cab_split(BIG, 0, 30000, CABS))), BIG
SETS = {k: (p, w) for k, p, w in sets()}

@pytest.mark.parametrize('kind', SETS)
def test_split(kind, tmp_path):
    parts, want = SETS[kind]; res = run(tmp_path, parts); g = found(res); assert {n: g.get(n) for n in want} == want and not any('NOT OPENED' in w for w in said(res))
    assert sum('part of a split archive' in w for w in said(res)) == len(parts) - 1

@pytest.mark.parametrize('kind', SETS)
def test_split_with_a_part_missing(kind, tmp_path):
    parts, want = SETS[kind]; names = list(parts); cut = names[1] if len(names) > 2 else names[0]; res = run(tmp_path, {n: d for n, d in parts.items() if n != cut}); g = found(res)
    assert all(g.get(n, d) == d for n, d in want.items()) and len([n for n in want if n in g]) < len(want) and any('NOT OPENED' in w for w in said(res))

@pytest.mark.parametrize('kind', ['rar4', 'rar5', 'cab'])
def test_one_part_alone(kind, tmp_path):
    parts, _ = SETS[kind]
    for i, (n, d) in enumerate(parts.items()):
        res = run(tmp_path / str(i) if (tmp_path / str(i)).mkdir() is None else tmp_path, {n: d}); assert any('NOT OPENED' in w for w in said(res))

def test_cut_program_and_set_inside_an_archive(tmp_path, fx64):
    d = fx64.data; third = len(d) // 3 + 1; res = run(tmp_path, {f'setup.exe.{i + 1:03}': d[i * third:(i + 1) * third] for i in range(3)}); assert found(res) == {'setup.exe': d} and len(res['pe_analysis']) == 1
    z = io.BytesIO()
    with zipfile.ZipFile(z, 'w') as f: [f.writestr('in/' + n, x) for n, x in SETS['rar5'][0].items()]
    (tmp_path / 'b').mkdir(); res = run(tmp_path / 'b', {'mail.zip': z.getvalue()}); assert found(res)['words.txt'] == WORDS

def test_unrelated_numbers_are_not_a_set():
    f = lambda *ns: volumes.groups([(n, filetype.DATA, b'') for n in ns]); assert not f('log.002', 'log.003') and not f('log.001') and not f('a.z01', 'b.zip') and not f('a.r00', 'a.r01') and f('x.001', 'x.002')[0]['parts'] == [0, 1]

def test_damaged_input_never_breaks():
    r = random.Random(9); text = b.rar_text(WORDS[:600]); two = b.rar2(WORDS[:600]); d64 = b.deflate64(WORDS[:600]); cab = b.cab({'a': WORDS[:3000]}, 0x1002); cabs = [bytes(x) for x in SETS['cab'][0].values()]; seven = __import__('base64').b64decode(SEVENZ)
    def hit(x): x = bytearray(x); [x.__setitem__(r.randrange(len(x)), r.randrange(256)) for _ in range(r.randint(1, 4))]; return bytes(x[:r.randrange(len(x))] if r.random() < .2 else x)
    for _ in range(60):
        archive.analyze_rar(b.rar4_wrap(b.rar4_file('a', WORDS[:600], hit(text), 29), b.rar4_file('b', WORDS[:600], hit(two), 20))); archive.analyze_cab(hit(cab)); archive.analyze_7z(hit(seven)); volumes.analyze('cab', 'x', [(str(i), hit(c)) for i, c in enumerate(cabs)], [])
        try: deflate64.inflate(hit(d64), 600)
        except ValueError: pass

SEVENZ = 'N3q8ryccAAND09iwgQAAAAAAAABqAAAAAAAAAIxpDTAAL+/YF9N8T7JvgAPX+xeDZ1rG4AGSqgYzIoeGzCAdJ/d4qW4wdjfwyiPTgLD60P+sD6nw0XrcyGPHoAJbCy2GkRQFA9IhTGHJ2aOtsrN8BfR2faoJ5wm8zvoOeqEcXqQQ0ZbbYJZl5HFdSSqoT+kd6cIyR596h6jv3kw21NuDIQABBAYAAQmAgQAHCwEAASMDBAEFBgAAAAEMh3YACAoBZ6Sk4QAABQEREwBiAGUAZQByAC4AdAB4AHQAAAAUCgEAIfGwNs2Z3QESCgEAIfGwNs2Z3QETCgEATO6wNs2Z3QEVBgEAIICkgQAA'        # written by bsdtar 3.5.3

def test_false_version_does_not_hide_a_zip():
    raw = bytearray(_zip()); i = raw.index(b'PK\1\2'); raw[i + 6] = 255; assert got(archive.analyze(bytes(raw))) == FILES
