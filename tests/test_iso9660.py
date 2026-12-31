"""slk/iso9660.py: listing + extraction of a tiny ISO 9660 image built here (no real sample, no mkisofs),
and the report pipeline over a case dir holding that image."""
import csv, os, struct
import pytest
from slk import iso9660, pipeline, report, winsafe

S = iso9660.SECTOR


def _both(fmt_le: str, fmt_be: str, v: int) -> bytes:
    return struct.pack(fmt_le, v) + struct.pack(fmt_be, v)


def dirrec(ident: bytes, lba: int, size: int, is_dir: bool) -> bytes:
    """One ISO 9660 directory record (ECMA-119 9.1), padded to an even length."""
    body = (b'\x00' + _both('<I', '>I', lba) + _both('<I', '>I', size) + b'\x00' * 7 +
            bytes([0x02 if is_dir else 0x00, 0, 0]) + _both('<H', '>H', 1) + bytes([len(ident)]) + ident)
    n = len(body) + 1
    return bytes([n + n % 2]) + body + (b'\x00' if n % 2 else b'')      # length includes the pad byte


def directory(entries: list[tuple[bytes, int, int, bool]], self_lba: int, parent_lba: int) -> bytes:
    d = dirrec(b'\x00', self_lba, S, True) + dirrec(b'\x01', parent_lba, S, True)
    for ident, lba, size, is_dir in entries: d += dirrec(ident, lba, size, is_dir)
    assert len(d) <= S
    return d.ljust(S, b'\x00')


def vd(vtype: int, root_lba: int, escape: bytes = b'') -> bytes:
    v = bytearray(S)
    v[0] = vtype; v[1:6] = b'CD001'; v[6] = 1
    v[40:72] = b'SLKTEST'.ljust(32); v[88:88 + len(escape)] = escape
    v[128:132] = _both('<H', '>H', S)
    v[156:190] = dirrec(b'\x00', root_lba, S, True)
    return bytes(v)


def build_iso(files: dict[str, bytes], joliet: bool = True, subdir: str | None = None) -> tuple[bytes, dict]:
    """A minimal image: PVD @16, [Joliet SVD @17], terminator, ISO root dir, [Joliet root dir], one optional
    subdirectory ('subdir' holds the files whose name starts with 'sub/') and file extents, sector-aligned.
    Returns (image bytes, {name: lba})."""
    lba_root, lba_jroot = 19, 20
    lba_sub, lba_jsub = (21, 22) if subdir else (None, None)
    next_lba = 23 if subdir else 21
    extents, lbas = {}, {}
    for name, data in files.items():
        lbas[name] = next_lba; extents[name] = data
        next_lba += max(1, (len(data) + S - 1) // S)
    iso_id = lambda n: n.split('/')[-1].upper().encode() + b';1'
    jol_id = lambda n: n.split('/')[-1].encode('utf-16-be')
    top = [n for n in files if not n.startswith('sub/')]; sub = [n for n in files if n.startswith('sub/')]
    img = bytearray(16 * S)
    img += vd(1, lba_root)
    if joliet: img += vd(2, lba_jroot, b'%/E')
    img += vd(255, 0)
    img = img.ljust(lba_root * S, b'\x00')
    ents = [(iso_id(n), lbas[n], len(files[n]), False) for n in top]
    if subdir: ents.append((subdir.upper().encode(), lba_sub, S, True))
    img += directory(ents, lba_root, lba_root)
    jents = [(jol_id(n), lbas[n], len(files[n]), False) for n in top]
    if subdir: jents.append((subdir.encode('utf-16-be'), lba_jsub, S, True))
    img += directory(jents, lba_jroot, lba_jroot) if joliet else b'\x00' * S
    if subdir:
        img += directory([(iso_id(n), lbas[n], len(files[n]), False) for n in sub], lba_sub, lba_root)
        img += directory([(jol_id(n), lbas[n], len(files[n]), False) for n in sub], lba_jsub, lba_jroot)
    for name, data in files.items():
        assert len(img) == lbas[name] * S
        img += data.ljust(max(1, (len(data) + S - 1) // S) * S, b'\x00')
    return bytes(img), lbas


@pytest.fixture(scope='module')
def image(fx64):
    files = {'Fixture.dll': fx64.data, 'sub/readme.txt': b'hello side-load kit\n' * 3}
    data, lbas = build_iso(files, joliet=True, subdir='sub')
    return dict(data=data, lbas=lbas, files=files)


def test_is_iso(image):
    assert iso9660.is_iso(image['data']) and not iso9660.is_iso(b'\x00' * 0x9000) and not iso9660.is_iso(b'MZ')


def test_list_joliet_names_and_offsets(image, fx64):
    files = {f['path']: f for f in iso9660.list_files(image['data'])}
    assert set(files) == {'Fixture.dll', 'sub/readme.txt'}
    f = files['Fixture.dll']
    assert f['names'] == 'joliet' and f['lba'] == image['lbas']['Fixture.dll'] and f['size'] == len(fx64.data)
    assert f['offset'] == f['lba'] * 2048 and image['data'][f['offset']:f['offset'] + f['size']] == fx64.data
    t = files['sub/readme.txt']
    assert t['name'] == 'readme.txt' and t['offset'] == image['lbas']['sub/readme.txt'] * 2048


def test_list_iso_level1_fallback(fx64):
    data, lbas = build_iso({'Fixture.dll': fx64.data, 'notes.txt': b'x' * 10}, joliet=False)
    files = {f['path']: f for f in iso9660.list_files(data)}
    assert set(files) == {'FIXTURE.DLL', 'NOTES.TXT'}            # 'FIXTURE.DLL;1' -> 'FIXTURE.DLL'
    assert all(f['names'] == 'iso9660' for f in files.values())
    assert files['FIXTURE.DLL']['offset'] == lbas['Fixture.dll'] * 2048
    assert iso9660._iso_name('README.;1') == 'README' and iso9660._joliet_name('Rainmeter.dll;1') == 'Rainmeter.dll'


def test_extract_writes_files_with_sha256(image, fx64, tmp_path):
    import hashlib
    out = iso9660.extract(image['data'], str(tmp_path))
    byp = {f['path']: f for f in out}
    p = byp['Fixture.dll']['out_path']
    assert p == os.path.join(str(tmp_path), 'iso', winsafe.disk_name('Fixture.dll')) and open(p, 'rb').read() == fx64.data
    assert byp['Fixture.dll']['sha256'] == hashlib.sha256(fx64.data).hexdigest()
    assert open(byp['sub/readme.txt']['out_path'], 'rb').read() == image['files']['sub/readme.txt']
    assert os.path.dirname(byp['sub/readme.txt']['out_path']) == os.path.join(str(tmp_path), 'iso', 'sub')
    assert 'Fixture.dll' in iso9660.describe(out) and '@ 0x' in iso9660.describe(out)


def test_bad_images_raise_or_sanitise(tmp_path):
    with pytest.raises(ValueError): iso9660.list_files(b'\x00' * 0x10000)
    with pytest.raises(ValueError): iso9660.list_files(b'\x00' * 0x8001 + b'CD001' + b'\x00' * 0x100)   # no PVD body
    assert iso9660.safe_name('..') == '_' and iso9660.safe_name('a\\b:c') == 'a_b_c'


@pytest.fixture(scope='module')
def result(image, tmp_path_factory):
    d = tmp_path_factory.mktemp('isocase'); out = str(tmp_path_factory.mktemp('out'))
    (d / 'image.img').write_bytes(image['data'])
    res = pipeline.run_case(str(d), out)
    md, cs = report.write_report(res, out)
    return dict(res=res, out=out, md=open(md, encoding='utf-8').read(), csv=list(csv.DictReader(open(cs, encoding='utf-8'))))


def test_pipeline_extracts_iso_and_analyses_files(result, image, fx64):
    res = result['res']
    byname = {r['file']: r for r in res['files']}
    assert byname['image.img']['iso_extracted'] == 2 and byname['image.img']['container_guess'][0]['kind'] == 'iso9660'
    off = image['lbas']['Fixture.dll'] * 2048
    dll = byname['Fixture.dll']
    assert dll['type'] == 'dll' and dll['origin'] == f'image.img:{off:#x}' and dll['image_offset'] == off
    assert dll['extracted_path'] == os.path.join(result['out'], 'iso_image', 'iso', winsafe.disk_name('Fixture.dll'))
    assert byname['sub/readme.txt']['type'] == 'data'
    pes = [a for a in res['pe_analysis'] if a.get('origin') == dll['origin']]
    assert pes and any('LoadLibraryA' in s['resolved'].get('fnv1a_lower', []) for s in pes[0]['api_sites'])


def test_pipeline_report_rows(result, image):
    off = image['lbas']['Fixture.dll'] * 2048
    md = result['md']
    assert f'| Fixture.dll (image.img:{off:#x}) | dll | x64 |' in md
    assert f'### Fixture.dll (image.img:{off:#x})' in md and 'fnv1a_lower: LoadLibraryA' in md
    assert '| ? | image.img | structure guess |' in md and '| extracted 2 files |' in md
    rows = result['csv']
    sha = {r['source'] for r in rows if r['indicator_type'] == 'sha256'}
    assert {'image.img', f'Fixture.dll (image.img:{off:#x})', f'sub/readme.txt (image.img:{image["lbas"]["sub/readme.txt"] * 2048:#x})'} <= sha
    assert any(r['indicator_type'] == 'url' and f'(image.img:{off:#x})' in r['source'] for r in rows)
