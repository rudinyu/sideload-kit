"""P4: slk/container.py structure guesses (synthetic containers, random data, stub, ISO, real sample)."""
import os, random, struct
import pytest
from slk import container, pipeline, report
from test_report import make_container

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'samples', 'teniodl', 'zymophore.db')


def _rand(n: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(n)


def _top(cands):
    return [c for c in cands if c['kind'] != 'entropy_profile']


def test_xor_table_exact_fit():
    sizes = [1000, 2000, 300, 4000]
    data = make_container([_rand(s, i) for i, s in enumerate(sizes)])        # 4 x uint32 XOR 0xAA, no trailer
    c = container.guess(data)[0]
    assert c['kind'] == 'xor_len_table' and c['xor'] == 0xaa and c['width'] == 4 and c['entries'] == 4
    assert c['sizes'] == sizes and c['trailer'] == 0 and c['header_len'] == 16
    assert c['blob_offsets'] == [16, 1016, 3016, 3316] and c['score'] >= 99 and not c['low_entropy']
    assert container.guess(data)[-1]['kind'] == 'entropy_profile'


def test_xor_table_with_small_trailer_like_real_sample():
    sizes = [42139, 33060, 8071, 259305]
    data = make_container([_rand(s, 10 + i) for i, s in enumerate(sizes)]) + _rand(3786, 99)
    c = container.guess(data)[0]
    assert (c['kind'], c['xor'], c['entries'], c['sizes'], c['trailer']) == ('xor_len_table', 0xaa, 4, sizes, 3786)
    assert 'small trailer' in c['note'] and 70 <= c['score'] < 100


def test_plain_uint32_table_key_zero():
    blobs = [_rand(700, 1), _rand(1300, 2)]
    data = struct.pack('<2I', 700, 1300) + b''.join(blobs)
    c = container.guess(data)[0]
    assert c['kind'] == 'xor_len_table' and c['xor'] == 0 and c['entries'] == 2 and c['sizes'] == [700, 1300]
    assert c['blob_offsets'] == [8, 708] and c['trailer'] == 0


def test_random_data_has_no_structural_fit():
    # Random bytes CAN look like a loose length table by chance (a uint32 < len for some key), so the
    # robust assertion is on the exact-fit logic: a 4-byte table with >= 2 entries summing exactly to
    # the file length has probability ~256*3/2^32 per file, i.e. never happens here.
    data = os.urandom(0x10000)
    cands = container.guess(data)
    assert cands[-1]['kind'] == 'entropy_profile' and cands[-1]['overall'] > 7.9
    assert not any(c['kind'] == 'xor_len_table' and c['width'] == 4 and c['entries'] >= 2 and c['trailer'] == 0 for c in cands)
    assert all(c['score'] < 100 for c in _top(cands))


def test_size_prefix():
    data = struct.pack('<I', 5000) + _rand(5000, 3)
    kinds = {c['kind']: c for c in container.guess(data)}
    assert kinds['size_prefix']['payload_offset'] == 4 and kinds['size_prefix']['size'] == 5000


def test_x64_stub_with_payload_start():
    data = b'H\x89L$\x08' + b'\x90' * 0x1ffb + _rand(0x4000, 4)        # 8 KB of low-entropy stub, then payload
    kinds = {c['kind']: c for c in container.guess(data)}
    assert 'x64_stub' in kinds and kinds['x64_stub']['payload_start_guess'] == 0x2000
    assert 'emulate' in kinds['x64_stub']['note']


def test_iso9660_marker():
    data = b'\x00' * 0x8001 + b'CD001' + b'\x00' * 0x100
    c = container.guess(data)[0]
    assert c['kind'] == 'iso9660' and c['marker_offset'] == 0x8001 and c['low_entropy']
    assert 'CD001 @ 0x8001' in container.describe([c])


def test_describe_and_locate():
    data = struct.pack('<2I', 100, 200) + _rand(300, 7)              # 300 B: too small to reach 7.5 bits
    cands = container.guess(data)
    txt = container.describe(cands)
    assert 'xor_len_table' in txt and 'blobs @ 0x8, 0x6c' in txt and 'low overall entropy' in txt
    assert all(c['low_entropy'] for c in cands)
    assert container.locate(cands[0]) == 'header 0x0-0x8; blobs @ 0x8, 0x6c'
    assert container.describe([]) == '- no candidates'


def test_pipeline_reports_structure_guess_for_unmatched_file(tmp_path, fx64):
    d = tmp_path / 'case'; d.mkdir()
    fx64.write(d / 'fixture.dll')
    (d / 'noise.dat').write_bytes(os.urandom(5000))
    (d / 'image.img').write_bytes(b'\x00' * 0x8001 + b'CD001' + b'\x00' * 0x100)
    res = pipeline.run_case(str(d), str(tmp_path / 'out'))
    byname = {r['file']: r for r in res['files']}
    assert 'container_guess' not in byname['fixture.dll']
    assert byname['noise.dat']['container_guess'][-1]['kind'] in ('entropy_profile', 'xor_len_table')
    assert byname['image.img']['container_guess'][0]['kind'] == 'iso9660'
    md = open(report.write_report(res, str(tmp_path / 'out'))[0], encoding='utf-8').read()
    assert '| ? | image.img | structure guess |' in md and 'ISO 9660 image' in md and 'CD001 @ 0x8001 [score 95]' in md
    assert '| ? | noise.dat | structure guess |' in md


@pytest.mark.skipif(not os.path.exists(SAMPLE), reason='real sample not present')
def test_real_zymophore_db():
    c = container.guess(open(SAMPLE, 'rb').read())[0]
    assert (c['kind'], c['xor'], c['entries'], c['sizes'], c['trailer']) == ('xor_len_table', 0xaa, 4, [42139, 33060, 8071, 259305], 3786)
