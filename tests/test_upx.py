"""UPX: programs packed by packbuild.upx must come back byte for byte."""
import pytest
import packbuild as p
from slk import pipeline, upx
from slk.pe_load import PEImage

IMPORTS = {'KERNEL32.dll': ['VirtualAlloc', 'CreateFileW', 'Sleep'], 'WS2_32.dll': [115, 'send'], 'USER32.dll': ['MessageBoxA']}
CODE = b'\x48\x8b\x05' + bytes(13) + b'\x55\xe8\x20\0\0\0\xc3' * 6 + b'\xe9\x40\0\0\0\x0f\x84\x10\0\0\0\x0f\x8f\xf0\xff\xff\xff\xe8\xff\xff\xff\x7f' + b'abcdefgh' * 30 + bytes(range(7))

def undo(raw):
    pe = PEImage(data=raw); s = pe.pe.sections; return upx.unpack(pe.raw, pe.img, s[1].PointerToRawData, max(x.PointerToRawData + x.SizeOfRawData for x in s))


@pytest.mark.parametrize('method', [2, 5, 8, 14, 15])
def test_methods(method):
    raw, want = p.upx(IMPORTS, CODE, 0x49, method, pointers=(8, 200)); assert undo(raw) == (want, [])

@pytest.mark.parametrize('kind', [0, 0x12, 0x13, 0x14, 0x16, 0x24, 0x26, 0x36, 0x46, 0x49])
@pytest.mark.parametrize('wide', [4, 8])
def test_filters_and_widths(kind, wide):
    raw, want = p.upx(IMPORTS, CODE, kind, wide=wide, pointers=(8,)); assert undo(raw) == (want, [])

def test_data_after_the_program_is_kept():
    raw, want = p.upx(IMPORTS, CODE, 0x49); assert undo(raw + b'config') == (want + b'config', [])

def test_changed_marks_do_not_matter():
    raw, want = p.upx(IMPORTS, CODE, 0x49, name=b'.abc'); assert b'UPX' not in raw and undo(raw) == (want, [])

def test_other_programs_and_damage(fx64):
    pe = PEImage(data=fx64.data); assert upx.unpack(pe.raw, pe.img, pe.pe.sections[1].PointerToRawData, len(pe.raw)) is None
    raw = bytearray(p.upx(IMPORTS, CODE, 0x49)[0]); raw[0x500] ^= 1; assert undo(bytes(raw)) is None        # the packed block no longer matches its checksum
    bad = bytearray(p.upx(IMPORTS, CODE, 0x49)[0]); bad[0x3E0 + 8] ^= 1
    with pytest.raises(ValueError, match='checksum'): undo(bytes(bad))


def test_pipeline_reads_the_original(tmp_path):
    (tmp_path / 'a.dll').write_bytes(p.upx({'KERNEL32.dll': ['OpenProcess', 'WriteProcessMemory', 'CreateRemoteThread', 'VirtualAllocEx']}, CODE, 0x49)[0])
    res = pipeline.run_case(str(tmp_path / 'a.dll'), str(tmp_path / 'o')); a, b = res['files']
    assert b['file'] == 'unpacked_a.dll' and any('restored without running it' in f for f in a['flags']) and not any(f.startswith('PACKED') for r in (a, b) for f in r['flags'])
    assert any('another process' in x['what'] for x in b['suspicion']['reasons']) and a['suspicion']['level'] in ('medium', 'high')

def test_pipeline_says_when_it_cannot(tmp_path):
    raw = bytearray(p.upx(IMPORTS, CODE, 0x49)[0]); raw[0x500] ^= 1; (tmp_path / 'a.dll').write_bytes(raw)
    res = pipeline.run_case(str(tmp_path / 'a.dll'), str(tmp_path / 'o')); assert any(f.startswith('PACKED') for f in res['files'][0]['flags']) and len(res['files']) == 1
