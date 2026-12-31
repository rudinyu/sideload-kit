"""The fixture itself: pefile parses it, tables resolve, and the hand assembly disassembles as intended."""
from slk import disasm
from fixtures.pe_writer import EXPECTED_MNEMONICS, CODE_FNV, CODE_ROT, XOR33_ITEMS


def test_headers_and_sections(pe64):
    assert pe64.is64 and pe64.base == 0x180000000
    assert pe64.pe.FILE_HEADER.Characteristics & 0x2000
    assert [s['name'] for s in pe64.sections()] == ['.text', '.rdata', '.data']


def test_imports_and_iat(pe64, fx64):
    names = sorted(f"{i['dll']}!{i['name']}" for i in pe64.imports())
    assert names == ['kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc', 'msvcrt.dll!memcpy']
    for n in names:
        assert pe64.iat_map()[pe64.base + fx64.rvas['iat:' + n]] == n


def test_exports(pe64, fx64):
    ex = pe64.exports()
    assert ex['module'] == 'fixture.dll'
    assert {s['name']: s['rva'] for s in ex['symbols']} == {'Run': fx64.rvas['xor33'], 'Stop': fx64.rvas['rot']}
    assert all(s['section'] == '.text' for s in ex['symbols'])


def test_hand_assembly_disassembles(pe64, fx64):
    sizes = {'fnv': len(CODE_FNV), 'rot': len(CODE_ROT),
             'xor33': sum(6 if isinstance(i, tuple) else len(i) for i in XOR33_ITEMS)}
    for fn, want in EXPECTED_MNEMONICS.items():
        rva = fx64.rvas[fn]
        ins = disasm.disasm(pe64.img, rva, rva + sizes[fn], pe64.base)
        assert [i.mnemonic for i in ins] == want, fn
        assert sum(i.size for i in ins) == sizes[fn], fn   # no leftover bytes mis-decoded


def test_iat_calls_point_at_slots(pe64, fx64):
    rva = fx64.rvas['xor33']
    ins = disasm.disasm(pe64.img, rva, rva + 0x80, pe64.base)
    calls = [disasm.rip_target(i) for i in ins if i.mnemonic == 'call']
    want = [fx64.rvas['iat:' + n] for n in ('kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc',
                                            'msvcrt.dll!memcpy', 'msvcrt.dll!memcpy')]
    assert [c - pe64.base for c in calls[:4]] == want
