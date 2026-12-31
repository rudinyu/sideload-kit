"""Emu runs the fixture's xor33() with HeapAlloc/GetProcessHeap/memcpy served by Python."""
from slk.emu import Emu
from conftest import bind_iat


def test_xor33_under_emulation(pe64, fx64):
    e = Emu()
    e.map_image(pe64.img, pe64.base)
    bind_iat(e, pe64)          # file-mapped image: see conftest.bind_iat for why not on_many(iat_values())
    src = bytes(range(0x40, 0x60))
    buf = e.alloc(0x1000); e.wr(buf, src)
    rax = e.run_function(pe64.base + fx64.rvas['xor33'], [buf, len(src)])
    assert e.unhandled is None and e.fault is None
    assert rax == len(src)
    assert e.rd(buf, len(src)) == bytes(b ^ 0x33 for b in src)
    assert e.calls == ['kernel32.dll!GetProcessHeap', 'kernel32.dll!HeapAlloc', 'msvcrt.dll!memcpy', 'msvcrt.dll!memcpy']
    assert len(e.allocs) == 2   # our buffer + the HeapAlloc the code requested


def test_unhandled_api_stops(pe64, fx64):
    """An IAT slot bound to a fake pointer without a handler must stop emulation, not be skipped."""
    e = Emu()
    e.map_image(pe64.img, pe64.base)
    for slot_va, name in pe64.iat_map().items():
        e.wr64(slot_va, e.fake_ptr(name))        # fake pointer, NO handler
    buf = e.alloc(0x1000)
    e.run_function(pe64.base + fx64.rvas['xor33'], [buf, 4])
    assert e.unhandled == 'kernel32.dll!GetProcessHeap'
    assert e.calls == []
