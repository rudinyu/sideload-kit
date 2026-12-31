from slk import strings_x
from fixtures.pe_writer import XOR_PLAIN, XOR_KEY


def test_xor_bruteforce_recovers_rdata_string(pe64, fx64):
    s = pe64.section('.rdata')
    data = pe64.read(s.VirtualAddress, s.Misc_VirtualSize)
    hits = strings_x.xor_bruteforce(data)
    want_off = fx64.rvas['xor_string'] - s.VirtualAddress
    assert (want_off, XOR_KEY, XOR_PLAIN) in hits


def test_xor_region_roundtrip():
    assert strings_x.xor_region(strings_x.xor_region(XOR_PLAIN, 0x5a), 0x5a) == XOR_PLAIN


def test_emulated_stack_strings_runs_bounded(pe64):
    import time
    t = time.time()
    res = strings_x.emulated_stack_strings(pe64, count=20_000, timeout_s=1.0)
    assert time.time() - t < 10
    assert all(isinstance(va, int) and isinstance(s, bytes) for va, s in res)
